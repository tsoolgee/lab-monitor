package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PrivateKey, Keyring) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, Keyring{"k1": pub}
}

func cmd(now time.Time) Command {
	return Command{ID: "c1", StationID: "PC-01", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
		Nonce: "n1", Type: CmdLockStation, IssuedBy: "admin"}
}

func TestCommandHappyPathAndReplay(t *testing.T) {
	priv, kr := keys(t)
	now := time.Now()
	s, _ := Sign(TagCommand, "k1", priv, cmd(now))
	g := NewReplayGuard()
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
}

func TestCommandRejections(t *testing.T) {
	priv, kr := keys(t)
	_, otherPriv := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, q, _ := ed25519.GenerateKey(rand.Reader)
		return p, q
	}()
	now := time.Now()
	g := NewReplayGuard()

	c := cmd(now)
	c.ExpiresAt = now.Add(-time.Second).Unix()
	s, _ := Sign(TagCommand, "k1", priv, c)
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}

	s, _ = Sign(TagCommand, "k1", priv, cmd(now))
	if _, err := VerifyCommand(kr, s, "PC-02", g, now); !errors.Is(err, ErrWrongStation) {
		t.Errorf("wrong station: %v", err)
	}

	s, _ = Sign(TagCommand, "k1", otherPriv, cmd(now))
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); !errors.Is(err, ErrBadSignature) {
		t.Errorf("forged: %v", err)
	}

	s, _ = Sign(TagCommand, "k1", priv, cmd(now))
	s.Payload = json.RawMessage(`{"command_id":"c1","station_id":"PC-01","type":"RebootHost"}`)
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); !errors.Is(err, ErrBadSignature) {
		t.Errorf("tampered payload: %v", err)
	}

	// a signed policy must not be accepted as a command
	p, _ := Sign(TagPolicy, "k1", priv, cmd(now))
	if _, err := VerifyCommand(kr, p, "PC-01", g, now); !errors.Is(err, ErrWrongTag) {
		t.Errorf("cross-tag: %v", err)
	}

	c = cmd(now)
	c.Type = "RunShell"
	s, _ = Sign(TagCommand, "k1", priv, c)
	if _, err := VerifyCommand(kr, s, "PC-01", g, now); !errors.Is(err, ErrUnknownCommand) {
		t.Errorf("unknown type: %v", err)
	}
}

func TestPolicyRollbackAndFailMode(t *testing.T) {
	priv, kr := keys(t)
	p := Policy{StationID: "PC-01", Version: 5, ValidUntil: time.Now().Add(15 * time.Minute).Unix(), FailMode: "OPEN"}
	s, _ := Sign(TagPolicy, "k1", priv, p)
	got, err := VerifyPolicy(kr, s, "PC-01", 4)
	if err != nil {
		t.Fatal(err)
	}
	if got.FailMode != FailLock {
		t.Errorf("unknown fail mode must become LOCK, got %s", got.FailMode)
	}
	if _, err := VerifyPolicy(kr, s, "PC-01", 5); !errors.Is(err, ErrRollback) {
		t.Errorf("rollback accepted: %v", err)
	}
}
