package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/httpapi"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
	"lab-monitor/internal/service/screen"
)

var weak = passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

type srv struct {
	t    *testing.T
	st   *store.Store
	id   *identity.Identity
	h    *hub.Hub
	addr string
	http *http.Server
}

func startServer(t *testing.T, st *store.Store, addr string) *srv {
	t.Helper()
	ctx := context.Background()
	id, err := identity.Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	h := hub.New(st, id, accounting.New(st))
	h.Log = log.New(io.Discard, "", 0)
	h.DataDir = t.TempDir()
	h.Updates = &updates.Store{Dir: filepath.Join(h.DataDir, "updates")}
	mux := http.NewServeMux()
	httpapi.StationRoutes(mux, id, h.ServeStation)
	mux.HandleFunc("GET /api/v1/station/update/{ver}/{file}", httpapi.UpdateFileHandler(id, updates.Store{Dir: filepath.Join(h.DataDir, "updates")}))
	mux.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, r *http.Request) { w.Write(id.CA.CertPEM()) })
	cert, _ := id.ServerCert([]string{"127.0.0.1"})
	hs := &http.Server{Handler: mux, TLSConfig: pki.ServerTLS(id.CA, cert), ErrorLog: log.New(io.Discard, "", 0)}
	var ln net.Listener
	for i := 0; i < 50; i++ { // rebinding the same port right after close can take a moment
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	go hs.ServeTLS(ln, "", "")
	s := &srv{t: t, st: st, id: id, h: h, addr: ln.Addr().String(), http: hs}
	t.Cleanup(func() { hs.Close() })
	return s
}

func (s *srv) stop() { s.http.Close(); s.h.CloseAll() }

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func setup(t *testing.T) (*srv, Files, *store.Store) {
	hub.ExitHashMin, hub.ExitHashParams, ExitHashParams = weak, weak, weak
	t.Cleanup(func() {
		hub.ExitHashMin, hub.ExitHashParams, ExitHashParams = passwd.Strong, passwd.Strong, passwd.Strong
	})
	st, err := store.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h, _ := passwd.Hash("pw", weak)
	st.WithTx(context.Background(), func(x *store.Tx) error {
		uid, _ := x.CreateUser("123", h, store.UserFields{DisplayName: "דן", Active: true})
		_, err := x.ApplyLedger(store.LedgerEntry{UserID: uid, DeltaTime: 3600, Reason: store.ReasonTopup})
		return err
	})
	s := startServer(t, st, "127.0.0.1:0")
	return s, Files{Dir: filepath.Join(t.TempDir(), "station")}, st
}

func enrollStation(t *testing.T, s *srv, f Files) {
	t.Helper()
	ctx := context.Background()
	fp := sha256.Sum256(s.id.CA.DER)
	if _, err := FetchCA(ctx, s.addr, "00112233445566778899"); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	ca, err := FetchCA(ctx, s.addr, hex.EncodeToString(fp[:]))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := s.id.NewEnrollmentToken(ctx, "LAB-01", nil, "")
	if err := Enroll(ctx, f, Config{StationID: "LAB-01", Server: s.addr}, ca, tok); err != nil {
		t.Fatal(err)
	}
	// the private key on disk is not the plain PEM (DPAPI on Windows)
	if b, _ := os.ReadFile(filepath.Join(f.Dir, "key.bin")); len(b) == 0 || (string(b[:10]) == "-----BEGIN" && os.PathSeparator == '\\') {
		t.Fatal("key not protected")
	}
}

func run(t *testing.T, f Files) (*Station, context.CancelFunc) {
	t.Helper()
	st, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	st.Log = log.New(io.Discard, "", 0)
	st.DisconnectTolerance = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go st.Run(ctx)
	t.Cleanup(cancel)
	return st, cancel
}

func TestStationLifecycle(t *testing.T) {
	s, f, db := setup(t)
	ctx := context.Background()
	enrollStation(t, s, f)
	st, stop := run(t, f)
	eventually(t, "online with policy", func() bool { return st.Snapshot().Mode == ModeOnline && st.Policy() != nil })
	if !st.PolicyUsable() || st.Snapshot().ExitEnabled {
		t.Fatal("policy should be usable and exit disabled")
	}

	// wrong password -> server's code comes back
	if _, err := st.Login(ctx, "123", "nope", false); err == nil || err.Error() != "bad_credentials" {
		t.Fatalf("bad login: %v", err)
	}
	r, err := st.Login(ctx, "123", "pw", false)
	if err != nil || !r.Lobby || st.Snapshot().Session == nil {
		t.Fatalf("login: %+v %v", r, err)
	}
	if _, err := st.Login(ctx, "123", "pw", false); !errors.Is(err, ErrBusy) {
		t.Fatal("second login on a busy station")
	}
	p, err := st.Personal(ctx)
	if err != nil || len(p) == 0 {
		t.Fatalf("personal: %v", err)
	}
	if err := st.Enter(ctx); err != nil {
		t.Fatal(err)
	}
	if sn := st.Snapshot(); sn.Session.Lobby || sn.Remaining > 3600 || sn.Remaining < 3590 {
		t.Fatalf("after enter: %+v", sn)
	}

	// exit password set by the admin reaches the station
	if err := s.h.SetExitPassword(ctx, store.ExitScopeAll, "admin-pw-1", "1", ""); err != nil {
		t.Fatal(err)
	}
	eventually(t, "exit password", func() bool { return st.VerifyExit("admin-pw-1") == nil })
	if err := st.ChangeExitPassword("wrong", "local-pw-2", "tech"); !errors.Is(err, ErrBadExitPassword) {
		t.Fatalf("change with wrong old: %v", err)
	}
	time.Sleep(1100 * time.Millisecond) // the local change must be newer than the admin's (1 s resolution)
	if err := st.ChangeExitPassword("admin-pw-1", "local-pw-2", "tech"); err != nil {
		t.Fatal(err)
	}
	if st.VerifyExit("local-pw-2") != nil {
		t.Fatal("local change not effective immediately")
	}
	if st.VerifyExit("admin-pw-1") != nil {
		t.Fatal("the server password must keep working next to the local one")
	}
	if st.VerifyExit("nope-nope") == nil {
		t.Fatal("wrong password accepted")
	}
	eventually(t, "local change synced to server", func() bool {
		var src string
		db.WithTx(ctx, func(x *store.Tx) error { e, err := x.LocalExitPasswordFor("LAB-01"); src = e.Source; return err })
		return src == store.ExitSourceStation
	})

	// admin lock: verified command, session ended, ACK -> success
	cid, _ := s.h.Enqueue(ctx, "LAB-01", protocol.CmdLockStation, nil, time.Minute, "admin:1")
	eventually(t, "locked", func() bool { sn := st.Snapshot(); return sn.Locked && sn.Session == nil })
	eventually(t, "command success", func() bool {
		var c store.CommandRow
		db.WithTx(ctx, func(x *store.Tx) error { c, _ = x.CommandByID(cid); return nil })
		return c.Status == store.CmdSuccess
	})
	if _, err := st.Login(ctx, "123", "pw", false); !errors.Is(err, ErrLocked) {
		t.Fatalf("login while locked: %v", err)
	}
	s.h.Enqueue(ctx, "LAB-01", protocol.CmdUnlockStation, nil, time.Minute, "admin:1")
	eventually(t, "unlocked", func() bool { return !st.Snapshot().Locked })

	// restart of the service: cached policy and pending state survive
	stop()
	eventually(t, "disconnected", func() bool { return st.Snapshot().Mode == ModeOffline })
	st2, _ := run(t, f)
	if st2.Policy() == nil || st2.VerifyExit("local-pw-2") != nil {
		t.Fatal("cache lost across restart")
	}
	eventually(t, "reconnected", func() bool { return st2.Snapshot().Mode == ModeOnline })
}

func TestGraceAndLockOffline(t *testing.T) {
	for _, grace := range []bool{true, false} {
		t.Run(map[bool]string{true: "grace", false: "lock"}[grace], func(t *testing.T) {
			s, f, db := setup(t)
			ctx := context.Background()
			db.WithTx(ctx, func(x *store.Tx) error {
				x.SetFeature(store.FeatLobby, false)
				return x.SetFeature(store.FeatOfflineGrace, grace)
			})
			enrollStation(t, s, f)
			st, _ := run(t, f)
			eventually(t, "online", func() bool { return st.Snapshot().Mode == ModeOnline && st.Policy() != nil })
			if _, err := st.Login(ctx, "123", "pw", false); err != nil {
				t.Fatal(err)
			}
			addr := s.addr
			s.stop() // server goes away
			time.Sleep(1500 * time.Millisecond)
			sn := st.Snapshot()
			if grace && sn.Session == nil {
				t.Fatal("GRACE should keep the session")
			}
			if !grace && sn.Session != nil {
				t.Fatal("LOCK must end the session")
			}
			if sn.CanLogin {
				t.Fatal("no new logins without the server")
			}
			if !grace {
				return
			}
			// server back (sessions closed meanwhile by the sweeper): offline time is reported once
			db.WithTx(ctx, func(x *store.Tx) error { return nil })
			s2 := startServer(t, db, addr)
			s2.st.Now = func() time.Time { return time.Now().Add(time.Minute) }
			s2.h.Sweep(ctx)
			s2.st.Now = time.Now
			eventually(t, "reconnected and session ended locally", func() bool {
				sn := st.Snapshot()
				return sn.Mode == ModeOnline && sn.Session == nil
			})
			eventually(t, "offline usage charged", func() bool {
				var u store.User
				db.WithTx(ctx, func(x *store.Tx) error { u, _ = x.UserByNationalID("123"); return nil })
				return u.RemainingTimeSec < 3600
			})
		})
	}
}

func TestTamperedCacheRejected(t *testing.T) {
	s, f, _ := setup(t)
	enrollStation(t, s, f)
	st, stop := run(t, f)
	eventually(t, "policy", func() bool { return st.Policy() != nil })
	stop()
	time.Sleep(200 * time.Millisecond)
	var p persisted
	f.readJSON("state.json", &p)
	var pol map[string]any
	json.Unmarshal(p.Policy.Payload, &pol)
	pol["fail_mode"] = "GRACE"
	pol["valid_until"] = int64(9999999999)
	p.Policy.Payload, _ = json.Marshal(pol)
	f.writeJSON("state.json", p)
	st2, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Policy() != nil {
		t.Fatal("tampered cached policy accepted")
	}
}

func TestInstallExitPasswordAndF8Exit(t *testing.T) {
	s, f, db := setup(t)
	enrollStation(t, s, f)
	st, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	st.Log = log.New(io.Discard, "", 0)
	if err := st.SetLocalExitPassword("123"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := st.SetLocalExitPassword("install-pw"); err != nil {
		t.Fatal(err)
	}
	if err := st.ExitKiosk("wrong"); !errors.Is(err, ErrBadExitPassword) {
		t.Fatal(err)
	}
	if err := st.ExitKiosk("install-pw"); err != nil || !st.Snapshot().Maintenance {
		t.Fatalf("exit: %v %+v", err, st.Snapshot())
	}
	// first connection pushes the install-time password (hash only) to the server
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go st.Run(ctx)
	eventually(t, "install password synced", func() bool {
		var e store.ExitPassword
		db.WithTx(context.Background(), func(x *store.Tx) error { e, _ = x.LocalExitPasswordFor("LAB-01"); return nil })
		return e.Source == store.ExitSourceStation && passwd.Verify("install-pw", e.Hash)
	})
}

type fakeScreen struct {
	inputs chan screen.Input
}

var tinyJPEG = []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xFF, 0xD9}

func (f *fakeScreen) Frame(int, int) ([]byte, error) { return tinyJPEG, nil }
func (f *fakeScreen) Input(in screen.Input) error    { f.inputs <- in; return nil }
func (f *fakeScreen) LockInput(int) error              { return nil }

func TestScreenshotsAndRemote(t *testing.T) {
	s, f, db := setup(t)
	ctx := context.Background()
	enrollStation(t, s, f)
	st, _ := run(t, f)
	fs := &fakeScreen{inputs: make(chan screen.Input, 4)}
	st.Screen = fs
	eventually(t, "online", func() bool { return st.Snapshot().Mode == ModeOnline })

	cid, _ := s.h.Enqueue(ctx, "LAB-01", protocol.CmdScreenshot, nil, time.Minute, "admin:1")
	eventually(t, "screenshot stored", func() bool {
		var n int
		db.WithTx(ctx, func(x *store.Tx) error { l, _ := x.Screenshots("LAB-01", 10); n = len(l); return nil })
		return n == 1
	})
	eventually(t, "command success", func() bool {
		var c store.CommandRow
		db.WithTx(ctx, func(x *store.Tx) error { c, _ = x.CommandByID(cid); return nil })
		return c.Status == store.CmdSuccess
	})

	// view-only: frames flow, input is refused
	rv, err := s.h.StartRemote(ctx, "LAB-01", 1, "view", "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case fr := <-rv.Frames:
		if fr[0] != 0xFF {
			t.Fatal("frame")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no frames")
	}
	eventually(t, "shell sees remote", func() bool { return st.Snapshot().RemoteActive })
	if err := s.h.RemoteInput(rv, json.RawMessage(`{"type":"move","x":0.5,"y":0.5}`)); err == nil {
		t.Fatal("input accepted on a view session")
	}
	s.h.StopRemote(ctx, rv.ID, "")
	eventually(t, "remote stopped on station", func() bool { return !st.Snapshot().RemoteActive })

	// control: input reaches the screen; a forged remote id does not
	rc, _ := s.h.StartRemote(ctx, "LAB-01", 1, "control", "")
	eventually(t, "control active", func() bool { return st.Snapshot().RemoteLevel == "control" })
	s.h.RemoteInput(rc, json.RawMessage(`{"type":"down","x":0.1,"y":0.2,"button":0}`))
	select {
	case in := <-fs.inputs:
		if in.Type != "down" || in.X != 0.1 {
			t.Fatalf("%+v", in)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("input not delivered")
	}
	if err := st.remoteInput(protocol.RemoteInputBody{RemoteID: "forged", Input: json.RawMessage(`{"type":"move"}`)}); err == nil {
		t.Fatal("forged remote id accepted")
	}
	s.h.StopRemote(ctx, rc.ID, "")
}

func TestUpdateFromServerAndRollback(t *testing.T) {
	s, f, db := setup(t)
	ctx := context.Background()
	// a downloaded package on the server: <data>/updates/9.9.9/{manifest.json, kiosk-service.exe}
	newExe := []byte("MZ new service")
	vdir := filepath.Join(s.h.DataDir, "updates", "9.9.9")
	os.MkdirAll(vdir, 0o700)
	os.WriteFile(filepath.Join(vdir, "kiosk-service.exe"), newExe, 0o600)
	sum := sha256.Sum256(newExe)
	man := updates.Manifest{Version: "9.9.9", Files: map[string]string{"kiosk-service.exe": hex.EncodeToString(sum[:])}}
	mb, _ := json.Marshal(man)
	os.WriteFile(filepath.Join(vdir, "manifest.json"), mb, 0o600)

	enrollStation(t, s, f)
	install := t.TempDir()
	os.WriteFile(filepath.Join(install, "kiosk-service.exe"), []byte("MZ old service"), 0o755)
	st, _ := run(t, f)
	st.InstallDir = install
	restarted := make(chan bool, 1)
	st.Restart = func() { restarted <- true }
	eventually(t, "online", func() bool { return st.Snapshot().Mode == ModeOnline })

	// a forged hash in the (signed) command is caught by the station's check
	bad := protocol.UpdateParams{Version: "9.9.9", Files: map[string]string{"kiosk-service.exe": strings.Repeat("0", 64)}}
	cb, _ := s.h.Enqueue(ctx, "LAB-01", protocol.CmdUpdateAgent, bad, time.Minute, "admin:1")
	eventually(t, "mismatch reported", func() bool {
		var c store.CommandRow
		db.WithTx(ctx, func(x *store.Tx) error { c, _ = x.CommandByID(cb); return nil })
		return c.Status == store.CmdFailed && c.Result == "hash_mismatch"
	})
	if b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe")); string(b) != "MZ old service" {
		t.Fatal("bad update touched the install")
	}

	s.h.Enqueue(ctx, "LAB-01", protocol.CmdUpdateAgent, protocol.UpdateParams{Version: man.Version, Files: man.Files}, time.Minute, "admin:1")
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("no restart after update")
	}
	if b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe")); string(b) != "MZ new service" {
		t.Fatal("not swapped")
	}
	if b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe.old")); string(b) != "MZ old service" {
		t.Fatal("old not kept")
	}
	// the new version never connects: after MaxTrialStarts starts it rolls back
	for i := 0; i < MaxTrialStarts; i++ {
		if rb, _ := CheckUpdateTrial(f, install); rb {
			t.Fatalf("rolled back too early (%d)", i)
		}
	}
	if rb, err := CheckUpdateTrial(f, install); !rb || err != nil {
		t.Fatalf("no rollback: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe")); string(b) != "MZ old service" {
		t.Fatal("rollback did not restore the old exe")
	}
}

func TestInstallFromConfigFile(t *testing.T) {
	s, f, db := setup(t)
	ctx := context.Background()
	key, _ := s.id.NewInstallKey(ctx, "test", time.Hour, 10, nil, "")
	fp := sha256.Sum256(s.id.CA.DER)
	cfgJSON, _ := json.Marshal(map[string]any{"server": s.addr, "ca_fingerprint": hex.EncodeToString(fp[:]), "install_key": key,
		"station_prefix": "PC-", "static_ip": map[string]any{"enabled": true, "first": "192.168.1.101"}})
	path := filepath.Join(t.TempDir(), "kiosk-station.json")
	os.WriteFile(path, cfgJSON, 0o600)
	c, err := LoadInstallConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if ip, _ := c.IPFor(5); ip != "192.168.1.105" {
		t.Fatalf("ip %s", ip)
	}
	if _, err := c.IPFor(200); err == nil {
		t.Fatal("ip outside the subnet accepted")
	}
	id, err := InstallWithConfig(ctx, f, c, 5)
	if err != nil || id != "PC-05" {
		t.Fatalf("%s %v", id, err)
	}
	db.WithTx(ctx, func(x *store.Tx) error {
		st, _ := x.StationByID("PC-05")
		if st.DisplayName != "עמדה 5" || st.CertFingerprint == "" {
			t.Fatalf("%+v", st)
		}
		return nil
	})
	st, _ := run(t, f)
	eventually(t, "online", func() bool { return st.Snapshot().Mode == ModeOnline && st.StationID() == "PC-05" })
	bad := strings.Replace(string(cfgJSON), hex.EncodeToString(fp[:]), strings.Repeat("0", 64), 1)
	os.WriteFile(path, []byte(bad), 0o600)
	c2, _ := LoadInstallConfig(path)
	if _, err := InstallWithConfig(ctx, Files{Dir: t.TempDir()}, c2, 6); err == nil {
		t.Fatal("wrong CA fingerprint accepted")
	}
}

type powerSpy struct {
	NopActions
	reboots int
}

func (p *powerSpy) Power(reboot bool) error { p.reboots++; return nil }

func TestRebootAfterNetworkLossWithoutLoop(t *testing.T) {
	s, f, _ := setup(t)
	enrollStation(t, s, f)
	st, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	st.Log = log.New(io.Discard, "", 0)
	spy := &powerSpy{}
	st.Actions = spy
	base := time.Now()
	now := base
	st.Now = func() time.Time { return now }
	st.lostAt = base // service just started, server not reachable

	now = base.Add(179 * time.Second)
	st.Tick()
	if spy.reboots != 0 {
		t.Fatal("rebooted before 3 minutes")
	}
	now = base.Add(181 * time.Second)
	st.Tick()
	if spy.reboots != 1 {
		t.Fatal("no reboot after 3 minutes without the server")
	}
	// after "rebooting" the server is still down: no reboot loop
	st2, _ := Open(f)
	st2.Log, st2.Actions, st2.Now = st.Log, spy, func() time.Time { return now }
	now = now.Add(5 * time.Minute)
	st2.lostAt = now.Add(-4 * time.Minute)
	st2.Tick()
	if spy.reboots != 1 {
		t.Fatal("reboot loop while the server is down")
	}
	// an hour later it may try once more; never more than 3 a day
	for i := 0; i < 5; i++ {
		now = now.Add(61 * time.Minute)
		st2.lostAt = now.Add(-4 * time.Minute)
		st2.Tick()
	}
	if spy.reboots != MaxNetReboots {
		t.Fatalf("reboots %d, want max %d", spy.reboots, MaxNetReboots)
	}
	// maintenance: never
	st3, _ := Open(f)
	st3.Log, st3.Actions = st.Log, spy
	later := now.Add(48 * time.Hour)
	st3.Now = func() time.Time { return later }
	st3.p.MaintUntil = later.Unix() + 600
	st3.lostAt = later.Add(-10 * time.Minute)
	st3.Tick()
	if spy.reboots != MaxNetReboots {
		t.Fatal("rebooted in maintenance")
	}
}

func TestAutoUpdateOnlyRightAfterStart(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		t.Run(map[bool]string{true: "just started", false: "running for long"}[fresh], func(t *testing.T) {
			s, f, db := setup(t)
			ctx := context.Background()
			newExe := []byte("MZ v9")
			vdir := filepath.Join(s.h.DataDir, "updates", "9.9.9")
			os.MkdirAll(vdir, 0o700)
			os.WriteFile(filepath.Join(vdir, "kiosk-service.exe"), newExe, 0o600)
			sum := sha256.Sum256(newExe)
			mb, _ := json.Marshal(updates.Manifest{Version: "9.9.9", Files: map[string]string{"kiosk-service.exe": hex.EncodeToString(sum[:])}})
			os.WriteFile(filepath.Join(vdir, "manifest.json"), mb, 0o600)
			enrollStation(t, s, f)
			install := t.TempDir()
			os.WriteFile(filepath.Join(install, "kiosk-service.exe"), []byte("MZ v1"), 0o755)

			st, err := Open(f)
			if err != nil {
				t.Fatal(err)
			}
			st.Log, st.Version, st.InstallDir = log.New(io.Discard, "", 0), "1.0.0", install
			if !fresh {
				st.started = time.Now().Add(-time.Hour)
			}
			restarted := make(chan bool, 1)
			st.Restart = func() { restarted <- true }
			rctx, cancel := context.WithCancel(ctx)
			defer cancel()
			go st.Run(rctx)
			var cmd store.CommandRow
			eventually(t, "auto update offered and answered", func() bool {
				db.WithTx(ctx, func(x *store.Tx) error {
					l, _ := x.RecentCommands("LAB-01", 5)
					for _, c := range l {
						if c.Type == protocol.CmdUpdateAgent {
							cmd = c
						}
					}
					return nil
				})
				return cmd.Status == store.CmdSuccess
			})
			b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe"))
			if fresh {
				select {
				case <-restarted:
				case <-time.After(5 * time.Second):
					t.Fatal("no restart")
				}
				if string(b) != "MZ v9" {
					t.Fatal("not updated right after start")
				}
			} else {
				if string(b) != "MZ v1" || cmd.Result != "deferred until restart" {
					t.Fatalf("a long-running station must wait for its restart: %q %q", b, cmd.Result)
				}
				// "restart": a new service process picks up the deferred update on connect,
				// even with the auto-update switch off
				cancel()
				time.Sleep(300 * time.Millisecond)
				db.WithTx(ctx, func(x *store.Tx) error { return x.SetFeature(store.FeatAutoUpdate, false) })
				st2, _ := Open(f)
				st2.Log, st2.Version, st2.InstallDir = st.Log, "1.0.0", install
				st2.Restart = func() { restarted <- true }
				r2, c2 := context.WithCancel(ctx)
				defer c2()
				go st2.Run(r2)
				select {
				case <-restarted:
				case <-time.After(10 * time.Second):
					t.Fatal("deferred update not applied at restart")
				}
				if b, _ := os.ReadFile(filepath.Join(install, "kiosk-service.exe")); string(b) != "MZ v9" {
					t.Fatal("not updated at restart")
				}
			}
		})
	}
}

func TestRunScript(t *testing.T) {
	s, f, db := setup(t)
	ctx := context.Background()
	enrollStation(t, s, f)
	st, _ := run(t, f)
	eventually(t, "online", func() bool { return st.Snapshot().Mode == ModeOnline && st.Policy() != nil })
	result := func(id string) store.CommandRow {
		var c store.CommandRow
		eventually(t, "command done", func() bool {
			db.WithTx(ctx, func(x *store.Tx) error { c, _ = x.CommandByID(id); return nil })
			return c.Status == store.CmdSuccess || c.Status == store.CmdFailed
		})
		return c
	}
	params := map[string]any{"script": "Write-Output ('kiosk-' + (2+3))", "timeout_sec": 60}
	// switch off: the station refuses even a correctly signed command
	id, _ := s.h.Enqueue(ctx, "LAB-01", protocol.CmdRunScript, params, time.Minute, "admin:1")
	if c := result(id); c.Status != store.CmdFailed || c.Result != "scripts_disabled" {
		t.Fatalf("off: %+v", c)
	}
	db.WithTx(ctx, func(x *store.Tx) error { return x.SetFeature(store.FeatRemoteScripts, true) })
	s.h.RefreshPolicy("LAB-01")
	eventually(t, "policy with scripts on", func() bool { p := st.Policy(); return p != nil && p.Features["remote_scripts"] })
	id, _ = s.h.Enqueue(ctx, "LAB-01", protocol.CmdRunScript, params, time.Minute, "admin:1")
	if c := result(id); c.Status != store.CmdSuccess || c.Result != "kiosk-5" {
		t.Fatalf("real PowerShell: %+v", c)
	}
}
