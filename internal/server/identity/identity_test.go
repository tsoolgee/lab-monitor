package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

var ctx = context.Background()

func setup(t *testing.T) (*store.Store, *Identity) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	return st, id
}

func enroll(t *testing.T, id *Identity, sid string) (Enrollment, tls.Certificate) {
	t.Helper()
	tok, err := id.NewEnrollmentToken(ctx, sid, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, csr, err := pki.NewStationKey("whatever-the-station-claims")
	if err != nil {
		t.Fatal(err)
	}
	e, err := id.Enroll(ctx, tok, sid, "", csr, "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.X509KeyPair([]byte(e.CertPEM), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return e, c
}

func TestLoadIsStable(t *testing.T) {
	st, id := setup(t)
	id2, err := Load(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if pki.Fingerprint(id.CA.DER) != pki.Fingerprint(id2.CA.DER) || id.Signer.KeyID != id2.Signer.KeyID {
		t.Fatal("keys changed across reload")
	}
}

func TestTokenOneTimeAndExpiry(t *testing.T) {
	st, id := setup(t)
	tok, _ := id.NewEnrollmentToken(ctx, "LAB-01", nil, "")
	_, csr, _ := pki.NewStationKey("LAB-01")
	if _, err := id.Enroll(ctx, tok, "LAB-02", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("wrong station accepted: %v", err)
	}
	// the failed attempt rolled back, so the token is still unused
	if _, err := id.Enroll(ctx, tok, "LAB-01", "", csr, ""); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := id.Enroll(ctx, tok, "LAB-01", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("token reused: %v", err)
	}
	tok2, _ := id.NewEnrollmentToken(ctx, "LAB-01", nil, "")
	later := st.Now().Add(TokenTTL + time.Minute)
	st.Now = func() time.Time { return later }
	if _, err := id.Enroll(ctx, tok2, "", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("expired token accepted: %v", err)
	}
	// lowercase / spaces are forgiven when typing the token
	st.Now = time.Now
	tok3, _ := id.NewEnrollmentToken(ctx, "LAB-01", nil, "")
	if _, err := id.Enroll(ctx, " "+lower(tok3)+" ", "", "", csr, ""); err != nil {
		t.Fatalf("normalized token: %v", err)
	}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func TestMTLSAndRevocation(t *testing.T) {
	st, id := setup(t)
	e, cert := enroll(t, id, "LAB-01")
	if e.StationID != "LAB-01" {
		t.Fatal(e.StationID)
	}
	srvCert, err := id.ServerCert([]string{"127.0.0.1", "kiosk-server"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, err := id.Authenticate(r.Context(), r.TLS)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, sid)
	}))
	srv.TLS = pki.ServerTLS(id.CA, srvCert)
	srv.StartTLS()
	defer srv.Close()

	get := func(c *tls.Certificate) (int, string) {
		cfg, err := pki.StationTLS([]byte(e.CAPEM), c, "kiosk-server")
		if err != nil {
			t.Fatal(err)
		}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}}
		resp, err := cl.Get("https://kiosk-server/")
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := get(&cert); code != 200 || body != "LAB-01" {
		t.Fatalf("enrolled station: %d %s", code, body)
	}
	if code, _ := get(nil); code != 401 {
		t.Fatalf("no cert: %d", code)
	}
	// a certificate from a different CA is rejected in the handshake
	otherCA, _ := pki.NewCA(time.Now())
	k, csr, _ := pki.NewStationKey("LAB-01")
	forged, _ := otherCA.SignStationCSR(time.Now(), csr, "LAB-01")
	fc, _ := tls.X509KeyPair(forged.PEM, k)
	if code, _ := get(&fc); code == 200 {
		t.Fatal("foreign CA accepted")
	}
	// renewal replaces the cert: the old one stops working
	k2, csr2, _ := pki.NewStationKey("LAB-01")
	ren, err := id.Renew(ctx, "LAB-01", csr2, "")
	if err != nil {
		t.Fatal(err)
	}
	newCert, _ := tls.X509KeyPair([]byte(ren.CertPEM), k2)
	if code, _ := get(&cert); code != 401 {
		t.Fatalf("old cert after renew: %d", code)
	}
	if code, _ := get(&newCert); code != 200 {
		t.Fatalf("new cert: %d", code)
	}
	if err := id.Revoke(ctx, "LAB-01", "1", ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(&newCert); code != 401 {
		t.Fatalf("revoked: %d", code)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		s, _ := x.StationByID("LAB-01")
		if s.Status != store.StationRevoked {
			t.Fatalf("status %s", s.Status)
		}
		if n, err := x.VerifyAudit(); err != nil || n < 5 {
			t.Fatalf("audit %d %v", n, err)
		}
		return nil
	})
}

func TestSigningKeysAndRotation(t *testing.T) {
	_, id := setup(t)
	e, _ := enroll(t, id, "LAB-01")
	ring, err := pki.KeyringFrom(e.SigningKeys...)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cmd := protocol.Command{ID: "c1", StationID: "LAB-01", IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 60, Nonce: "n1", Type: protocol.CmdLockStation, IssuedBy: "admin:1"}
	s, _ := id.Signer.Sign(protocol.TagCommand, cmd)
	if _, err := protocol.VerifyCommand(ring, s, "LAB-01", protocol.NewReplayGuard(), now); err != nil {
		t.Fatal(err)
	}
	if err := id.RotateSigningKey(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	ring2, _ := pki.KeyringFrom(id.TrustedSigningKeys()...)
	cmd.ID, cmd.Nonce = "c2", "n2"
	s2, _ := id.Signer.Sign(protocol.TagCommand, cmd)
	g := protocol.NewReplayGuard()
	if _, err := protocol.VerifyCommand(ring2, s, "LAB-01", g, now); err != nil {
		t.Fatalf("old key during overlap: %v", err)
	}
	if _, err := protocol.VerifyCommand(ring2, s2, "LAB-01", g, now); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if _, err := protocol.VerifyCommand(ring, s2, "LAB-01", protocol.NewReplayGuard(), now); !errors.Is(err, protocol.ErrUnknownKey) {
		t.Fatalf("station without new key: %v", err)
	}
}

func TestInstallKey(t *testing.T) {
	st, id := setup(t)
	key, err := id.NewInstallKey(ctx, "חדר א", 7*24*time.Hour, 2, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	_, csr, _ := pki.NewStationKey("x")
	if _, err := id.Enroll(ctx, key, "bad id!", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("invalid station id: %v", err)
	}
	e, err := id.Enroll(ctx, lower(key), "PC-05", "עמדה 5", csr, "")
	if err != nil || e.StationID != "PC-05" {
		t.Fatalf("install key: %+v %v", e, err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		s, err := x.StationByID("PC-05")
		if err != nil || s.DisplayName != "עמדה 5" || s.CertFingerprint == "" {
			t.Fatalf("station created: %+v %v", s, err)
		}
		return nil
	})
	// reinstall of the same station: allowed, flagged
	if _, err := id.Enroll(ctx, key, "PC-05", "", csr, ""); err != nil {
		t.Fatal(err)
	}
	// use limit reached (2)
	if _, err := id.Enroll(ctx, key, "PC-06", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("use limit: %v", err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		ev, _ := x.RecentSecurityEvents(false, 5)
		if len(ev) == 0 || ev[0].Kind != "station_reenrolled" {
			t.Fatalf("reinstall not flagged: %+v", ev)
		}
		ks, _ := x.ListInstallKeys()
		if len(ks) != 1 || ks[0].Uses != 2 {
			t.Fatalf("%+v", ks)
		}
		return x.RevokeInstallKey(ks[0].ID)
	})
	key2, _ := id.NewInstallKey(ctx, "", time.Hour, 5, nil, "")
	later := time.Now().Add(2 * time.Hour)
	st.Now = func() time.Time { return later }
	if _, err := id.Enroll(ctx, key2, "PC-07", "", csr, ""); !errors.Is(err, store.ErrBadToken) {
		t.Fatalf("expired key: %v", err)
	}
}
