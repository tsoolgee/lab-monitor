package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/httpapi"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
)

type rig struct {
	t   *testing.T
	st  *store.Store
	id  *identity.Identity
	h   *Hub
	srv *httptest.Server
	ca  []byte
}

func newRig(t *testing.T) *rig {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := identity.Load(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, id, accounting.New(st))
	mux := http.NewServeMux()
	httpapi.StationRoutes(mux, id, h.ServeStation)
	srv := httptest.NewUnstartedServer(mux)
	cert, _ := id.ServerCert([]string{"kiosk-server"})
	srv.TLS = pki.ServerTLS(id.CA, cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &rig{t: t, st: st, id: id, h: h, srv: srv, ca: id.CA.CertPEM()}
}

func (r *rig) client(cert *tls.Certificate) *http.Client {
	cfg, _ := pki.StationTLS(r.ca, cert, "kiosk-server")
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", r.srv.Listener.Addr().String())
		}}}
}

// enrollHTTP goes through the real enrollment endpoint like the installer will.
func (r *rig) enrollHTTP(sid string) (tls.Certificate, identity.Enrollment) {
	tok, err := r.id.NewEnrollmentToken(context.Background(), sid, nil, "")
	if err != nil {
		r.t.Fatal(err)
	}
	key, csr, _ := pki.NewStationKey(sid)
	body, _ := json.Marshal(httpapi.EnrollRequest{Token: tok, StationID: sid, CSRPEM: string(csr)})
	resp, err := r.client(nil).Post("https://kiosk-server/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		r.t.Fatalf("enroll: %v %v", resp, err)
	}
	var e identity.Enrollment
	json.NewDecoder(resp.Body).Decode(&e)
	resp.Body.Close()
	c, err := tls.X509KeyPair([]byte(e.CertPEM), key)
	if err != nil {
		r.t.Fatal(err)
	}
	return c, e
}

type station struct {
	t    *testing.T
	ws   *websocket.Conn
	ring protocol.Keyring
	n    int
}

func (r *rig) dial(cert tls.Certificate) (*station, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "wss://kiosk-server/api/v1/station/ws", &websocket.DialOptions{HTTPClient: r.client(&cert)})
	if err != nil {
		return nil, err
	}
	return &station{t: r.t, ws: ws}, nil
}

func (s *station) send(typ string, body any) string {
	s.n++
	id := string(rune('a' + s.n%26))
	m, _ := protocol.NewMsg(typ, id, body)
	b, _ := json.Marshal(m)
	if err := s.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		s.t.Fatal(err)
	}
	return id
}

// next returns the next message of type typ (skipping others).
func (s *station) next(typ string) protocol.Msg {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, b, err := s.ws.Read(ctx)
		if err != nil {
			s.t.Fatalf("waiting for %s: %v", typ, err)
		}
		var m protocol.Msg
		json.Unmarshal(b, &m)
		if m.Type == typ {
			return m
		}
	}
}

func (s *station) reply(id string) protocol.Msg {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, b, err := s.ws.Read(ctx)
		if err != nil {
			s.t.Fatalf("waiting for reply %s: %v", id, err)
		}
		var m protocol.Msg
		json.Unmarshal(b, &m)
		if m.ID == id && (m.Type == protocol.MsgReply || m.Type == protocol.MsgError) {
			return m
		}
	}
}

func okIntegrity() protocol.Integrity {
	return protocol.Integrity{ServiceHashOK: true, ShellHashOK: true, FirewallOK: true, ProxyOK: true, GPOOK: true}
}

func TestEndToEnd(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	h, _ := passwd.Hash("pw", passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	r.st.WithTx(ctx, func(x *store.Tx) error {
		uid, err := x.CreateUser("123", h, store.UserFields{DisplayName: "רות", Active: true})
		if err != nil {
			return err
		}
		x.SetFeature(store.FeatLobby, false)
		pid, _ := x.CreatePolicy("base", `{"apps":[{"kind":"path","value":"c:\\program files\\word\\"}],"allow_urls":["wikipedia.org"]}`, nil)
		x.Assign(store.TargetGlobal, "", pid, 0)
		_, err = x.ApplyLedger(store.LedgerEntry{UserID: uid, DeltaTime: 3600, Reason: store.ReasonTopup})
		return err
	})

	cert, enr := r.enrollHTTP("LAB-01")
	s, err := r.dial(cert)
	if err != nil {
		t.Fatal(err)
	}
	var w protocol.WelcomeBody
	json.Unmarshal(s.next(protocol.MsgWelcome).Body, &w)
	if w.StationID != "LAB-01" || w.HeartbeatSec != 5 || len(w.SigningKeys) == 0 {
		t.Fatalf("welcome %+v", w)
	}
	s.ring, _ = pki.KeyringFrom(enr.SigningKeys...)

	var signed protocol.Signed
	json.Unmarshal(s.next(protocol.MsgPolicy).Body, &signed)
	pol, err := protocol.VerifyPolicy(s.ring, signed, "LAB-01", 0)
	if err != nil || len(pol.Apps.Apps) != 1 || pol.AllowURLs[0] != "wikipedia.org" || !pol.Apps.EnforceBlock || pol.UserID != 0 {
		t.Fatalf("policy %+v %v", pol, err)
	}

	s.send(protocol.MsgHeartbeat, protocol.HeartbeatBody{Seq: 1, PolicyVersion: pol.Version, Integrity: okIntegrity(), Network: protocol.Network{MAC: "AA:BB"}})
	// bad password -> structured error code
	id := s.send(protocol.MsgLogin, protocol.LoginBody{NationalID: "123", Password: "nope"})
	var eb protocol.ErrorBody
	json.Unmarshal(s.reply(id).Body, &eb)
	if eb.Code != "bad_credentials" {
		t.Fatalf("bad login: %+v", eb)
	}
	id = s.send(protocol.MsgLogin, protocol.LoginBody{NationalID: "123", Password: "pw"})
	m := s.reply(id)
	var lr accounting.LoginResult
	json.Unmarshal(m.Body, &lr)
	if m.Type != protocol.MsgReply || lr.SessionID == "" || lr.AllowedSec != 3600 {
		t.Fatalf("login %s %s", m.Type, m.Body)
	}
	// a new policy, now for the user, with a higher version
	json.Unmarshal(s.next(protocol.MsgPolicy).Body, &signed)
	pol2, err := protocol.VerifyPolicy(s.ring, signed, "LAB-01", pol.Version)
	if err != nil || pol2.UserID != lr.UserID {
		t.Fatalf("user policy %+v %v", pol2, err)
	}

	// heartbeat with the session -> tick
	time.Sleep(1100 * time.Millisecond)
	s.send(protocol.MsgHeartbeat, protocol.HeartbeatBody{Seq: 2, Session: &protocol.SessionReport{SessionID: lr.SessionID}, Integrity: okIntegrity()})
	var tb protocol.TickBody
	json.Unmarshal(s.next(protocol.MsgTick).Body, &tb)
	if tb.Ended || tb.AllowedSec >= 3600 || tb.AllowedSec < 3590 {
		t.Fatalf("tick %+v", tb)
	}

	// admin command -> signed, verified, ACK -> RESULT
	cid, err := r.h.Enqueue(ctx, "LAB-01", protocol.CmdSendMessage, map[string]string{"text": "שלום"}, time.Minute, "admin:1")
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(s.next(protocol.MsgCommand).Body, &signed)
	cmd, err := protocol.VerifyCommand(s.ring, signed, "LAB-01", protocol.NewReplayGuard(), time.Now())
	if err != nil || cmd.ID != cid || cmd.Type != protocol.CmdSendMessage {
		t.Fatalf("command %+v %v", cmd, err)
	}
	s.send(protocol.MsgAck, protocol.AckBody{CommandID: cid, Status: protocol.AckReceived})
	s.send(protocol.MsgAck, protocol.AckBody{CommandID: cid, Status: protocol.AckSuccess, Result: "shown"})
	// a replayed heartbeat seq is ignored and flagged
	s.send(protocol.MsgHeartbeat, protocol.HeartbeatBody{Seq: 2, Integrity: okIntegrity()})
	id = s.send(protocol.MsgLogout, protocol.LogoutBody{SessionID: lr.SessionID})
	if m := s.reply(id); m.Type != protocol.MsgReply {
		t.Fatalf("logout %s", m.Body)
	}
	json.Unmarshal(s.next(protocol.MsgPolicy).Body, &signed)

	r.st.WithTx(ctx, func(x *store.Tx) error {
		c, _ := x.CommandByID(cid)
		if c.Status != store.CmdSuccess || c.Result != "shown" {
			t.Fatalf("command row %+v", c)
		}
		sess, _ := x.SessionByID(lr.SessionID)
		if sess.State != store.SessClosed || sess.EndReason != store.EndLogout {
			t.Fatalf("session %+v", sess)
		}
		ev, _ := x.RecentSecurityEvents(false, 10)
		if len(ev) != 1 || ev[0].Kind != "heartbeat_replay" {
			t.Fatalf("events %+v", ev)
		}
		st, _ := x.StationByID("LAB-01")
		if st.Status != store.StationOnline || st.MAC != "AA:BB" {
			t.Fatalf("station %+v", st)
		}
		if _, err := x.VerifyAudit(); err != nil {
			t.Fatal(err)
		}
		return nil
	})

	// tamper: failed integrity -> alert + automatic lock command
	s.send(protocol.MsgHeartbeat, protocol.HeartbeatBody{Seq: 3, Integrity: protocol.Integrity{ServiceHashOK: true, ShellHashOK: true, FirewallOK: false, ProxyOK: true, GPOOK: true}})
	json.Unmarshal(s.next(protocol.MsgCommand).Body, &signed)
	cmd, _ = protocol.VerifyCommand(s.ring, signed, "LAB-01", protocol.NewReplayGuard(), time.Now())
	if cmd.Type != protocol.CmdLockStation {
		t.Fatalf("tamper lock: %+v", cmd)
	}

	// revocation: the connection is refused afterwards
	s.ws.Close(websocket.StatusNormalClosure, "")
	r.id.Revoke(ctx, "LAB-01", "1", "")
	if _, err := r.dial(cert); err == nil {
		t.Fatal("revoked station connected")
	}
}

func TestOfflineQueueAndStatus(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	cert, _ := r.enrollHTTP("LAB-02")
	// command issued while offline is queued and delivered on connect (FR-C7)
	cid, err := r.h.Enqueue(ctx, "LAB-02", protocol.CmdLockStation, nil, time.Minute, "admin:1")
	if err != nil {
		t.Fatal(err)
	}
	expired, _ := r.h.Enqueue(ctx, "LAB-02", protocol.CmdRebootHost, nil, 0, "admin:1")
	r.st.Now = func() time.Time { return time.Now().Add(2 * time.Second) }
	r.h.Sweep(ctx)
	s, err := r.dial(cert)
	if err != nil {
		t.Fatal(err)
	}
	s.next(protocol.MsgWelcome)
	var signed protocol.Signed
	json.Unmarshal(s.next(protocol.MsgCommand).Body, &signed)
	var c protocol.Command
	json.Unmarshal(signed.Payload, &c)
	if c.ID != cid {
		t.Fatalf("got %s want %s", c.ID, cid)
	}
	s.send(protocol.MsgHeartbeat, protocol.HeartbeatBody{Seq: 1, Integrity: okIntegrity()})
	time.Sleep(200 * time.Millisecond)
	r.h.Sweep(ctx)
	r.st.WithTx(ctx, func(x *store.Tx) error {
		e, _ := x.CommandByID(expired)
		if e.Status != store.CmdExpired {
			t.Fatalf("expired command %s", e.Status)
		}
		st, _ := x.StationByID("LAB-02")
		if st.Status != store.StationOnline {
			t.Fatalf("status %s", st.Status)
		}
		return nil
	})
	// 20 s without heartbeat -> Degraded, 40 s -> Offline
	r.st.Now = func() time.Time { return time.Now().Add(20 * time.Second) }
	r.h.Sweep(ctx)
	r.st.WithTx(ctx, func(x *store.Tx) error {
		st, _ := x.StationByID("LAB-02")
		if st.Status != store.StationDegraded {
			t.Fatalf("status %s", st.Status)
		}
		return nil
	})
	r.st.Now = func() time.Time { return time.Now().Add(40 * time.Second) }
	r.h.Sweep(ctx)
	r.st.WithTx(ctx, func(x *store.Tx) error {
		st, _ := x.StationByID("LAB-02")
		if st.Status != store.StationOffline {
			t.Fatalf("status %s", st.Status)
		}
		return nil
	})
}

func TestNoClientCertRejected(t *testing.T) {
	r := newRig(t)
	resp, err := r.client(nil).Get("https://kiosk-server/api/v1/station/ws")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 401 {
		t.Fatal(resp.StatusCode)
	}
	resp, _ = r.client(nil).Post("https://kiosk-server/api/v1/enroll", "application/json", bytes.NewReader([]byte(`{"token":"x","csr_pem":""}`)))
	if resp.StatusCode != 403 {
		t.Fatal("bad token", resp.StatusCode)
	}
}
