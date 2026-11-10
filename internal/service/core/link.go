package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
)

// link is one live WebSocket connection to the server.
type link struct {
	ws      *websocket.Conn
	ctx     context.Context
	cancel  context.CancelFunc
	out     chan protocol.Msg
	mu      sync.Mutex
	waiting map[string]chan protocol.Msg
	nextID  atomic.Int64
}

func (l *link) send(typ, id string, body any) {
	m, err := protocol.NewMsg(typ, id, body)
	if err != nil {
		return
	}
	select {
	case l.out <- m:
	case <-l.ctx.Done():
	}
}

// request sends a message and waits for the reply with the same ID.
func (l *link) request(ctx context.Context, typ string, body any) (json.RawMessage, error) {
	id := "r" + itoa(l.nextID.Add(1))
	ch := make(chan protocol.Msg, 1)
	l.mu.Lock()
	l.waiting[id] = ch
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.waiting, id)
		l.mu.Unlock()
	}()
	l.send(typ, id, body)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case m := <-ch:
		if m.Type == protocol.MsgError {
			var e protocol.ErrorBody
			json.Unmarshal(m.Body, &e)
			return nil, &RemoteError{Code: e.Code, Station: e.Station, CanTakeover: e.CanTakeover}
		}
		return m.Body, nil
	case <-ctx.Done():
		return nil, ErrOffline
	case <-l.ctx.Done():
		return nil, ErrOffline
	}
}

func itoa(n int64) string { return big.NewInt(n).String() }

// Run keeps the station connected to the server until ctx ends, reconnecting
// with backoff, and runs the local 1-second clock.
func (s *Station) Run(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Tick()
			}
		}
	}()
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := s.connectOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		s.Log.Printf("link: %v", err)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(backoff/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff + time.Duration(j.Int64())):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (s *Station) dialer() (*http.Client, error) {
	cert, ca, _, err := s.files.LoadIdentity()
	if err != nil {
		return nil, err
	}
	cfg, err := pki.StationTLS(ca, &cert, s.cfg.serverName())
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg,
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, n, s.cfg.Server)
		}}}, nil
}

func (s *Station) connectOnce(ctx context.Context) error {
	cl, err := s.dialer()
	if err != nil {
		return err
	}
	dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
	ws, _, err := websocket.Dial(dctx, "wss://"+s.cfg.serverName()+"/api/v1/station/ws", &websocket.DialOptions{HTTPClient: cl})
	dcancel()
	if err != nil {
		return err
	}
	ws.SetReadLimit(4 << 20)
	lctx, cancel := context.WithCancel(ctx)
	l := &link{ws: ws, ctx: lctx, cancel: cancel, out: make(chan protocol.Msg, 64), waiting: map[string]chan protocol.Msg{}}
	defer func() {
		cancel()
		ws.Close(websocket.StatusNormalClosure, "")
		s.mu.Lock()
		if s.link == l {
			s.link, s.connected, s.lostAt = nil, false, s.Now()
		}
		s.mu.Unlock()
		s.changed()
	}()
	go func() { // writer
		for {
			select {
			case <-lctx.Done():
				return
			case m := <-l.out:
				b, _ := json.Marshal(m)
				wctx, c := context.WithTimeout(lctx, 10*time.Second)
				err := ws.Write(wctx, websocket.MessageText, b)
				c()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	welcome := make(chan protocol.WelcomeBody, 1)
	readErr := make(chan error, 1)
	go func() { readErr <- s.reader(l, welcome) }()

	var w protocol.WelcomeBody
	select {
	case w = <-welcome:
	case err := <-readErr:
		return err
	case <-time.After(15 * time.Second):
		return errors.New("no welcome from server")
	}
	if w.StationID != s.cfg.StationID {
		return errors.New("server greeted another station id")
	}
	// the server is authenticated (pinned CA + mTLS), so its current key list is trusted
	if ring, err := pki.KeyringFrom(w.SigningKeys...); err == nil && len(ring) > 0 {
		s.mu.Lock()
		s.keyring, s.keys = ring, w.SigningKeys
		s.mu.Unlock()
		s.files.SaveSigningKeys(w.SigningKeys)
	}
	s.mu.Lock()
	s.link, s.connected = l, true
	sess := s.p.Session
	pending := s.p.PendingExit != nil
	usage := map[string]int64{}
	for k, v := range s.p.OfflineUsage {
		usage[k] = v
	}
	if sess != nil && sess.OfflineFrom > 0 {
		// reconnected within GRACE: the server has closed the session meanwhile
		// (station_offline); report the offline time and end it locally too
		usage[sess.ID] += s.Now().Unix() - sess.OfflineFrom
	}
	s.mu.Unlock()
	s.changed()
	s.Log.Printf("connected to %s as %s", s.cfg.Server, s.cfg.StationID)
	s.confirmUpdate()
	s.netConnected()
	go s.applyDeferredUpdate()

	if sess != nil && sess.OfflineFrom > 0 {
		s.mu.Lock()
		if s.p.Session != nil && s.p.Session.ID == sess.ID {
			s.p.Session.OfflineFrom = 0 // counted in usage above
		}
		s.mu.Unlock()
		s.endSession("station_offline")
	}
	go s.reportOfflineUsage(l, usage)
	if pending {
		go s.pushExit(lctx, "local")
	}
	go s.renewIfNeeded(l)
	go s.periodicShots(lctx, time.Duration(w.ScreenshotEverySec)*time.Second)
	defer s.stopRemote("") // a remote session never outlives the connection

	hb := time.Duration(max(w.HeartbeatSec, 1)) * time.Second
	t := time.NewTicker(hb)
	defer t.Stop()
	var seq int64
	beat := func() {
		seq++
		s.mu.Lock()
		body := protocol.HeartbeatBody{Seq: seq, TS: s.Now().Unix(), ServiceVersion: s.Version, ShellStatus: "unknown",
			PolicyVersion: s.p.PolicyVer, Integrity: s.Integrity(), Network: localNetwork(s.cfg.Server)}
		if s.p.Session != nil {
			body.Session = &protocol.SessionReport{SessionID: s.p.Session.ID, ElapsedSec: s.Now().Unix() - s.p.Session.AllowedAt}
		}
		s.mu.Unlock()
		l.send(protocol.MsgHeartbeat, "", body)
	}
	beat()
	for {
		select {
		case <-lctx.Done():
			return errors.New("connection closed")
		case err := <-readErr:
			return err
		case <-t.C:
			beat()
		}
	}
}

func (s *Station) reportOfflineUsage(l *link, usage map[string]int64) {
	for sid, sec := range usage {
		if sec <= 0 {
			continue
		}
		_, err := l.request(l.ctx, protocol.MsgOfflineUsage, protocol.OfflineUsageBody{SessionID: sid, Seconds: sec})
		var re *RemoteError
		if err == nil || errors.As(err, &re) { // accepted, or refused for good (not found etc.)
			s.mu.Lock()
			delete(s.p.OfflineUsage, sid)
			s.saveLocked()
			s.mu.Unlock()
		}
	}
}

func (s *Station) renewIfNeeded(l *link) {
	cert, _, _, err := s.files.LoadIdentity()
	if err != nil || cert.Leaf == nil || time.Until(cert.Leaf.NotAfter) > pki.RenewBefore {
		return
	}
	keyPEM, csr, err := pki.NewStationKey(s.cfg.StationID)
	if err != nil {
		return
	}
	raw, err := l.request(l.ctx, protocol.MsgRenew, protocol.RenewBody{CSRPEM: string(csr)})
	if err != nil {
		s.Log.Printf("renew: %v", err)
		return
	}
	var e enrollment
	if json.Unmarshal(raw, &e) != nil || e.CertPEM == "" {
		return
	}
	if _, err := tls.X509KeyPair([]byte(e.CertPEM), keyPEM); err != nil {
		return
	}
	if err := s.files.SaveIdentity([]byte(e.CAPEM), []byte(e.CertPEM), keyPEM, e.SigningKeys); err != nil {
		s.Log.Printf("renew save: %v", err)
		return
	}
	s.Log.Printf("certificate renewed")
	l.cancel() // reconnect with the new certificate (the old one is no longer accepted)
}

func (s *Station) reader(l *link, welcome chan<- protocol.WelcomeBody) error {
	guard := protocol.NewReplayGuard()
	for {
		_, b, err := l.ws.Read(l.ctx)
		if err != nil {
			return err
		}
		var m protocol.Msg
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		switch m.Type {
		case protocol.MsgWelcome:
			var w protocol.WelcomeBody
			if json.Unmarshal(m.Body, &w) == nil {
				select {
				case welcome <- w:
				default:
				}
			}
		case protocol.MsgPolicy:
			var sg protocol.Signed
			if json.Unmarshal(m.Body, &sg) == nil {
				if err := s.applyPolicy(sg); err != nil {
					s.Log.Printf("policy rejected: %v", err)
					s.event("security", "critical", map[string]any{"kind": "policy_rejected", "error": err.Error()})
				}
			}
		case protocol.MsgCommand:
			var sg protocol.Signed
			if json.Unmarshal(m.Body, &sg) != nil {
				continue
			}
			s.mu.Lock()
			ring := s.keyring
			s.mu.Unlock()
			c, err := protocol.VerifyCommand(ring, sg, s.cfg.StationID, guard, s.Now())
			if err != nil {
				s.Log.Printf("command rejected: %v", err)
				s.event("security", "critical", map[string]any{"kind": "command_rejected", "error": err.Error()})
				continue
			}
			if s.seen(c.ID, c.ExpiresAt) { // already executed before a restart: just confirm
				l.send(protocol.MsgAck, "", protocol.AckBody{CommandID: c.ID, Status: protocol.AckSuccess, Result: "duplicate"})
				continue
			}
			l.send(protocol.MsgAck, "", protocol.AckBody{CommandID: c.ID, Status: protocol.AckReceived})
			go func(c protocol.Command) {
				l.send(protocol.MsgAck, "", protocol.AckBody{CommandID: c.ID, Status: protocol.AckExecuting})
				ok, res := s.execute(c)
				st := protocol.AckSuccess
				if !ok {
					st = protocol.AckFailed
				}
				l.send(protocol.MsgAck, "", protocol.AckBody{CommandID: c.ID, Status: st, Result: res})
			}(c)
		case protocol.MsgRemoteInput:
			var b protocol.RemoteInputBody
			if json.Unmarshal(m.Body, &b) == nil {
				s.remoteInput(b)
			}
		case protocol.MsgTick:
			var t protocol.TickBody
			if json.Unmarshal(m.Body, &t) == nil {
				s.applyTick(t)
			}
		case protocol.MsgReply, protocol.MsgError:
			l.mu.Lock()
			ch := l.waiting[m.ID]
			l.mu.Unlock()
			if ch != nil {
				ch <- m
			} else if m.Type == protocol.MsgError {
				s.Log.Printf("server error: %s", m.Body)
			}
		}
	}
}

// localNetwork reports the IP used to reach the server and that interface's MAC.
func localNetwork(server string) protocol.Network {
	c, err := net.DialTimeout("udp", server, time.Second)
	if err != nil {
		return protocol.Network{}
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP
	n := protocol.Network{IP: ip.String()}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if in, ok := a.(*net.IPNet); ok && in.IP.Equal(ip) {
				n.MAC = i.HardwareAddr.String()
			}
		}
	}
	return n
}
