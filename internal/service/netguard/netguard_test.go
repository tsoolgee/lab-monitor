package netguard

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestCheck(t *testing.T) {
	r := Rules{Enabled: true, Allow: []string{"wikipedia.org", "https://www.gov.il/he", "*.example.com"}, Block: []string{"bad.wikipedia.org"}}
	cases := []struct {
		host string
		port int
		ok   bool
		why  string
	}{
		{"wikipedia.org", 443, true, "allowed"}, {"he.wikipedia.org", 443, true, "allowed"}, {"HE.Wikipedia.ORG.", 443, true, "allowed"},
		{"notwikipedia.org", 443, false, "not_allowed"}, {"wikipedia.org.evil.com", 443, false, "not_allowed"},
		{"bad.wikipedia.org", 443, false, "blocked"}, {"x.bad.wikipedia.org", 443, false, "blocked"},
		{"www.gov.il", 443, true, "allowed"}, {"a.example.com", 80, true, "allowed"},
		{"wikipedia.org", 8443, false, "port"}, {"1.1.1.1", 443, false, "ip_literal"}, {"[::1]", 443, false, "ip_literal"},
		{"dns.google", 443, false, "doh"}, {"", 443, false, "no_host"},
	}
	for _, c := range cases {
		ok, why := Check(r, c.host, c.port)
		if ok != c.ok || why != c.why {
			t.Errorf("%s:%d -> %v %s, want %v %s", c.host, c.port, ok, why, c.ok, c.why)
		}
	}
	if ok, why := Check(Rules{Enabled: false, Allow: []string{"*"}}, "a.org", 443); ok || why != "proxy_disabled" {
		t.Fatal("disabled proxy must deny everything")
	}
	if ok, _ := Check(Rules{Enabled: true, Allow: []string{"*"}, Block: []string{"x.org"}}, "y.org", 443); !ok {
		t.Fatal("* allows")
	}
	if ok, _ := Check(Rules{Enabled: true}, "a.org", 443); ok {
		t.Fatal("empty allow list = nothing")
	}
}

type rig struct {
	proxy   *Proxy
	addr    string
	mu      sync.Mutex
	reports []Decision
}

func newRig(t *testing.T, upstream string, r Rules) *rig {
	allowInternalForTests = true
	t.Cleanup(func() { allowInternalForTests = false })
	g := &rig{}
	g.proxy = &Proxy{Rules: func() Rules { return r }, Report: func(d Decision) { g.mu.Lock(); g.reports = append(g.reports, d); g.mu.Unlock() },
		Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, upstream)
		}}
	var err error
	g.addr, err = g.proxy.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.proxy.Close() })
	return g
}

func (g *rig) client(serverName string) *http.Client {
	pu, _ := url.Parse("http://" + g.addr)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName}}}
}

func TestHTTPSTunnelAndFronting(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer up.Close()
	g := newRig(t, up.Listener.Addr().String(), Rules{Enabled: true, Allow: []string{"allowed.test"}})

	resp, err := g.client("allowed.test").Get("https://allowed.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello" {
		t.Fatalf("tunnel: %q", b)
	}
	// domain fronting: CONNECT to an allowed name, TLS to another
	if _, err := g.client("evil.test").Get("https://allowed.test/"); err == nil {
		t.Fatal("SNI mismatch must be refused")
	}
	if _, err := g.client("blocked.test").Get("https://blocked.test/"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("not allowed host: %v", err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var mismatch bool
	for _, d := range g.reports {
		if d.Reason == "sni_mismatch" {
			mismatch = true
		}
	}
	if !mismatch {
		t.Fatalf("no sni_mismatch report: %+v", g.reports)
	}
}

func TestPlainHTTP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "plain:"+r.Host) }))
	defer up.Close()
	g := newRig(t, up.Listener.Addr().String(), Rules{Enabled: true, Allow: []string{"ok.test"}})
	resp, err := g.client("").Get("http://ok.test/x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "plain:ok.test" {
		t.Fatalf("%q", b)
	}
	resp, err = g.client("").Get("http://no.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(b), "חסום") {
		t.Fatalf("deny page: %d", resp.StatusCode)
	}
}

func TestInternalAddressRefused(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	g := newRig(t, up.Listener.Addr().String(), Rules{Enabled: true, Allow: []string{"*"}})
	allowInternalForTests = false // an allowed name that resolves into the LAN
	resp, err := g.client("").Get("http://router.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("internal address reached through the proxy")
	}
}

func TestParseSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	go tls.Client(c1, &tls.Config{ServerName: "sni.example.org", InsecureSkipVerify: true}).Handshake()
	buf := make([]byte, 5)
	io.ReadFull(c2, buf)
	n := int(buf[3])<<8 | int(buf[4])
	body := make([]byte, n)
	io.ReadFull(c2, body)
	c2.Close()
	sni, err := parseSNI(body)
	if err != nil || sni != "sni.example.org" {
		t.Fatalf("%q %v", sni, err)
	}
	if _, err := parseSNI([]byte{1, 0, 0, 200, 3, 3}); err == nil {
		t.Fatal("truncated hello accepted")
	}
}

func TestFirewallRules(t *testing.T) {
	for _, bad := range []string{"S-1-5-18", "S-1-5-32-544", "", "S-1-5-21-1-2-3"} {
		if _, err := KioskRules(bad); err == nil {
			t.Errorf("rules for %q", bad)
		}
	}
	rs, err := KioskRules("S-1-5-21-111-222-333-1001")
	if err != nil {
		t.Fatal(err)
	}
	s := ApplyScript(rs)
	for _, want := range []string{"O:LSD:(A;;CC;;;S-1-5-21-111-222-333-1001)", "Set-NetFirewallProfile", "-Direction Outbound -Action Block",
		"'128.0.0.0-255.255.255.255'", "-Group 'KioskService'"} {
		if !strings.Contains(s, want) {
			t.Errorf("apply script missing %q", want)
		}
	}
	if strings.Contains(s, "127.0.0.1") {
		t.Error("loopback must not be blocked (the proxy lives there)")
	}
	v := VerifyScript(rs)
	if !strings.Contains(v, "profile_off") || !strings.Contains(v, "LocalUser -ne 'O:LSD") {
		t.Error("verify script")
	}
	reg := ProxyRegistry("127.0.0.1:3128")
	if reg[`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyServer`] != "127.0.0.1:3128" {
		t.Error("proxy registry")
	}
}

// Only this computer skips the proxy (internal names go through it and are
// reported, instead of hitting the firewall), and Firefox is held to the system proxy.
func TestProxyRegistryBypassAndFirefox(t *testing.T) {
	r := ProxyRegistry("127.0.0.1:3128")
	if v := r[`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyOverride`]; v != "localhost;127.0.0.1" {
		t.Fatalf("bypass: %v", v)
	}
	if r[`HKLM\SOFTWARE\Policies\Mozilla\Firefox\Proxy|Mode`] != "system" || r[`HKLM\SOFTWARE\Policies\Mozilla\Firefox\Proxy|Locked`] != uint32(1) {
		t.Fatal("Firefox must be locked to the system proxy")
	}
	u := UserProxyRegistry("S-1-5-21-1-2-3-1001", "127.0.0.1:3128")
	for k, v := range u {
		if strings.HasSuffix(k, "|ProxyOverride") && v != "localhost;127.0.0.1" {
			t.Fatalf("debug bypass: %v", v)
		}
	}
}

// A kiosk admin: the proxy off, everything else (no DoH / QUIC) unchanged; the
// firewall rules disabled, not removed.
func TestAdminOpen(t *testing.T) {
	reg := ProxyRegistry("127.0.0.1:3128")
	off := ProxyOff(reg)
	if len(off) != len(reg) {
		t.Fatal("keys changed")
	}
	for k, v := range off {
		if strings.HasSuffix(k, "|ProxyEnable") {
			if v != uint32(0) {
				t.Fatalf("%s = %v", k, v)
			}
		} else if v != reg[k] {
			t.Fatalf("%s changed", k)
		}
	}
	if reg[`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyEnable`] != uint32(1) {
		t.Fatal("the original must not change")
	}
	s := OpenScript()
	if !strings.Contains(s, "Disable-NetFirewallRule") || strings.Contains(s, "Remove-NetFirewallRule") || !strings.Contains(s, RuleGroup) {
		t.Fatal(s)
	}
}
