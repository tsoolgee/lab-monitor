// Package netguard is the station's network enforcement (task T-11, spec
// FR-P1..P8, SEC-N1..N9):
//
//   - a local allow-list proxy (this file): the kiosk user's only way out.
//     HTTPS is filtered by host name without decryption; the TLS SNI must match
//     the CONNECT host (no domain fronting); DoH endpoints, IP literals and
//     non-web ports are refused;
//   - per-user Windows Firewall rules (rules.go): everything the kiosk user
//     sends is blocked except the proxy port on loopback, so curl/Python/
//     QUIC/DoH can't go around the proxy;
//   - a guard (guard_windows.go) that re-applies rules, firewall profiles and
//     proxy settings when someone changes them, and reports firewall_ok/proxy_ok.
//
// Fail-closed: with no usable policy, or the proxy feature off, nothing is allowed.
package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rules is what the proxy enforces, taken from the signed policy.
type Rules struct {
	Enabled bool     // feature "proxy" on and policy usable
	Allow   []string // domains; "example.org" also allows subdomains; "*" = everything not blocked
	Block   []string // domains; always wins
	// AllowInternal: the local network too (maintenance: the admin opens the panel
	// at the server's local address from the tray; normally refused, SEC-N8)
	AllowInternal bool
}

// DoHHosts are well-known DNS-over-HTTPS endpoints, refused even if allowed (SEC-N5).
var DoHHosts = []string{
	"dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
	"1dot1dot1dot1.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net", "doh.opendns.com", "doh.cleanbrowsing.org",
	"dns.nextdns.io", "doh.dns.sb", "dns.adguard.com", "dns.adguard-dns.com", "doh.mullvad.net", "chrome.cloudflare-dns.com",
}

// Decision is reported for every request.
type Decision struct {
	Host    string
	Port    int
	Allowed bool
	Reason  string
	Bytes   int64
}

// Proxy is the local allow-list proxy.
type Proxy struct {
	// Rules returns the current rules (called per request, so policy changes apply at once).
	Rules func() Rules
	// Report receives every decision (sampled by the caller if needed).
	Report func(Decision)
	Log    *log.Logger
	// Dial is used for upstream connections (tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu sync.Mutex
	ln net.Listener
}

func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func matchDomain(host, rule string) bool {
	rule = strings.ToLower(strings.TrimSpace(rule))
	rule = strings.TrimPrefix(strings.TrimPrefix(rule, "https://"), "http://")
	if i := strings.Index(rule, "/"); i >= 0 { // tolerate "wikipedia.org/path" in the policy
		rule = rule[:i]
	}
	rule = normHost(strings.TrimPrefix(strings.TrimPrefix(rule, "*."), "."))
	return rule != "" && (host == rule || strings.HasSuffix(host, "."+rule))
}

// Check decides one host:port (exported for tests and the admin preview).
func Check(r Rules, host string, port int) (bool, string) {
	host = normHost(host)
	switch {
	case !r.Enabled:
		return false, "proxy_disabled"
	case host == "":
		return false, "no_host"
	case port != 80 && port != 443:
		return false, "port"
	case net.ParseIP(strings.Trim(host, "[]")) != nil:
		return false, "ip_literal" // forces filtering by name
	}
	for _, d := range DoHHosts {
		if host == d {
			return false, "doh"
		}
	}
	for _, b := range r.Block {
		if matchDomain(host, b) {
			return false, "blocked"
		}
	}
	for _, a := range r.Allow {
		if strings.TrimSpace(a) == "*" || matchDomain(host, a) {
			return true, "allowed"
		}
	}
	return false, "not_allowed"
}

// Listen starts the proxy on addr (use 127.0.0.1:<port>). Returns the bound address.
func (p *Proxy) Listen(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	if p.Dial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		p.Dial = d.DialContext
	}
	if p.Log == nil {
		p.Log = log.New(io.Discard, "", 0)
	}
	p.mu.Lock()
	p.ln = ln
	p.mu.Unlock()
	go p.serve(ln)
	return ln.Addr().String(), nil
}

// Close stops the proxy.
func (p *Proxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Close()
}

func (p *Proxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *Proxy) report(d Decision) {
	if p.Report != nil {
		p.Report(d)
	}
}

func splitHostPort(hp string, def int) (string, int) {
	h, ps, err := net.SplitHostPort(hp)
	if err != nil {
		return hp, def
	}
	n, err := strconv.Atoi(ps)
	if err != nil {
		return h, -1
	}
	return h, n
}

const denyBody = "<!doctype html><meta charset=utf-8><title>חסום</title><body dir=rtl style='font-family:sans-serif;padding:40px'><h2>האתר הזה חסום בעמדה</h2><p>אם הוא נחוץ ללימודים, בקשו מהאחראי להוסיף אותו.</p>"

func (p *Proxy) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	rules := Rules{}
	if p.Rules != nil {
		rules = p.Rules()
	}
	if req.Method == http.MethodConnect {
		host, port := splitHostPort(req.Host, 443)
		ok, why := Check(rules, host, port)
		if ok && port == 443 {
			// the TLS ClientHello must name the same host (no domain fronting, no IP)
			c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			hello, sni, err := readClientHello(br)
			if err != nil {
				p.report(Decision{Host: host, Port: port, Reason: "bad_tls"})
				return
			}
			if normHost(sni) != normHost(host) {
				p.report(Decision{Host: host + " sni:" + sni, Port: port, Reason: "sni_mismatch"})
				return
			}
			p.tunnel(c, br, hello, host, port)
			return
		}
		if ok && port == 80 { // CONNECT to :80 is not a browser pattern
			ok, why = false, "port"
		}
		p.report(Decision{Host: host, Port: port, Reason: why})
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	// plain HTTP: absolute-form request
	host, port := splitHostPort(req.Host, 80)
	if req.URL.Scheme != "http" || port != 80 {
		port = -1
	}
	ok, why := Check(rules, host, port)
	if !ok {
		p.report(Decision{Host: host, Port: port, Reason: why})
		writeDeny(c)
		return
	}
	p.forwardHTTP(c, req, host, port)
}

func writeDeny(c net.Conn) {
	io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: "+
		strconv.Itoa(len(denyBody))+"\r\n\r\n"+denyBody)
}

func (p *Proxy) dialUpstream(host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	up, err := p.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	// the name resolved: refuse if it points into the local network (SEC-N8: no
	// reaching the LAN/server/router through an allowed name)
	if a, ok := up.RemoteAddr().(*net.TCPAddr); ok && isInternal(a.IP) && !allowInternalForTests && !p.Rules().AllowInternal {
		up.Close()
		return nil, errInternal
	}
	return up, nil
}

var errInternal = errors.New("internal_address")

// allowInternalForTests lets tests dial loopback upstreams.
var allowInternalForTests = false

func isInternal(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}

func (p *Proxy) tunnel(c net.Conn, br *bufio.Reader, hello []byte, host string, port int) {
	up, err := p.dialUpstream(host, port)
	if err != nil {
		p.report(Decision{Host: host, Port: port, Reason: reasonOf(err)})
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	if _, err := up.Write(hello); err != nil {
		return
	}
	n := pipe(c, br, up)
	p.report(Decision{Host: host, Port: port, Allowed: true, Reason: "allowed", Bytes: n})
}

func reasonOf(err error) string {
	if errors.Is(err, errInternal) {
		return "internal_address"
	}
	return "upstream_error"
}

func (p *Proxy) forwardHTTP(c net.Conn, req *http.Request, host string, port int) {
	up, err := p.dialUpstream(host, port)
	if err != nil {
		p.report(Decision{Host: host, Port: port, Reason: reasonOf(err)})
		writeDeny(c)
		return
	}
	defer up.Close()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.RequestURI = ""
	if err := req.Write(up); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	n, _ := io.Copy(c, up)
	p.report(Decision{Host: host, Port: port, Allowed: true, Reason: "allowed", Bytes: n})
}

// pipe copies both ways until either side closes; returns bytes received from upstream.
func pipe(c net.Conn, br *bufio.Reader, up net.Conn) int64 {
	done := make(chan struct{})
	go func() {
		io.Copy(up, br) // br holds anything already buffered from the client
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		close(done)
	}()
	n, _ := io.Copy(c, up)
	if tc, ok := c.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	<-done
	return n
}
