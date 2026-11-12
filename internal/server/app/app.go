// Package app wires the server together: store, identity, accounting, hub,
// station + admin APIs and the web panel, behind one HTTPS listener.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/backup"
	"lab-monitor/internal/server/httpapi"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

// Version is set at build time (-ldflags "-X lab-monitor/internal/server/app.Version=...").
var Version = "dev"

// Config is the server configuration.
type Config struct {
	DataDir string   // database, CA copy, logs
	Listen  string   // e.g. ":8443"
	Hosts   []string // names/IPs in the server certificate; empty = auto
	// Panel is the web admin panel (static files). nil = API only.
	Panel fs.FS
	// DevHTTP serves the admin panel over plain HTTP on a loopback address, for
	// development only (cookies lose the Secure flag there). "" = off.
	DevHTTP string
	// Listener overrides Listen (tests).
	Listener net.Listener
	// Ready is called with the bound address once serving.
	Ready func(addr string)
	Log   *log.Logger
}

// DefaultDataDir follows the convention ProgramData\TSOOL GEE\<name>.
func DefaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = filepath.Join(os.TempDir(), "ProgramData")
	}
	return filepath.Join(pd, "TSOOL GEE", "KioskServer")
}

// AutoHosts returns the machine name and its non-loopback IPv4 addresses.
func AutoHosts() []string {
	var hs []string
	if h, err := os.Hostname(); err == nil {
		hs = append(hs, h, strings.ToLower(h))
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			hs = append(hs, n.IP.String())
		}
	}
	return append(hs, "localhost", "127.0.0.1")
}

// OpenStore opens the database inside dataDir (creating the folder).
func OpenStore(dataDir string) (*store.Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := protectDir(dataDir); err != nil {
		return nil, fmt.Errorf("protect data dir: %w", err)
	}
	return store.Open(filepath.Join(dataDir, "kiosk.db"))
}

// securityHeaders hardens every response (the panel is same-origin only).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// Run serves until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	lg := cfg.Log
	if lg == nil {
		lg = log.Default()
	}
	st, err := OpenStore(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	id, err := identity.Load(ctx, st)
	if err != nil {
		return err
	}
	// programs every installation starts with (the kosher file browser), once
	if err := st.WithTx(ctx, func(t *store.Tx) error { return t.SeedDefaults() }); err != nil {
		return err
	}
	// stations' installers need the CA certificate; it is public
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "ca.pem"), id.CA.CertPEM(), 0o644); err != nil {
		return err
	}
	hosts := cfg.Hosts
	if len(hosts) == 0 {
		hosts = AutoHosts()
	}
	cert, err := id.ServerCert(hosts)
	if err != nil {
		return err
	}
	acct := accounting.New(st)
	h := hub.New(st, id, acct)
	h.Log = lg
	h.DataDir = cfg.DataDir
	adm := httpapi.NewAdmin(st, id, h, acct)
	us := updates.Store{Dir: filepath.Join(cfg.DataDir, "updates")}
	h.Updates = &us
	// automatic update of the server itself happens here, at start
	autoOn := false
	st.WithTx(ctx, func(t *store.Tx) error { var err error; autoOn, err = t.Feature(store.FeatServerAutoUpdate); return err })
	if v, exe := us.SelfUpdateDue(Version); autoOn && v != "" {
		us.MarkSelfUpdateTried(v)
		st.WithTx(ctx, func(t *store.Tx) error {
			_, err := t.Audit(store.ActorSystem, "", "updates.server_auto", "version:"+v, map[string]string{"from": Version}, "")
			return err
		})
		lg.Printf("auto-update: replacing the server with %s", v)
		if err := SelfUpdate(exe); err != nil {
			lg.Printf("auto-update failed: %v", err)
		}
	}
	go autoServerUpdate(ctx, st, us, lg)
	rollout := &Rollout{}
	go rolloutLoop(ctx, st, h, us, rollout, lg) // new station versions go out by themselves, one station at a time
	adm.Updates, adm.ServerVersion, adm.SelfUpdate = us, Version, SelfUpdate
	adm.DataDir, adm.Started = cfg.DataDir, time.Now()
	adm.Notifier = &httpapi.Notifier{St: st, Log: lg}
	st.WithTx(ctx, func(t *store.Tx) error {
		u, _ := t.Setting(store.SetPanelPublicURL)
		httpapi.TrustTunnel.Store(u != "")
		return nil
	})

	mux := http.NewServeMux()
	httpapi.StationRoutes(mux, id, h.ServeStation)
	adm.AdminRoutes(mux)
	mux.HandleFunc("GET /api/v1/station/update/{ver}/{file}", httpapi.UpdateFileHandler(id, us))
	mux.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(id.CA.CertPEM())
	})
	if cfg.Panel != nil {
		mux.Handle("GET /", PanelHandler(cfg.Panel, Version))
	}

	srv := &http.Server{
		Handler:           securityHeaders(httpapi.TunnelGuard(mux)),
		TLSConfig:         pki.ServerTLS(id.CA, cert),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          lg,
	}
	ln := cfg.Listener
	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.Listen); err != nil {
			return err
		}
	}
	tln := tls.NewListener(ln, srv.TLSConfig)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go h.Run(runCtx, 2*time.Second)
	go autoDownload(runCtx, st, us, lg)
	go backup.Run(runCtx, st, cfg.DataDir, lg, func(err error) { adm.Notify("backup_failed", "", err.Error()) })
	// every alert the panel gets is also sent by e-mail / webhook
	go func() {
		ch, stop := h.Subscribe()
		defer stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case e := <-ch:
				if e.Kind == "alert" {
					adm.Notify(e.Detail, e.StationID, "")
				}
			}
		}
	}()
	// low disk space on the server
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			var lowMB int64
			st.WithTx(runCtx, func(x *store.Tx) error { lowMB, _ = x.SettingInt(store.SetDiskLowMB); return nil })
			if free := httpapi.DiskFree(cfg.DataDir); free > 0 && lowMB > 0 && free < lowMB<<20 {
				adm.Notify("disk_low", "", fmt.Sprintf("נשארו %d MB פנויים בכונן של %s", free>>20, cfg.DataDir))
			}
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
			}
		}
	}()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(tln) }()
	if cfg.DevHTTP != "" {
		host, _, err := net.SplitHostPort(cfg.DevHTTP)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("-dev-http must be a loopback address like 127.0.0.1:8080")
		}
		devAdm := httpapi.NewAdmin(st, id, h, acct)
		devAdm.SecureCookies = false
		devAdm.Updates, devAdm.ServerVersion, devAdm.SelfUpdate = adm.Updates, adm.ServerVersion, adm.SelfUpdate
		devAdm.DataDir, devAdm.Started, devAdm.Notifier = adm.DataDir, adm.Started, adm.Notifier
		devMux := http.NewServeMux()
		devAdm.AdminRoutes(devMux)
		if cfg.Panel != nil {
			devMux.Handle("GET /", PanelHandler(cfg.Panel, Version))
		}
		dev := &http.Server{Addr: cfg.DevHTTP, Handler: securityHeaders(devMux), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			lg.Printf("DEV: admin panel on http://%s (loopback only)", cfg.DevHTTP)
			lg.Print(dev.ListenAndServe())
		}()
		defer dev.Close()
	}
	if err := st.WithTx(ctx, func(t *store.Tx) error {
		_, err := t.Audit(store.ActorSystem, "", "server.start", "", map[string]any{"version": Version, "hosts": hosts}, "")
		return err
	}); err != nil {
		return err
	}
	lg.Printf("kiosk-server %s listening on %s (hosts %v)", Version, ln.Addr(), hosts)
	if cfg.Ready != nil {
		cfg.Ready(ln.Addr().String())
	}
	select {
	case <-ctx.Done():
		sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		h.CloseAll() // WebSockets are hijacked: Shutdown doesn't close them
		srv.Shutdown(sctx)
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// SelfUpdate replaces the running server executable and exits; the service
// manager restarts it (recovery: restart). The old exe stays as .old.
func SelfUpdate(newExe string) error {
	cur, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(newExe)
	if err != nil {
		return err
	}
	staged := cur + ".new"
	if err := os.WriteFile(staged, b, 0o755); err != nil {
		return err
	}
	os.Remove(cur + ".old")
	if err := os.Rename(cur, cur+".old"); err != nil { // a running exe can be renamed on Windows
		return err
	}
	if err := os.Rename(staged, cur); err != nil {
		os.Rename(cur+".old", cur)
		return err
	}
	os.Exit(3) // non-zero: the SCM recovery policy starts the new version
	return nil
}

// QuietForUpdate: nobody is using a station, or it is night (03:00-05:00).
// A server restart takes seconds and stations reconnect by themselves, but a
// working user should not see the link drop.
func QuietForUpdate(openSessions int, now time.Time) bool {
	h := now.Hour()
	return openSessions == 0 || (h >= 3 && h < 5)
}

// autoServerUpdate: with auto_update on, a downloaded server version newer
// than this one is installed at the first quiet moment (checked every 10
// minutes), not only at the next restart. A version is tried once
// (SelfUpdateDue's marker), so a bad exe cannot loop.
func autoServerUpdate(ctx context.Context, st *store.Store, us updates.Store, lg *log.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
		v, exe := us.SelfUpdateDue(Version)
		if v == "" {
			continue
		}
		on, open := false, 0
		st.WithTx(ctx, func(t *store.Tx) error {
			var err error
			if on, err = t.Feature(store.FeatServerAutoUpdate); err != nil {
				return err
			}
			ss, err := t.OpenSessions()
			open = len(ss)
			return err
		})
		if !on || !QuietForUpdate(open, time.Now()) {
			continue
		}
		us.MarkSelfUpdateTried(v)
		st.WithTx(ctx, func(t *store.Tx) error {
			_, err := t.Audit(store.ActorSystem, "", "updates.server_auto", "version:"+v, map[string]string{"from": Version, "when": "quiet"}, "")
			return err
		})
		lg.Printf("auto-update: replacing the server with %s (no one connected)", v)
		if err := SelfUpdate(exe); err != nil {
			lg.Printf("auto-update failed: %v", err)
		}
	}
}

// anyAutoUpdate: the server, all the stations, or at least one station
// updates by itself, so new versions are downloaded.
func anyAutoUpdate(t *store.Tx) (bool, error) {
	for _, f := range []string{store.FeatServerAutoUpdate, store.FeatAutoUpdate} {
		if on, err := t.Feature(f); err != nil || on {
			return on, err
		}
	}
	modes, err := t.StationAutoUpdateModes()
	for _, m := range modes {
		if m == store.AutoUpdateOn {
			return true, err
		}
	}
	return false, err
}

// autoDownload checks GitHub a minute after start and then every 6 hours, and
// downloads a newer release (feature auto_update, GitHub token set in the panel).
// Stations take it at their next restart; the server at its own next restart.
func autoDownload(ctx context.Context, st *store.Store, us updates.Store, lg *log.Logger) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 30 * time.Minute // checks GitHub by itself all the time
		var on bool
		var tok string
		st.WithTx(ctx, func(t *store.Tx) error {
			var err error
			if on, err = anyAutoUpdate(t); err != nil {
				return err
			}
			tok, _, err = t.Secret("github_token")
			return err
		})
		if tok == "" {
			continue
		}
		if !on { // only check, so the panel shows "a new version is available"
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			(&updates.Client{Repo: updates.DefaultRepo, Token: tok}).Releases(cctx)
			cancel()
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		v, err := us.CheckAndDownload(dctx, &updates.Client{Repo: updates.DefaultRepo, Token: tok})
		cancel()
		if err != nil {
			lg.Printf("auto-update check: %v", err)
			continue
		}
		if v != "" {
			lg.Printf("auto-update: downloaded %s", v)
			st.WithTx(ctx, func(t *store.Tx) error {
				_, err := t.Audit(store.ActorSystem, "", "updates.auto_downloaded", "version:"+v, nil, "")
				return err
			})
		}
	}
}
