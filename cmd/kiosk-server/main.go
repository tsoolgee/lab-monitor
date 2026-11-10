// kiosk-server is the central management server (one EXE, no runtime).
//
//	kiosk-server                       run in the console (Ctrl+C to stop)
//	kiosk-server -create-admin NAME    first SuperAdmin; password from KIOSK_ADMIN_PASSWORD or stdin
//	kiosk-server -version
//
// Installed as a Windows service (by the installer, T-16) it runs the same way
// under the service control manager.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"lab-monitor/internal/server/app"
	"lab-monitor/internal/server/httpapi"
	"lab-monitor/internal/server/web"
)

func main() {
	dataDir := flag.String("data", app.DefaultDataDir(), "data folder (database, CA, logs)")
	listen := flag.String("listen", ":8443", "HTTPS listen address")
	hosts := flag.String("hosts", "", "comma-separated names/IPs for the server certificate (default: auto)")
	createAdmin := flag.String("create-admin", "", "create the first SuperAdmin with this username and exit")
	version := flag.Bool("version", false, "print version and exit")
	devHTTP := flag.String("dev-http", "", "development only: also serve the admin panel over plain HTTP on this loopback address (e.g. 127.0.0.1:8080)")
	flag.Parse()

	if *version {
		fmt.Println(app.Version)
		return
	}
	if *createAdmin != "" {
		if err := doCreateAdmin(*dataDir, *createAdmin); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Println("admin created; log in at https://<server>:8443/ and set up the authenticator app")
		return
	}

	lg, closeLog := openLog(*dataDir)
	defer closeLog()
	panel, _ := fs.Sub(web.Files, "static")
	cfg := app.Config{DataDir: *dataDir, Listen: *listen, Panel: panel, Log: lg, DevHTTP: *devHTTP}
	if *hosts != "" {
		for _, h := range strings.Split(*hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				cfg.Hosts = append(cfg.Hosts, h)
			}
		}
	}
	if isService() {
		if err := runService(cfg); err != nil {
			lg.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := app.Run(ctx, cfg); err != nil {
		lg.Fatal(err)
	}
}

func doCreateAdmin(dataDir, user string) error {
	pw := os.Getenv("KIOSK_ADMIN_PASSWORD")
	if pw == "" {
		fmt.Fprint(os.Stderr, "password (at least 10 characters): ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		pw = strings.TrimRight(line, "\r\n")
	}
	st, err := app.OpenStore(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	return httpapi.CreateFirstAdmin(context.Background(), st, user, pw)
}

// openLog writes to the console and to data\logs\server.log (rotated at 10 MB).
func openLog(dataDir string) (*log.Logger, func()) {
	dir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return log.Default(), func() {}
	}
	p := filepath.Join(dir, "server.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 10<<20 {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return log.Default(), func() {}
	}
	return log.New(io.MultiWriter(os.Stderr, f), "", log.LstdFlags), func() { f.Close() }
}
