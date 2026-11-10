// kiosk-service is the SYSTEM service on every station (one EXE, no runtime).
//
//	kiosk-service enroll -server HOST:8443 -station LAB-01 -token XXXX-... -ca-fingerprint SHA256
//	kiosk-service run          run in the console (development; Ctrl+C to stop)
//	kiosk-service status       print the current state
//
// Installed as the Windows service "KioskService" (installer, T-16) it starts
// automatically and runs the same core.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"

	"lab-monitor/internal/service/core"
	"lab-monitor/internal/service/userlock"
)

// Version is set at build time.
var Version = "dev"

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = os.TempDir()
	}
	return filepath.Join(pd, "TSOOL GEE", "KioskService")
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  kiosk-service enroll -server HOST:8443 -station ID -token TOKEN -ca-fingerprint SHA256 [-server-name NAME]
  kiosk-service install -config kiosk-station.json -number N
  kiosk-service set-exit-password -password PW
  kiosk-service autologon            (password from env KIOSK_USER_PASSWORD)
  kiosk-service run
  kiosk-service status
common flag: -data DIR (default `+dataDir()+`)`)
	os.Exit(2)
}

func main() {
	if isService() {
		if err := runService(core.Files{Dir: dataDir()}); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("data", dataDir(), "data folder")
	switch cmd {
	case "enroll":
		server := fs.String("server", "", "server host:port")
		name := fs.String("server-name", "", "name/IP in the server certificate (default: host of -server)")
		station := fs.String("station", "", "station id (as created in the admin panel)")
		token := fs.String("token", "", "one-time enrollment token")
		kioskUser := fs.String("kiosk-user", "", "local Windows account of the kiosk (firewall/proxy apply to it)")
		fp := fs.String("ca-fingerprint", "", "SHA-256 fingerprint of the server CA (admin panel)")
		fs.Parse(os.Args[2:])
		if *server == "" || *station == "" || *token == "" || *fp == "" {
			usage()
		}
		ctx := context.Background()
		ca, err := core.FetchCA(ctx, *server, *fp)
		if err != nil {
			fail(err)
		}
		cfg := core.Config{StationID: *station, Server: *server, ServerName: *name, KioskUser: *kioskUser}
		if err := core.Enroll(ctx, core.Files{Dir: *dir}, cfg, ca, *token); err != nil {
			fail(err)
		}
		fmt.Println("enrolled as", *station)
	case "run":
		devPipe := fs.Bool("dev-pipe", false, "development: open the Shell pipe to the current user")
		fs.Parse(os.Args[2:])
		st, err := open(*dir, log.New(os.Stderr, "", log.LstdFlags))
		if err != nil {
			fail(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		cfg, _ := core.Files{Dir: *dir}.LoadConfig()
		if err := startEnforcement(ctx, st, cfg, false); err != nil { // console: never touch the firewall
			fail(err)
		}
		if *devPipe {
			startDevPipe(ctx, st)
		}
		st.Run(ctx)
	case "install":
		// run by the installer with kiosk-station.json from the admin panel:
		// only the station number is needed. Prints the station ID and static IP.
		cfgPath := fs.String("config", "kiosk-station.json", "install config from the admin panel")
		num := fs.Int("number", 0, "station number (1-999)")
		ipOnly := fs.Bool("ip-only", false, "only print the static IP for this number")
		fs.Parse(os.Args[2:])
		c, err := core.LoadInstallConfig(*cfgPath)
		if err != nil {
			fail(err)
		}
		ip, err := c.IPFor(*num)
		if err != nil {
			fail(err)
		}
		if *ipOnly {
			fmt.Println(ip)
			return
		}
		id, err := core.InstallWithConfig(context.Background(), core.Files{Dir: *dir}, c, *num)
		if err != nil {
			fail(err)
		}
		fmt.Println("enrolled as", id)
	case "set-exit-password":
		// run by the installer: the local exit password (F8 on the station). Stored
		// as a hash only and synced to the server; the newest change (here or in
		// the admin panel) wins.
		pw := fs.String("password", "", "exit password (or env KIOSK_EXIT_PASSWORD)")
		fs.Parse(os.Args[2:])
		if *pw == "" {
			*pw = os.Getenv("KIOSK_EXIT_PASSWORD")
		}
		st, err := open(*dir, log.New(io.Discard, "", 0))
		if err != nil {
			fail(err)
		}
		if err := st.SetLocalExitPassword(*pw); err != nil {
			fail(err)
		}
		fmt.Println("exit password set")
	case "screen-helper":
		// started by the service as SYSTEM inside the user's session (T-15); not for humans
		if err := screenHelperMain(); err != nil {
			os.Exit(1)
		}
	case "verify-exit":
		// used by the uninstaller: exit code 0 only with the right exit password (env KIOSK_EXIT_PASSWORD)
		fs.Parse(os.Args[2:])
		st, err := open(*dir, log.New(io.Discard, "", 0))
		if err != nil {
			fail(err)
		}
		if err := st.VerifyExit(os.Getenv("KIOSK_EXIT_PASSWORD")); err != nil {
			fail(err)
		}
		fmt.Println("ok")
	case "autologon":
		// run by the installer: the kiosk user's password for automatic logon
		// goes into the LSA secret (never a readable registry value)
		pw := os.Getenv("KIOSK_USER_PASSWORD")
		fs.Parse(os.Args[2:])
		if pw == "" {
			fail(fmt.Errorf("set KIOSK_USER_PASSWORD"))
		}
		if err := userlock.StoreAutologonPassword(pw); err != nil {
			fail(err)
		}
		fmt.Println("autologon password stored")
	case "status":
		fs.Parse(os.Args[2:])
		st, err := open(*dir, log.New(io.Discard, "", 0))
		if err != nil {
			fail(err)
		}
		b, _ := json.MarshalIndent(st.Snapshot(), "", "  ")
		fmt.Println(string(b))
	default:
		usage()
	}
}

func open(dir string, lg *log.Logger) (*core.Station, error) {
	st, err := core.Open(core.Files{Dir: dir})
	if err != nil {
		return nil, err
	}
	st.Version, st.Log = Version, lg
	st.OnChange = func(s core.Snapshot) {} // the Pipe to the Shell plugs in here (T-12)
	return st, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
