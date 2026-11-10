// kiosk-import moves users and profiles from the old system (directory-cache.json
// of any old station) into the new server's database. Run it on the server,
// with the server stopped, as administrator:
//
//	kiosk-import -cache directory-cache.json [-dry-run] [-data DIR]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"lab-monitor/internal/server/app"
	"lab-monitor/internal/server/importer"
	"lab-monitor/internal/server/passwd"
)

func main() {
	dataDir := flag.String("data", app.DefaultDataDir(), "server data folder")
	cachePath := flag.String("cache", "", "directory-cache.json from an old station")
	dry := flag.Bool("dry-run", false, "only report what would be imported")
	flag.Parse()
	if *cachePath == "" {
		flag.Usage()
		os.Exit(2)
	}
	f, err := os.Open(*cachePath)
	if err != nil {
		fail(err)
	}
	defer f.Close()
	st, err := app.OpenStore(*dataDir)
	if err != nil {
		fail(err)
	}
	defer st.Close()
	rep, err := importer.Import(context.Background(), st, f, passwd.Default, *dry)
	if err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
	if *dry {
		fmt.Println("dry run: nothing was written")
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
