// Package srp is the prevention layer under the app-control scan: Windows'
// own Software Restriction Policies, set ONLY for the kiosk user (in their
// registry, HKU\<SID>\Software\Policies). Windows then refuses to start a
// program from anywhere but Windows / Program Files / the catalog's folders
// before it runs at all, instead of the scan closing it a second later.
//
// It is behind the switch "prevent_launch" (off by default), and taken off
// while the station is open for maintenance. Other Windows users are not
// touched. Programs the service starts for the user (the catalog) are not
// checked by it (the check runs in the starting process, the service).
package srp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"lab-monitor/internal/matcher"
)

// Key is the policy root under the user's hive.
const Key = `Software\Policies\Microsoft\Windows\Safer`

// Levels.
const (
	Disallowed   = 0
	Unrestricted = 0x40000
)

// ExecutableTypes: what Windows treats as a program. Left out on purpose:
// LNK and URL (shortcuts on the desktop and in menus would stop opening) and
// the Access files (MDB, MDE, ADE, ADP: opening a database is not a program).
var ExecutableTypes = []string{
	"BAS", "BAT", "CHM", "CMD", "COM", "CPL", "CRT", "EXE", "HLP", "HTA", "INF", "INS", "ISP",
	"MSC", "MSI", "MSP", "MST", "OCX", "PCD", "PIF", "REG", "SCR", "SHS", "VB", "WSC", "JS", "JSE", "VBE", "VBS", "WSF", "WSH", "PS1",
}

// Rule is one path rule.
type Rule struct {
	Level int
	Path  string
}

// ID is a stable name for a rule (so applying twice changes nothing).
func (r Rule) ID() string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s", r.Level, strings.ToLower(r.Path))))
	b := h[:16]
	return fmt.Sprintf("{%x-%x-%x-%x-%x}", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// Rules: allowed = Windows, Program Files (both), and every folder / program
// of the catalog; refused = the folders inside Windows a user can write to
// (a more specific path wins over C:\Windows).
func Rules(catalog []matcher.AppRule) []Rule {
	allow := map[string]bool{
		env("SystemRoot", `C:\Windows`):                    true,
		env("ProgramFiles", `C:\Program Files`):            true,
		env("ProgramFiles(x86)", `C:\Program Files (x86)`): true,
	}
	for _, r := range catalog {
		if r.Kind != matcher.KindPath || strings.TrimSpace(r.Value) == "" {
			continue
		}
		v := strings.TrimRight(filepath.Clean(r.Value), `\`)
		blocked := false
		for _, b := range matcher.DefaultBlockedPrefixes {
			if strings.HasPrefix(matcher.NormalizePath(v)+`\`, b) {
				blocked = true // never allow a user-writable place, even if the catalog names it
			}
		}
		if !blocked {
			allow[v] = true
		}
	}
	var out []Rule
	for p := range allow {
		out = append(out, Rule{Level: Unrestricted, Path: p})
	}
	win := matcher.NormalizePath(env("SystemRoot", `C:\Windows`)) + `\`
	for _, b := range matcher.DefaultBlockedPrefixes {
		if strings.HasPrefix(b, win) || strings.HasPrefix(b, `c:\$recycle.bin\`) {
			out = append(out, Rule{Level: Disallowed, Path: strings.TrimRight(b, `\`)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}
