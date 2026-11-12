// Package matcher is the app-control decision engine used by the kiosk service.
//
// It is the Go twin of kiosk/core/matcher.py; both are pinned by the shared
// vectors in kiosk/core/spec/match-vectors.json. This is the one place where a
// bug becomes a security hole, so it stays tiny and fully tested.
//
// Decision order (default-deny allow-list):
//  1. always_block (by file name)        -> blocked, overrides everything
//  2. approved by content (hash rule, or path + pinned hash) -> allowed,
//     wherever the file is: it is exactly the approved program
//  3. path under a user-writable prefix  -> blocked, overrides path-only rules
//     (anyone could put any file at that path)
//  4. a profile allow entry matches      -> allowed
//  5. EnforceBlock is false              -> allowed (audit only); still reported
//  6. otherwise                          -> blocked
package matcher

import "strings"

// DefaultAlwaysBlock: shells, admin tools and LOLBins (spec SEC-A3), blocked for everyone.
var DefaultAlwaysBlock = []string{
	"cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
	"taskmgr.exe", "regedit.exe", "reg.exe", "mmc.exe",
	"cscript.exe", "wscript.exe", "control.exe", "gpedit.msc",
	"mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "certutil.exe",
	"bitsadmin.exe", "wmic.exe", "msconfig.exe", "schtasks.exe", "at.exe",
	"sc.exe", "net.exe", "net1.exe", "ftp.exe", "telnet.exe", "bash.exe", "wsl.exe",
}

// DefaultBlockedPrefixes: user-writable locations (stops portable / no-install EXEs, SEC-A5).
var DefaultBlockedPrefixes = []string{
	`c:\users\`,
	`c:\windows\temp\`,
	`c:\programdata\`,
	// inside Windows, writable (and runnable) by a standard user: the classic
	// ways around an "everything under C:\Windows is allowed" rule
	`c:\windows\tasks\`,
	`c:\windows\tracing\`,
	`c:\windows\debug\`,
	`c:\windows\registration\crmlog\`,
	`c:\windows\system32\tasks\`,
	`c:\windows\system32\tasks_migrated\`,
	`c:\windows\system32\spool\drivers\color\`,
	`c:\windows\system32\spool\printers\`,
	`c:\windows\system32\spool\servers\`,
	`c:\windows\system32\com\dmp\`,
	`c:\windows\system32\fxstmp\`,
	`c:\windows\system32\microsoft\crypto\rsa\machinekeys\`,
	`c:\windows\syswow64\tasks\`,
	`c:\windows\syswow64\com\dmp\`,
	`c:\windows\syswow64\fxstmp\`,
	`c:\$recycle.bin\`,
}

// Rule kinds.
const (
	KindPath      = "path"
	KindHash      = "hash"
	KindSignature = "signature"
)

type AppRule struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	AppName string `json:"app_name,omitempty"`
	// SHA256 (path rules only): the file must ALSO have this hash, so a renamed
	// or replaced file at the same path is not allowed.
	SHA256 string `json:"sha256,omitempty"`
	// System: allowed like any rule, but not shown in the user's programs menu;
	// the station starts it by itself (the desktop, helpers).
	System bool `json:"system,omitempty"`
}

type AppProfile struct {
	EnforceBlock bool      `json:"enforce_block"`
	Apps         []AppRule `json:"apps"`
}

type ProcInfo struct {
	Path      string
	FileName  string
	Publisher string // empty = unknown
	SigValid  bool
	SHA256    string // empty = not computed
}

// Decisions and reasons.
const (
	Allowed = "allowed"
	Blocked = "blocked"
)

// NormalizePath lower-cases, trims, turns / into \ and collapses repeated separators.
func NormalizePath(p string) string {
	s := strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func eqCI(a, b string) bool {
	return strings.ToLower(strings.TrimSpace(a)) == strings.ToLower(strings.TrimSpace(b))
}

// verified: an approval that checks the file's content (the hash), so it holds
// in any folder. "" = none.
func verified(proc ProcInfo, np string, profile AppProfile) string {
	if proc.SHA256 == "" {
		return ""
	}
	for _, e := range profile.Apps {
		switch {
		case e.Kind == KindHash && eqCI(proc.SHA256, e.Value):
			return "hash"
		case e.Kind == KindPath && e.SHA256 != "" && eqCI(proc.SHA256, e.SHA256):
			nv := NormalizePath(e.Value)
			if (strings.HasSuffix(nv, `\`) && strings.HasPrefix(np, nv)) || np == nv {
				return "path_pinned"
			}
		}
	}
	return ""
}

// Verified reports whether the program is approved by its content (hash).
func Verified(proc ProcInfo, profile AppProfile) bool {
	return verified(proc, NormalizePath(proc.Path), profile) != ""
}

// Decide returns (decision, reason). nil alwaysBlock / blockedPrefixes mean the defaults.
func Decide(proc ProcInfo, profile AppProfile, alwaysBlock, blockedPrefixes []string) (string, string) {
	if alwaysBlock == nil {
		alwaysBlock = DefaultAlwaysBlock
	}
	if blockedPrefixes == nil {
		blockedPrefixes = DefaultBlockedPrefixes
	}
	fn := strings.ToLower(proc.FileName)
	for _, b := range alwaysBlock {
		if fn == strings.ToLower(b) {
			return Blocked, "always_block"
		}
	}

	np := NormalizePath(proc.Path)
	if why := verified(proc, np, profile); why != "" {
		return Allowed, why
	}
	for _, pref := range blockedPrefixes {
		if strings.HasPrefix(np, NormalizePath(pref)) {
			return Blocked, "blocked_location"
		}
	}

	for _, e := range profile.Apps {
		switch e.Kind {
		case KindPath:
			nv := NormalizePath(e.Value)
			hit := false
			if strings.HasSuffix(nv, `\`) {
				hit = strings.HasPrefix(np, nv)
			} else {
				hit = np == nv
			}
			if hit && e.SHA256 != "" && !(proc.SHA256 != "" && eqCI(proc.SHA256, e.SHA256)) {
				hit = false // right path, wrong (or unknown) content
			}
			if hit {
				return Allowed, "path"
			}
		case KindHash:
			if proc.SHA256 != "" && eqCI(proc.SHA256, e.Value) {
				return Allowed, "hash"
			}
		case KindSignature:
			if proc.SigValid && proc.Publisher != "" && eqCI(proc.Publisher, e.Value) {
				return Allowed, "signature"
			}
		}
	}

	if !profile.EnforceBlock {
		return Allowed, "audit_only"
	}
	return Blocked, "default_deny"
}
