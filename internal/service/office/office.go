// Package office turns Office macros off for the kiosk user only (switch
// "office_macros", which a policy can set for everyone, a station, a user
// group or one user). The values go into the kiosk user's own policy key
// (HKU\<SID>\Software\Policies\Microsoft\Office); nothing machine-wide.
// Office reads them when a program starts: a Word that is already open keeps
// what it had until it is closed (a new user gets a fresh session anyway).
package office

// Versions: Office 2010 (14.0), 2013 (15.0), 2016 / 2019 / 2021 / 365 (16.0).
var Versions = []string{"14.0", "15.0", "16.0"}

// Apps with VBA macros.
var Apps = []string{"word", "excel", "powerpoint", "access", "publisher", "visio", "project"}

// Value is one DWORD under HKU\<SID>\<Key>.
type Value struct {
	Key  string
	Name string
	Data uint32
}

// Root of everything this package writes (removed as a whole when macros are allowed).
const Root = `Software\Policies\Microsoft\Office`

// Off: the values that turn macros off with no prompt to enable them.
func Off() []Value {
	out := []Value{}
	for _, v := range Versions {
		base := Root + `\` + v
		// VBA itself off in every Office program
		out = append(out, Value{base + `\common`, "vbaoff", 1})
		for _, a := range Apps {
			// 4 = all macros off, without the "enable content" bar
			out = append(out, Value{base + `\` + a + `\security`, "vbawarnings", 4})
		}
		// old Excel 4.0 macros follow the same rule
		out = append(out, Value{base + `\excel\security`, "xl4macrowarningfollowvba", 1})
	}
	return out
}
