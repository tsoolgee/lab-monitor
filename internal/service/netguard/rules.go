package netguard

import (
	"fmt"
	"regexp"
	"strings"
)

// RuleGroup tags every firewall rule we own, so the guard can find and verify them.
const RuleGroup = "KioskService"

// Everything except loopback, as Windows Firewall address ranges. Windows
// Firewall gives block rules priority over allow rules, so instead of
// "block all + allow proxy" the block rule simply excludes loopback, where
// only our proxy listens for the kiosk user.
const (
	nonLoopbackV4 = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255"
	nonLoopbackV6 = "::-::0,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
)

var sidRe = regexp.MustCompile(`^S-1-5-21-\d+-\d+-\d+-\d+$`)

// ValidKioskSID accepts only a local/domain user SID (never SYSTEM, Administrators...).
func ValidKioskSID(sid string) bool { return sidRe.MatchString(sid) }

// UserSDDL is the -LocalUser value for one user. The owner part (O:LS) is
// required: without it Windows accepts the rule but it filters nothing.
func UserSDDL(sid string) string { return fmt.Sprintf("O:LSD:(A;;CC;;;%s)", sid) }

// RuleSpec is one firewall rule.
type RuleSpec struct {
	Name          string
	Direction     string // Outbound
	Action        string // Block
	Protocol      string // Any / TCP / UDP
	RemoteAddress string
	LocalUser     string // SDDL
}

// KioskRules are the rules for the kiosk user (SEC-N1..N4).
func KioskRules(sid string) ([]RuleSpec, error) {
	if !ValidKioskSID(sid) {
		return nil, fmt.Errorf("refusing firewall rules for SID %q (not a user account)", sid)
	}
	u := UserSDDL(sid)
	return []RuleSpec{
		{Name: "Kiosk - block kiosk user IPv4", Direction: "Outbound", Action: "Block", Protocol: "Any", RemoteAddress: nonLoopbackV4, LocalUser: u},
		{Name: "Kiosk - block kiosk user IPv6", Direction: "Outbound", Action: "Block", Protocol: "Any", RemoteAddress: nonLoopbackV6, LocalUser: u},
	}, nil
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// ApplyScript returns PowerShell that (re)creates our rules idempotently and
// makes sure the firewall is on for every profile (it was found off on lab PCs).
func ApplyScript(rules []RuleSpec) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'\n")
	b.WriteString("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True\n")
	b.WriteString("Get-NetFirewallRule -Group " + psQuote(RuleGroup) + " -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n")
	for _, r := range rules {
		fmt.Fprintf(&b, "New-NetFirewallRule -DisplayName %s -Group %s -Direction %s -Action %s -Protocol %s -RemoteAddress %s -LocalUser %s -Profile Any -Enabled True | Out-Null\n",
			psQuote(r.Name), psQuote(RuleGroup), r.Direction, r.Action, r.Protocol,
			strings.Join(quoteList(r.RemoteAddress), ","), psQuote(r.LocalUser))
	}
	b.WriteString("'ok'\n")
	return b.String()
}

func quoteList(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		out = append(out, psQuote(strings.TrimSpace(p)))
	}
	return out
}

// VerifyScript prints "ok" only if every profile is on and all our rules exist, enabled, with the right user.
func VerifyScript(rules []RuleSpec) string {
	var b strings.Builder
	b.WriteString("$ProgressPreference='SilentlyContinue'\n")
	b.WriteString("if (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) { 'profile_off'; exit }\n")
	for _, r := range rules {
		fmt.Fprintf(&b, "$r = Get-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq '%s' }\n", psQuote(r.Name), r.Action)
		fmt.Fprintf(&b, "if (-not $r) { 'missing:%s'; exit }\n", strings.ReplaceAll(r.Name, "'", ""))
		fmt.Fprintf(&b, "if (($r | Get-NetFirewallSecurityFilter).LocalUser -ne %s) { 'user:%s'; exit }\n", psQuote(r.LocalUser), strings.ReplaceAll(r.Name, "'", ""))
	}
	b.WriteString("'ok'\n")
	return b.String()
}

// LocalBypass: only this computer skips the proxy. "<local>" (names without a
// dot) used to go direct, straight into the firewall block: the browser showed
// "no connection" instead of the kiosk's block page, and nothing was reported.
const LocalBypass = "localhost;127.0.0.1"

// ProxyRegistry: the proxy and the browser rules, all in the kiosk user's own
// registry (HKU\<SID>). Only the kiosk user goes through the proxy - kiosk
// admins too, they are the same Windows user. Any other Windows user on the
// computer (the technician's account) is not touched at all.
// The kiosk user cannot open the proxy settings (Control Panel policy); if a
// program changes them anyway, the guard restores them within seconds and
// alerts, and the firewall lets that user out only to the proxy regardless.
func ProxyRegistry(sid, proxyAddr string) map[string]any {
	u := `HKU\` + sid + `\Software\`
	is := u + `Microsoft\Windows\CurrentVersion\Internet Settings|`
	return map[string]any{
		is + "ProxyEnable":   uint32(1),
		is + "ProxyServer":   proxyAddr,
		is + "ProxyOverride": LocalBypass,
		is + "AutoDetect":    uint32(0), // no automatic proxy script instead of ours
		// the proxy page in Windows / Internet Options is locked for this user
		u + `Policies\Microsoft\Internet Explorer\Control Panel|Proxy`:      uint32(1),
		u + `Policies\Microsoft\Internet Explorer\Control Panel|Autoconfig`: uint32(1),
		// browsers: no DoH, no QUIC (both would bypass name filtering)
		u + `Policies\Google\Chrome|DnsOverHttpsMode`:             "off",
		u + `Policies\Google\Chrome|QuicAllowed`:                  uint32(0),
		u + `Policies\Google\Chrome|EncryptedClientHelloEnabled`:  uint32(0),
		u + `Policies\Microsoft\Edge|DnsOverHttpsMode`:            "off",
		u + `Policies\Microsoft\Edge|QuicAllowed`:                 uint32(0),
		u + `Policies\Microsoft\Edge|EncryptedClientHelloEnabled`: uint32(0),
		u + `Policies\Mozilla\Firefox\DNSOverHTTPS|Enabled`:       uint32(0),
		u + `Policies\Mozilla\Firefox\DNSOverHTTPS|Locked`:        uint32(1),
		// Firefox may otherwise be set to its own / no proxy (the firewall would still block it)
		u + `Policies\Mozilla\Firefox\Proxy|Mode`:   "system",
		u + `Policies\Mozilla\Firefox\Proxy|Locked`: uint32(1),
	}
}

// LegacyMachineRegistry: what older versions set for the whole computer
// (HKLM). It sent every Windows user through the kiosk proxy - also the
// technician's account. Each value is removed once, only if it still holds
// exactly what we put there (ProxyServer: our address).
func LegacyMachineRegistry(proxyAddr string) map[string]any {
	return map[string]any{
		`HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings|ProxySettingsPerUser`: uint32(0),
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyEnable`:                   uint32(1),
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyServer`:                   proxyAddr,
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings|ProxyOverride`:                 LocalBypass,
		`HKLM\SOFTWARE\Policies\Google\Chrome|DnsOverHttpsMode`:                                          "off",
		`HKLM\SOFTWARE\Policies\Google\Chrome|QuicAllowed`:                                               uint32(0),
		`HKLM\SOFTWARE\Policies\Google\Chrome|EncryptedClientHelloEnabled`:                               uint32(0),
		`HKLM\SOFTWARE\Policies\Microsoft\Edge|DnsOverHttpsMode`:                                         "off",
		`HKLM\SOFTWARE\Policies\Microsoft\Edge|QuicAllowed`:                                              uint32(0),
		`HKLM\SOFTWARE\Policies\Microsoft\Edge|EncryptedClientHelloEnabled`:                              uint32(0),
		`HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS|Enabled`:                                    uint32(0),
		`HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS|Locked`:                                     uint32(1),
		`HKLM\SOFTWARE\Policies\Mozilla\Firefox\Proxy|Mode`:                                              "system",
		`HKLM\SOFTWARE\Policies\Mozilla\Firefox\Proxy|Locked`:                                            uint32(1),
	}
}
