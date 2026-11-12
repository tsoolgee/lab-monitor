package main

import (
	"context"
	"fmt"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/service/core"
	"lab-monitor/internal/service/netguard"
)

// startEnforcement runs the network enforcement around the station core.
// enforce=false (console development runs) starts the proxy but never touches
// the firewall or the registry of the machine.
func startEnforcement(ctx context.Context, st *core.Station, cfg core.Config, enforce bool) error {
	port := cfg.ProxyPort
	if port == 0 {
		port = 3128
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	px := &netguard.Proxy{Log: st.Log,
		Rules: func() netguard.Rules {
			sn := st.Snapshot()
			if sn.Maintenance {
				// out of the kiosk (F8 / maintenance): the web is open until the lock is back
				return netguard.Rules{Enabled: true, Allow: []string{"*"}, AllowInternal: true}
			}
			if sn.Session != nil && sn.Session.KioskAdmin {
				// a kiosk admin (marked on the server) is logged in: no site list for them,
				// including the local network; it closes again when they log out
				return netguard.Rules{Enabled: true, Allow: []string{"*"}, AllowInternal: true}
			}
			p := st.Policy()
			if p == nil || !st.PolicyUsable() || !p.Features["proxy"] {
				return netguard.Rules{} // fail-closed: nothing allowed
			}
			return netguard.Rules{Enabled: true, Allow: p.AllowURLs, Block: p.BlockURLs}
		},
		Report: func(d netguard.Decision) {
			if !d.Allowed { // allowed traffic is not reported one by one (volume)
				prefix := "blocked:"
				switch d.Reason {
				case "upstream_error", "bad_tls", "sni_mismatch":
					prefix = "error:" // the site is allowed but couldn't be reached: not for the "blocked sites" list
				}
				st.ReportEvent("proxy", "info", map[string]any{"dest": fmt.Sprintf("%s:%d", d.Host, d.Port), "decision": prefix + d.Reason})
			}
		}}
	if _, err := px.Listen(addr); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	go func() { <-ctx.Done(); px.Close() }()

	var guard *netguard.Guard
	if enforce && cfg.KioskUser != "" {
		sid, err := netguard.LookupUserSID(cfg.KioskUser)
		if err != nil {
			return fmt.Errorf("kiosk user %q: %w", cfg.KioskUser, err)
		}
		guard = &netguard.Guard{SID: sid, ProxyAddr: addr, Log: st.Log, Debug: cfg.Debug,
			// someone changed our proxy settings or firewall rules: critical, and already restored
			OnTamper: func(kind, detail string) {
				st.ReportEvent("security", "critical", map[string]any{"kind": kind, "changed": detail, "restored": true})
			},
			// a kiosk admin (marked on the server) is logged in: straight to the
			// network, no proxy and no firewall block, until they log out
			Open: func() bool {
				sn := st.Snapshot()
				return sn.Session != nil && sn.Session.KioskAdmin
			},
			OnOpen: func(open bool) {
				if open {
					st.ReportEvent("security", "info", map[string]any{"kind": "admin_network_open"})
				} else {
					st.ReportEvent("security", "info", map[string]any{"kind": "admin_network_closed"})
				}
			}}
		go guard.Run(ctx, time.Minute)
	}
	st.Integrity = func() protocol.Integrity {
		i := protocol.Integrity{Unchecked: []string{"service_hash", "shell_hash", "gpo"}}
		if guard == nil || !guard.Checked() { // not checked yet (service just started): unknown, not failed
			i.Unchecked = append(i.Unchecked, "firewall", "proxy")
			return i
		}
		i.FirewallOK, i.ProxyOK = guard.Status()
		return i
	}
	return nil
}
