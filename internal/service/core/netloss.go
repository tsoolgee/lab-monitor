package core

import "time"

// Reboot when the server has been unreachable for a while (default 3 minutes,
// set by the server: net_loss_reboot_sec, 0 = never). Guards against a reboot
// loop when the server itself is down:
//   - after such a reboot, the next one waits until the station has connected
//     again at least once, or NetRebootRetry has passed;
//   - at most MaxNetReboots per 24 hours;
//   - never in maintenance (admin maintenance or after the F8 exit).

const (
	DefaultNetLossReboot = 180 * time.Second
	NetRebootRetry       = time.Hour
	MaxNetReboots        = 3
)

func (s *Station) netLossLimit() time.Duration {
	if s.cfg.Debug {
		return 0
	}
	if s.policy != nil && s.policy.NetLossRebootSec != nil {
		return time.Duration(*s.policy.NetLossRebootSec) * time.Second
	}
	return DefaultNetLossReboot
}

func (s *Station) checkNetLoss() {
	now := s.Now()
	s.mu.Lock()
	limit := s.netLossLimit()
	if s.connected || limit <= 0 || s.p.MaintUntil > now.Unix() || now.Sub(s.lostAt) < limit {
		s.mu.Unlock()
		return
	}
	// keep only the last 24 hours
	var recent []int64
	for _, t := range s.p.NetReboots {
		if now.Unix()-t < 86400 {
			recent = append(recent, t)
		}
	}
	s.p.NetReboots = recent
	if len(recent) >= MaxNetReboots {
		s.mu.Unlock()
		return
	}
	if s.p.NetRebootWaiting && len(recent) > 0 && now.Unix()-recent[len(recent)-1] < int64(NetRebootRetry/time.Second) {
		s.mu.Unlock()
		return // rebooted already and never got the server back: don't loop
	}
	s.p.NetReboots = append(s.p.NetReboots, now.Unix())
	s.p.NetRebootWaiting = true
	s.saveLocked()
	s.mu.Unlock()
	s.Log.Printf("no connection to the server for %s: rebooting", limit)
	s.endSession("station_offline")
	if err := s.Actions.Power(true); err != nil {
		s.Log.Printf("reboot: %v", err)
	}
}

// netConnected is called on every successful connection.
func (s *Station) netConnected() {
	s.mu.Lock()
	report := s.p.NetRebootWaiting
	n := len(s.p.NetReboots)
	s.p.NetRebootWaiting = false
	s.saveLocked()
	s.mu.Unlock()
	if report {
		s.event("security", "warning", map[string]any{"kind": "network_loss_reboot", "reboots_24h": n})
	}
}
