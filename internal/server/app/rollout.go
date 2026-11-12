package app

import (
	"context"
	"log"
	"sync"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

// Rolling station updates: with auto_update on, a new station version that the
// server downloaded goes to the stations one at a time, each only while
// nobody is using it. The next one starts when the previous came back on the
// new version (or after RolloutTimeout), so the server is not loaded and the
// room never goes down all at once.

const (
	RolloutEvery   = 30 * time.Second
	RolloutTimeout = 15 * time.Minute // longer than any update should take
	RolloutRetry   = time.Hour        // a station that did not come back is tried again later
)

// RolloutStation is what the manager knows about one station.
type RolloutStation struct {
	ID, Version string
	Online      bool // connected now
	InUse       bool // someone is logged in (lobby or session)
	Maintenance bool // an administrator opened it: not now
	AutoOff     bool // automatic update is off for this station (its own switch, or all stations)
}

// Rollout keeps the one station being updated now and the ones to leave for a while.
type Rollout struct {
	mu       sync.Mutex
	current  string    // the station updating now ("" = none)
	target   string    // the station version it was sent
	since    time.Time // when it was sent
	failedAt map[string]time.Time
}

// Next decides one step: the station to send the update to now ("" = none).
// target is the newest station version the server has; now is the clock.
func (r *Rollout) Next(target string, sts []RolloutStation, now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failedAt == nil {
		r.failedAt = map[string]time.Time{}
	}
	if r.current != "" { // one at a time: wait for it to come back on the new version
		for _, s := range sts {
			if s.ID == r.current && s.Online && s.Version == r.target {
				r.current = ""
			}
		}
		if r.current != "" {
			if now.Sub(r.since) < RolloutTimeout {
				return ""
			}
			r.failedAt[r.current] = now // did not come back in time: the next one, this one later
			r.current = ""
		}
	}
	for _, s := range sts {
		if !s.Online || s.InUse || s.Maintenance || s.AutoOff || s.Version == "" {
			continue
		}
		if c, ok := updates.CompareVersions(target, s.Version); !ok || c <= 0 {
			continue // up to date (or a development build)
		}
		if t, bad := r.failedAt[s.ID]; bad && now.Sub(t) < RolloutRetry {
			continue
		}
		r.current, r.target, r.since = s.ID, target, now
		return s.ID
	}
	return ""
}

// Current is the station being updated now and since when ("" = none).
func (r *Rollout) Current() (string, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current, r.since
}

// rolloutLoop runs the rolling update while the server runs.
func rolloutLoop(ctx context.Context, st *store.Store, h *hub.Hub, us updates.Store, ro *Rollout, lg *log.Logger) {
	t := time.NewTicker(RolloutEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		on := false // at least one station updates automatically
		var sts []RolloutStation
		st.WithTx(ctx, func(tx *store.Tx) error {
			allOn, err := tx.Feature(store.FeatAutoUpdate)
			if err != nil {
				return err
			}
			modes, err := tx.StationAutoUpdateModes()
			if err != nil {
				return err
			}
			all, err := tx.ListStations()
			if err != nil {
				return err
			}
			conn := h.Connected()
			for _, s := range all {
				auto := store.EffectiveAutoUpdate(modes[s.StationID], allOn)
				on = on || auto
				open, _ := tx.OpenSessionsForStation(s.StationID)
				sts = append(sts, RolloutStation{ID: s.StationID, Version: s.ServiceVersion, Online: conn[s.StationID],
					InUse: len(open) > 0, Maintenance: s.Status == "Maintenance", AutoOff: !auto})
			}
			return nil
		})
		if !on {
			continue
		}
		target, release := us.StationLatest()
		if target == "" {
			continue
		}
		id := ro.Next(target, sts, time.Now())
		if id == "" {
			continue
		}
		m, err := us.Manifest(release)
		if err != nil {
			continue
		}
		params := protocol.UpdateParams{Version: m.Version, Files: m.Files, AtRestart: false}
		if _, err := h.Enqueue(ctx, id, protocol.CmdUpdateAgent, params, 10*time.Minute, "system:rollout"); err != nil {
			lg.Printf("rollout: %s: %v", id, err)
			continue
		}
		lg.Printf("rollout: updating %s to station version %s", id, m.Version)
		st.WithTx(ctx, func(tx *store.Tx) error {
			_, err := tx.Audit(store.ActorSystem, "", "updates.rollout", "station:"+id, map[string]string{"version": m.Version}, "")
			return err
		})
	}
}
