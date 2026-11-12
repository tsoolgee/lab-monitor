package app

import (
	"testing"
	"time"
)

// One station at a time, only free ones, the next after the previous came back.
func TestRolloutOneAtATime(t *testing.T) {
	var r Rollout
	now := time.Unix(1_800_000_000, 0)
	sts := []RolloutStation{
		{ID: "PC-01", Version: "0.0.24", Online: true},
		{ID: "PC-02", Version: "0.0.23", Online: true, InUse: true}, // someone is using it
		{ID: "PC-03", Version: "0.0.23", Online: true},
		{ID: "PC-04", Version: "0.0.23", Online: false},
		{ID: "PC-05", Version: "0.0.23", Online: true},
	}
	if got := r.Next("0.0.24", sts, now); got != "PC-03" {
		t.Fatalf("first: %q (PC-01 is up to date, PC-02 is in use)", got)
	}
	if got := r.Next("0.0.24", sts, now.Add(time.Minute)); got != "" {
		t.Fatalf("must wait for PC-03: %q", got)
	}
	sts[2].Version = "0.0.24" // PC-03 came back on the new version
	if got := r.Next("0.0.24", sts, now.Add(2*time.Minute)); got != "PC-05" {
		t.Fatalf("next: %q", got)
	}
	// PC-05 never comes back: after the timeout the next one, PC-05 later
	sts[1].InUse = false
	if got := r.Next("0.0.24", sts, now.Add(2*time.Minute+RolloutTimeout+time.Second)); got != "PC-02" {
		t.Fatalf("after a timeout: %q", got)
	}
	// a server-only release (same station version): nothing to do
	var r2 Rollout
	if got := r2.Next("0.0.23", []RolloutStation{{ID: "X", Version: "0.0.23", Online: true}}, now); got != "" {
		t.Fatalf("same version: %q", got)
	}
}

// A station whose automatic update is off is skipped.
func TestRolloutSkipsAutoOff(t *testing.T) {
	var r Rollout
	now := time.Unix(1_800_000_000, 0)
	sts := []RolloutStation{
		{ID: "PC-01", Version: "0.0.23", Online: true, AutoOff: true},
		{ID: "PC-02", Version: "0.0.23", Online: true},
	}
	if got := r.Next("0.0.24", sts, now); got != "PC-02" {
		t.Fatalf("got %q, PC-01 is off", got)
	}
}
