package app

import (
	"testing"
	"time"
)

func TestQuietForUpdate(t *testing.T) {
	day := time.Date(2026, 11, 11, 14, 0, 0, 0, time.Local)
	night := time.Date(2026, 11, 11, 3, 30, 0, 0, time.Local)
	if !QuietForUpdate(0, day) || QuietForUpdate(2, day) || !QuietForUpdate(2, night) {
		t.Fatal("quiet = nobody connected, or 03:00-05:00")
	}
}
