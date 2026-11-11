//go:build windows

package printmon

import "testing"

// Reads the real print queues (read only: nothing is paused or deleted).
func TestWinspoolReadOnly(t *testing.T) {
	ps, err := printers()
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := Winspool{}.Jobs()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d printers, %d jobs", len(ps), len(jobs))
}
