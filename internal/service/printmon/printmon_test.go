package printmon

import (
	"errors"
	"testing"
	"time"
)

type fakeSp struct {
	jobs                     []Job
	paused, resumed, deleted []uint32
}

func (f *fakeSp) Jobs() ([]Job, error) { return f.jobs, nil }
func (f *fakeSp) Pause(_ string, id uint32) error {
	f.paused = append(f.paused, id)
	for i := range f.jobs {
		if f.jobs[i].ID == id {
			f.jobs[i].Status |= StatusPaused
		}
	}
	return nil
}
func (f *fakeSp) Resume(_ string, id uint32) error { f.resumed = append(f.resumed, id); return nil }
func (f *fakeSp) Delete(_ string, id uint32) error { f.deleted = append(f.deleted, id); return nil }

func TestPaidPrinting(t *testing.T) {
	sp := &fakeSp{jobs: []Job{
		{Printer: "HP", ID: 1, User: "kiosk", Document: "a.docx", Status: StatusSpooling},
		{Printer: "HP", ID: 2, User: "Admin", Document: "mine.pdf", Status: StatusSpooling}, // not the kiosk user
	}}
	var charged []int64
	credit := int64(3) // sheets the user can pay for
	var notices []string
	m := &Monitor{Sp: sp, KioskUser: "KIOSK",
		Charge: func(sheets int64, color bool, what string, started bool) (string, error) {
			charged = append(charged, sheets)
			if sheets > credit {
				return "no credit", errors.New("no_credit")
			}
			credit -= sheets
			return "ok", nil
		},
		Notice: func(s string) { notices = append(notices, s) }}
	now := time.Unix(1000, 0)
	m.Step(now)
	if len(sp.paused) != 1 || sp.paused[0] != 1 || len(charged) != 0 {
		t.Fatalf("held while spooling: paused %v charged %v", sp.paused, charged)
	}
	// spooling done: 1 page x 2 copies
	sp.jobs[0].Status &^= StatusSpooling
	sp.jobs[0].Pages, sp.jobs[0].Copies = 1, 2
	m.Step(now.Add(time.Second))
	if len(charged) != 1 || charged[0] != 2 || len(sp.resumed) != 1 {
		t.Fatalf("charge + release: %v %v", charged, sp.resumed)
	}
	m.Step(now.Add(2 * time.Second)) // seen again: not charged twice
	if len(charged) != 1 {
		t.Fatal("charged twice")
	}
	// a second job the user can't pay for is deleted
	sp.jobs = append(sp.jobs, Job{Printer: "HP", ID: 3, User: "kiosk", Pages: 5})
	m.Step(now.Add(3 * time.Second))
	if len(sp.deleted) != 1 || sp.deleted[0] != 3 || notices[len(notices)-1] != "no credit" {
		t.Fatalf("no credit: deleted %v notices %v", sp.deleted, notices)
	}
	// a job stuck spooling is deleted after the timeout
	sp.jobs = []Job{{Printer: "HP", ID: 4, User: "kiosk", Status: StatusSpooling}}
	m.Step(now.Add(4 * time.Second))
	m.Step(now.Add(5 * time.Minute))
	if sp.deleted[len(sp.deleted)-1] != 4 {
		t.Fatalf("stuck job: %v", sp.deleted)
	}
	// maintenance (F8): printing is free, nothing held
	m.Free = func() bool { return true }
	sp.jobs = []Job{{Printer: "HP", ID: 5, User: "kiosk", Status: StatusSpooling}}
	before := len(sp.paused)
	m.Step(now.Add(6 * time.Minute))
	if len(sp.paused) != before {
		t.Fatal("held during maintenance")
	}
}
