// Package printmon makes printing on a station paid: every print job of the
// kiosk user is paused as soon as it appears in a local print queue, its pages
// are counted when spooling ends, and it is released only after the server
// charged it; otherwise it is deleted and the user is told why.
//
// Limits: only queues on this PC are watched (a printer shared from another PC
// spools there), and a job that a fast printer starts before the first check
// (every half second) is charged after the fact.
package printmon

import (
	"fmt"
	"strings"
	"time"
)

// Job is one entry of a print queue.
type Job struct {
	Submitted string // when it was queued (part of the job's identity: ids restart)
	Printer  string
	ID       uint32
	User     string
	Document string
	Status   uint32
	Pages    int // total pages of one copy (known once spooled)
	Copies   int
	Color    bool
}

// Spooler job status bits (winspool).
const (
	StatusPaused   = 0x1
	StatusError    = 0x2
	StatusDeleting = 0x4
	StatusSpooling = 0x8
	StatusPrinting = 0x10
	StatusPrinted  = 0x80
	StatusDeleted  = 0x100
)

// Spooler is the print system (winspool on Windows, a fake in tests).
type Spooler interface {
	Jobs() ([]Job, error)
	Pause(printer string, id uint32) error
	Resume(printer string, id uint32) error
	Delete(printer string, id uint32) error
}

// Monitor decides what happens to each job.
type Monitor struct {
	Sp        Spooler
	KioskUser string
	// Charge asks the server; nil error = charged (or free), release the job.
	// started = the printer is already printing it (charged after the fact).
	Charge func(sheets int64, color bool, what string, started bool) (notice string, err error)
	// Done remembers handled jobs across a restart (nil = memory only).
	Done interface {
		Has(key string) bool
		Add(key string)
	}
	// Notice shows a message on the kiosk screen.
	Notice func(string)
	// Free: no charging now (maintenance after F8, or the station isn't enforcing).
	Free func() bool
	// SpoolTimeout: a job still spooling after this long is deleted.
	SpoolTimeout time.Duration

	jobs map[string]*tracked
}

type tracked struct {
	first time.Time
	done  bool
}

func key(j Job) string { return fmt.Sprintf("%s\x00%d\x00%s", j.Printer, j.ID, j.Submitted) }

// Step looks at the queues once.
func (m *Monitor) Step(now time.Time) error {
	if m.jobs == nil {
		m.jobs = map[string]*tracked{}
	}
	if m.SpoolTimeout == 0 {
		m.SpoolTimeout = 3 * time.Minute
	}
	jobs, err := m.Sp.Jobs()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, j := range jobs {
		k := key(j)
		present[k] = true
		if !strings.EqualFold(j.User, m.KioskUser) || j.Status&(StatusDeleting|StatusDeleted) != 0 {
			continue
		}
		t := m.jobs[k]
		if t == nil && m.Done != nil && m.Done.Has(k+"\x00"+j.Document) {
			m.jobs[k] = &tracked{first: now, done: true} // charged before the service restarted
			continue
		}
		if t == nil {
			t = &tracked{first: now}
			m.jobs[k] = t
			if m.Free != nil && m.Free() {
				t.done = true
				continue
			}
			if j.Status&(StatusPrinting|StatusPrinted) == 0 {
				m.Sp.Pause(j.Printer, j.ID) // hold it until it is paid
			}
		}
		if t.done {
			continue
		}
		started := j.Status&(StatusPrinting|StatusPrinted) != 0 && j.Status&StatusPaused == 0
		if j.Status&StatusSpooling != 0 && !started {
			if now.Sub(t.first) > m.SpoolTimeout {
				m.Sp.Delete(j.Printer, j.ID)
				t.done = true
				m.say("ההדפסה בוטלה: המסמך לא הסתיים להישלח למדפסת")
			}
			continue // pages are known only when spooling ends
		}
		t.done = true
		pages, copies := max(1, j.Pages), max(1, j.Copies)
		sheets := int64(pages * copies)
		what := strings.TrimSpace(j.Printer + " · " + j.Document)
		notice, err := m.Charge(sheets, j.Color, what, started)
		if m.Done != nil {
			m.Done.Add(k + "\x00" + j.Document)
		}
		switch {
		case started:
			// a fast printer was quicker than us: it is charged anyway (into the debt if needed)
		case err == nil:
			m.Sp.Resume(j.Printer, j.ID)
		default:
			m.Sp.Delete(j.Printer, j.ID)
		}
		m.say(notice)
	}
	for k := range m.jobs {
		if !present[k] {
			delete(m.jobs, k)
		}
	}
	return nil
}

func (m *Monitor) say(s string) {
	if s != "" && m.Notice != nil {
		m.Notice(s)
	}
}
