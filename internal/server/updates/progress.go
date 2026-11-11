package updates

import (
	"io"
	"sync"
	"time"
)

// Progress of the server's download from GitHub. It lives in the server (not
// in the browser), so a refreshed or reopened panel still sees the download
// that is running, and how far it got.
type Progress struct {
	Running  bool   `json:"running"`
	Version  string `json:"version,omitempty"`
	Stage    string `json:"stage,omitempty"` // list | station | server | verify | done | failed
	Done     int64  `json:"done"`            // bytes downloaded so far (both files)
	Total    int64  `json:"total"`           // 0 = not known yet
	Error    string `json:"error,omitempty"`
	Started  int64  `json:"started,omitempty"`
	Finished int64  `json:"finished,omitempty"`
}

var (
	progMu sync.Mutex
	prog   Progress
)

// CurrentProgress is the last (or running) download.
func CurrentProgress() Progress {
	progMu.Lock()
	defer progMu.Unlock()
	return prog
}

// TryStart marks a download as running; false when one already runs.
func TryStart(version string) bool {
	progMu.Lock()
	defer progMu.Unlock()
	if prog.Running {
		return false
	}
	prog = Progress{Running: true, Version: version, Stage: "list", Started: time.Now().Unix()}
	return true
}

// Finish records the result of the running download.
func Finish(err error) {
	progMu.Lock()
	defer progMu.Unlock()
	prog.Running, prog.Finished = false, time.Now().Unix()
	if err != nil {
		prog.Stage, prog.Error = "failed", err.Error()
		return
	}
	prog.Stage = "done"
	if prog.Total > 0 {
		prog.Done = prog.Total
	}
}

func setProgress(f func(p *Progress)) {
	progMu.Lock()
	f(&prog)
	progMu.Unlock()
}

// counter adds what is read to the download's progress.
type counter struct{ r io.Reader }

func (c counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		setProgress(func(p *Progress) { p.Done += int64(n) })
	}
	return n, err
}
