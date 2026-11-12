package core

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lab-monitor/internal/protocol"
)

// The station's logs for the panel: service.log (this service) and shell.log
// (the kiosk screen, which writes through the pipe). The panel asks with a
// signed GetLogs command; the tail of the file comes back in a log_upload
// message.

// StationLogs are the files the panel may read (by name only, never a path).
var StationLogs = map[string]string{"service": "service.log", "shell": "shell.log"}

// MaxLogUpload is the most of a log's end sent to the panel.
const MaxLogUpload = 512 << 10

func (s *Station) logPath(name string) string {
	return filepath.Join(s.files.Dir, "logs", StationLogs[name])
}

// TailFile returns the last max bytes of a file (from a line start).
func TailFile(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	start := int64(0)
	if fi.Size() > max {
		start = fi.Size() - max
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return "", err
	}
	t := strings.ToValidUTF8(string(b), "")
	if start > 0 {
		if i := strings.IndexByte(t, '\n'); i >= 0 {
			t = t[i+1:]
		}
	}
	return t, nil
}

// getLogs sends the end of a log to the server (command GetLogs).
func (s *Station) getLogs(commandID string, params json.RawMessage) (bool, string) {
	var p struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(params, &p) != nil || StationLogs[p.Name] == "" {
		return false, "bad_params"
	}
	text, err := TailFile(s.logPath(p.Name), MaxLogUpload)
	if err != nil {
		if os.IsNotExist(err) {
			text = "(הקובץ עוד לא קיים — אין רישומים)"
		} else {
			return false, "read_failed"
		}
	}
	s.mu.Lock()
	l := s.link
	s.mu.Unlock()
	if l == nil {
		return false, ErrOffline.Error()
	}
	l.send(protocol.MsgLogUpload, "", protocol.LogUploadBody{CommandID: commandID, Name: p.Name, Text: text})
	return true, "sent"
}

var shellLogMu sync.Mutex

// ShellLog appends lines from the kiosk screen to shell.log (rotated at 5 MB).
func (s *Station) ShellLog(text string) error {
	text = strings.TrimSpace(strings.ToValidUTF8(text, ""))
	if text == "" {
		return nil
	}
	if len(text) > 8<<10 {
		text = text[:8<<10]
	}
	shellLogMu.Lock()
	defer shellLogMu.Unlock()
	p := s.logPath("shell")
	os.MkdirAll(filepath.Dir(p), 0o700)
	if fi, err := os.Stat(p); err == nil && fi.Size() > 5<<20 {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(s.Now().Format(time.DateTime) + " " + strings.ReplaceAll(text, "\n", "\n    ") + "\n")
	return err
}
