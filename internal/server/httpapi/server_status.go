package httpapi

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"lab-monitor/internal/server/backup"
	"lab-monitor/internal/server/store"
)

// ServerRoutes: backups + server health (item 6).
func (a *Admin) ServerRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/server"
	mux.HandleFunc("GET "+p, a.authed(PermView, a.serverStatus))
	mux.HandleFunc("POST "+p+"/backup", a.authed(PermSettings, a.backupNow))
	mux.HandleFunc("PUT "+p+"/backup-password", a.authed(PermSettings, a.setBackupPassword))
}

// dirSize sums the files under dir.
func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// ServerHealth is what the "שרת" tab shows.
type ServerHealth struct {
	Version       string        `json:"version"`
	UptimeSec     int64         `json:"uptime_sec"`
	DiskFree      int64         `json:"disk_free"`
	DiskTotal     int64         `json:"disk_total"`
	DBSize        int64         `json:"db_size"`
	Screenshots   int64         `json:"screenshots_size"`
	Updates       int64         `json:"updates_size"`
	DataDir       string        `json:"data_dir"`
	BackupDir     string        `json:"backup_dir"`
	LastBackup    int64         `json:"last_backup"`
	OffsiteDir    string        `json:"offsite_dir"`
	LastOffsite   int64         `json:"last_offsite"`
	PasswordSet   bool          `json:"backup_password_set"`
	Backups       []backup.File `json:"backups"`
	GoRoutines    int           `json:"goroutines"`
	StationsTotal int           `json:"stations_total"`
	StationsOn    int           `json:"stations_online"`
}

func (a *Admin) health(ctx context.Context) (ServerHealth, error) {
	h := ServerHealth{Version: a.ServerVersion, UptimeSec: int64(time.Since(a.Started) / time.Second), DataDir: a.DataDir,
		GoRoutines: runtime.NumGoroutine()}
	h.DiskFree, h.DiskTotal = diskSpace(a.DataDir)
	for _, f := range []string{"kiosk.db", "kiosk.db-wal"} {
		if fi, err := os.Stat(filepath.Join(a.DataDir, f)); err == nil {
			h.DBSize += fi.Size()
		}
	}
	h.Screenshots = dirSize(filepath.Join(a.DataDir, "screenshots"))
	h.Updates = dirSize(filepath.Join(a.DataDir, "updates"))
	err := a.St.WithTx(ctx, func(t *store.Tx) error {
		var err error
		if h.BackupDir, err = backup.Dir(t, a.DataDir); err != nil {
			return err
		}
		last, _ := t.Meta("backup.last")
		h.LastBackup, _ = strconv.ParseInt(last, 10, 64)
		lo, _ := t.Meta("backup.last_offsite")
		h.LastOffsite, _ = strconv.ParseInt(lo, 10, 64)
		h.OffsiteDir, _ = t.Setting(store.SetBackupOffsiteDir)
		pw, _, _ := t.Secret("backup_password")
		h.PasswordSet = pw != ""
		sts, err := t.ListStations()
		h.StationsTotal = len(sts)
		for _, s := range sts {
			if s.Status == store.StationOnline {
				h.StationsOn++
			}
		}
		return err
	})
	h.Backups = backup.List(h.BackupDir)
	if len(h.Backups) > 20 {
		h.Backups = h.Backups[:20]
	}
	return h, err
}

func (a *Admin) serverStatus(w http.ResponseWriter, r *http.Request, s *Session) {
	h, err := a.health(r.Context())
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (a *Admin) setBackupPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if len(req.Password) < 8 {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetSecret("backup_password", req.Password); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "backup.password_set", "", nil)
	})
}

func (a *Admin) backupNow(w http.ResponseWriter, r *http.Request, s *Session) {
	p, err := backup.Now(r.Context(), a.St, a.DataDir)
	if err != nil {
		a.Notify("backup_failed", "", err.Error())
		if p != "" { // local backup fine, only the Drive copy failed
			writeJSON(w, http.StatusOK, map[string]string{"file": p, "warning": err.Error()})
			return
		}
		fail(w, http.StatusInternalServerError, "backup_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"file": p})
}

// DiskFree is the free space of the volume holding dir (0 = unknown).
func DiskFree(dir string) int64 { f, _ := diskSpace(dir); return f }
