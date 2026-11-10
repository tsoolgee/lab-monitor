// Package backup makes consistent copies of the server database (users,
// balances, history, policies and the CA/signing keys) every night, keeps
// them for N days, and restores one (offline, from the command line).
package backup

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lab-monitor/internal/server/store"
)

// File is one backup on disk.
type File struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Taken int64  `json:"taken"`
}

const prefix, suffix = "kiosk-", ".db"

// Dir returns the backup folder (setting backup_dir, default <data>\backups).
func Dir(t *store.Tx, dataDir string) (string, error) {
	d, err := t.Setting(store.SetBackupDir)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(d) == "" {
		return filepath.Join(dataDir, "backups"), nil
	}
	return d, nil
}

// Now takes a backup immediately. Returns the file path.
func Now(ctx context.Context, st *store.Store, dataDir string) (string, error) {
	var dir, offsite, password string
	var keep int64
	if err := st.WithTx(ctx, func(t *store.Tx) error {
		var err error
		if dir, err = Dir(t, dataDir); err != nil {
			return err
		}
		if offsite, err = t.Setting(store.SetBackupOffsiteDir); err != nil {
			return err
		}
		password, _, err = t.Secret("backup_password")
		if err != nil {
			return err
		}
		keep, err = t.SettingInt(store.SetBackupKeepDays)
		return err
	}); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, prefix+st.Now().Format("20060102-150405")+suffix)
	if err := st.BackupTo(path); err != nil {
		os.Remove(path)
		return "", err
	}
	st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.SetMeta("backup.last", fmt.Sprint(t.Now())); err != nil {
			return err
		}
		if err := t.SetMeta("backup.last_file", path); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorSystem, "", "backup.done", "", map[string]string{"file": path}, "")
		return err
	})
	prune(dir, keep, st.Now())
	// the off-site copy (Google Drive folder), always encrypted
	if strings.TrimSpace(offsite) != "" {
		if password == "" {
			return path, errors.New("backup saved locally, but the Drive copy needs a backup password (admin panel)")
		}
		dst, err := copyOffsite(path, offsite, password, keep)
		if err != nil {
			return path, fmt.Errorf("backup saved locally, Drive copy failed: %w", err)
		}
		st.WithTx(ctx, func(t *store.Tx) error {
			if err := t.SetMeta("backup.last_offsite", fmt.Sprint(t.Now())); err != nil {
				return err
			}
			return t.SetMeta("backup.last_offsite_file", dst)
		})
	}
	return path, nil
}

func nowUnix() int64 { return time.Now().Unix() }

func prune(dir string, keepDays int64, now time.Time) {
	if keepDays <= 0 {
		return
	}
	for _, f := range List(dir) {
		if now.Unix()-f.Taken > keepDays*86400 {
			os.Remove(filepath.Join(dir, f.Name))
		}
	}
}

// List returns the backups in dir, newest first.
func List(dir string) []File {
	ents, _ := os.ReadDir(dir)
	var out []File
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, suffix) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, File{Name: n, Size: fi.Size(), Taken: fi.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

// Run takes the nightly backup at backup_hour (local time) once a day.
func Run(ctx context.Context, st *store.Store, dataDir string, lg *log.Logger, onFail func(error)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var hour int64
		var last string
		st.WithTx(ctx, func(x *store.Tx) error {
			hour, _ = x.SettingInt(store.SetBackupHour)
			last, _ = x.Meta("backup.last")
			return nil
		})
		now := st.Now()
		if hour < 0 || int64(now.Hour()) != hour {
			continue
		}
		if last != "" {
			var ts int64
			fmt.Sscan(last, &ts)
			if now.Unix()-ts < 20*3600 {
				continue // already backed up today
			}
		}
		if p, err := Now(ctx, st, dataDir); err != nil {
			lg.Printf("backup failed: %v", err)
			if onFail != nil {
				onFail(err)
			}
		} else {
			lg.Printf("backup: %s", p)
		}
	}
}

// RestoreFile is Restore for a local (.db) or encrypted (.db.enc, from Drive) backup.
func RestoreFile(dataDir, backupFile, password string) error {
	if !IsEncrypted(backupFile) {
		return Restore(dataDir, backupFile)
	}
	enc, err := os.ReadFile(backupFile)
	if err != nil {
		return err
	}
	plain, err := Decrypt(enc, password)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dataDir, "restore-tmp.db")
	if err := os.WriteFile(tmp, plain, 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return Restore(dataDir, tmp)
}

// Restore replaces the database with a backup. The server must be stopped.
// The current database is kept as kiosk.db.before-restore-<time>. Policy
// versions are raised afterwards so stations accept new policies again (they
// refuse versions they already passed — rollback protection).
func Restore(dataDir, backupFile string) error {
	db := filepath.Join(dataDir, "kiosk.db")
	if _, err := os.Stat(backupFile); err != nil {
		return err
	}
	keep := db + ".before-restore-" + time.Now().Format("20060102-150405")
	if _, err := os.Stat(db); err == nil {
		if err := os.Rename(db, keep); err != nil {
			return errors.New("the database is in use: stop the KioskServer service first")
		}
	}
	os.Remove(db + "-wal")
	os.Remove(db + "-shm")
	b, err := os.ReadFile(backupFile)
	if err != nil {
		return err
	}
	if err := os.WriteFile(db, b, 0o600); err != nil {
		return err
	}
	st, err := store.Open(db)
	if err != nil {
		os.Remove(db)
		os.Rename(keep, db)
		return fmt.Errorf("backup unreadable, nothing changed: %w", err)
	}
	defer st.Close()
	return st.WithTx(context.Background(), func(t *store.Tx) error {
		if err := t.BumpPolicyVersions(100000); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorSystem, "", "backup.restored", "", map[string]string{"file": backupFile, "previous": keep}, "")
		return err
	})
}
