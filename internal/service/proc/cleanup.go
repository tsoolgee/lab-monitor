package proc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// CleanupDirs are wiped (contents only) when a session ends, so the next user
// finds nothing of the previous one (spec §12 item 21, SEC-F2/F3). Browser
// profiles go too: history, cookies, saved passwords, downloads list.
var CleanupDirs = []string{
	"Desktop", "Downloads", "Documents", "Pictures", "Videos", "Music",
	`AppData\Local\Temp`,
	`AppData\Local\Google\Chrome\User Data`,
	`AppData\Local\Microsoft\Edge\User Data`,
	`AppData\Roaming\Mozilla\Firefox\Profiles`,
	`AppData\Local\Mozilla\Firefox\Profiles`,
	`AppData\Roaming\Microsoft\Windows\Recent`,
}

// CleanProfile empties CleanupDirs inside profile. The profile must be a
// plain folder under usersRoot (e.g. C:\Users\kiosk); anything else is refused
// so a bad value can never wipe the wrong place. Links are removed, never followed.
func CleanProfile(profile, usersRoot string) (removed int, err error) {
	p, err := filepath.Abs(profile)
	if err != nil {
		return 0, err
	}
	root, _ := filepath.Abs(usersRoot)
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || strings.ContainsAny(rel, `\/`) {
		return 0, errors.New("refusing to clean outside a user profile folder")
	}
	if fi, err := os.Lstat(p); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("profile is not a plain folder")
	}
	var firstErr error
	for _, d := range CleanupDirs {
		dir := filepath.Join(p, d)
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				if firstErr == nil {
					firstErr = err // files still open: the next cleanup gets them
				}
				continue
			}
			removed++
		}
	}
	return removed, firstErr
}
