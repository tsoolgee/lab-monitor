package store

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
)

// App catalog: programs the admin approved. Some are open to everyone, the
// rest are opened per user. Everything else is blocked (default).
//
// An app is identified by its FULL PATH inside a folder users cannot write to,
// optionally pinned to the file's SHA-256 — never by its name, so renaming or
// copying a file never makes it allowed.

// CatalogApp is one approved program.
type CatalogApp struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	ForAll bool   `json:"for_all"`
	Kind   string `json:"kind"` // AppKindApp (in the menu) or AppKindSystem (hidden, starts by itself)
}

// App kinds.
const (
	AppKindApp    = "app"
	AppKindSystem = "system"
)

func normKind(k string) string {
	if k == AppKindSystem {
		return AppKindSystem
	}
	return AppKindApp
}

var (
	ErrBadAppPath = errors.New("bad_app_path")
	hexRe         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	driveRe       = regexp.MustCompile(`^[a-z]:\\`)
)

// protectedRoots: folders only administrators can write to.
var protectedRoots = []string{`\program files\`, `\program files (x86)\`, `\windows\`}

func normAppPath(p string) string {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(p, "/", `\`)))
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

// ValidateApp checks a catalog entry: a full .exe path in a protected folder, optional SHA-256.
func ValidateApp(a CatalogApp) error {
	p := normAppPath(a.Path)
	if strings.TrimSpace(a.Name) == "" || !driveRe.MatchString(p) || !strings.HasSuffix(p, ".exe") ||
		strings.Contains(p, `\..\`) || strings.ContainsAny(p, `*?"<>|`) {
		return ErrBadAppPath
	}
	ok := false
	for _, r := range protectedRoots {
		if strings.HasPrefix(p[2:], r) {
			ok = true
		}
	}
	if !ok {
		return ErrBadAppPath
	}
	if a.SHA256 != "" && !hexRe.MatchString(a.SHA256) {
		return ErrBadAppPath
	}
	return nil
}

func scanApp(r interface{ Scan(...any) error }) (CatalogApp, error) {
	var a CatalogApp
	var all int64
	err := r.Scan(&a.ID, &a.Name, &a.Path, &a.SHA256, &all, &a.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	a.ForAll = all != 0
	return a, err
}

func (t *Tx) apps(q string, args ...any) ([]CatalogApp, error) {
	rows, err := t.query(`SELECT id, name, path, sha256, for_all, kind FROM app_catalog `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CatalogApp{}
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListApps returns the catalog.
func (t *Tx) ListApps() ([]CatalogApp, error) { return t.apps(`ORDER BY for_all DESC, name`) }

// CreateApp adds a validated app.
func (t *Tx) CreateApp(a CatalogApp) (int64, error) {
	if err := ValidateApp(a); err != nil {
		return 0, err
	}
	res, err := t.exec(`INSERT INTO app_catalog (name, path, sha256, for_all, kind) VALUES (?,?,?,?,?)`,
		strings.TrimSpace(a.Name), strings.TrimSpace(a.Path), strings.ToLower(a.SHA256), boolInt(a.ForAll), normKind(a.Kind))
	if isUnique(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateApp replaces an app.
func (t *Tx) UpdateApp(a CatalogApp) error {
	if err := ValidateApp(a); err != nil {
		return err
	}
	res, err := t.exec(`UPDATE app_catalog SET name=?, path=?, sha256=?, for_all=?, kind=? WHERE id=?`,
		strings.TrimSpace(a.Name), strings.TrimSpace(a.Path), strings.ToLower(a.SHA256), boolInt(a.ForAll), normKind(a.Kind), a.ID)
	if isUnique(err) {
		return ErrConflict
	}
	return mustAffect(res, err)
}

// DeleteApp removes an app and every user's grant of it.
func (t *Tx) DeleteApp(id int64) error {
	if _, err := t.exec(`DELETE FROM user_apps WHERE app_id=?`, id); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM group_apps WHERE app_id=?`, id); err != nil {
		return err
	}
	res, err := t.exec(`DELETE FROM app_catalog WHERE id=?`, id)
	return mustAffect(res, err)
}

// UserAppIDs returns the apps opened for one user (besides the for-all ones).
func (t *Tx) UserAppIDs(userID int64) ([]int64, error) {
	rows, err := t.query(`SELECT app_id FROM user_apps WHERE user_id=? AND expires_at IS NULL ORDER BY app_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUserApps replaces the user's opened apps.
func (t *Tx) SetUserApps(userID int64, appIDs []int64) error {
	if _, err := t.UserByID(userID); err != nil {
		return err
	}
	// permanent grants only: temporary ones are managed on their own
	if _, err := t.exec(`DELETE FROM user_apps WHERE user_id=? AND expires_at IS NULL`, userID); err != nil {
		return err
	}
	for _, id := range appIDs {
		if _, err := t.exec(`INSERT INTO user_apps (user_id, app_id) SELECT ?, id FROM app_catalog WHERE id=?
			ON CONFLICT(user_id, app_id) DO UPDATE SET expires_at=NULL`, userID, id); err != nil {
			return err
		}
	}
	return nil
}

// AppsForUser: the for-all apps, the user's own (temporary ones until they end)
// and the ones opened for the user's group (userID 0 = for-all only).
func (t *Tx) AppsForUser(userID int64) ([]CatalogApp, error) {
	return t.apps(`WHERE for_all=1
		OR id IN (SELECT app_id FROM user_apps WHERE user_id=? AND (expires_at IS NULL OR expires_at > ?))
		OR id IN (SELECT app_id FROM group_apps WHERE group_id=(SELECT role_group_id FROM users WHERE id=?))
		ORDER BY name`, userID, t.now, userID)
}
