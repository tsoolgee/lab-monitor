package store

import (
	"database/sql"
	"errors"
	"strings"
)

// ExitScopeAll is the scope of the global exit password.
const ExitScopeAll = "*"

// Exit password slots. Two passwords work side by side on every station:
//   - the SERVER password: scope "*" (all stations) or "<station>" (override);
//   - the LOCAL password: scope "local:<station>" — set at install or with the
//     local tool on the station, or from the panel for that station. The newest
//     change of the local password wins; it never replaces the server one.
const LocalPrefix = "local:"

// LocalScope is the scope of a station's local password.
func LocalScope(stationID string) string { return LocalPrefix + stationID }

// Exit password sources.
const (
	ExitSourceAdmin   = "admin"   // set in the admin panel
	ExitSourceStation = "station" // changed with the local tool on the station
)

// ExitPassword is one stored exit password.
type ExitPassword struct {
	Scope  string
	Hash   string
	SetAt  int64
	SetBy  string
	Source string
}

// SetExitPassword stores (replaces) the exit password for a scope.
func (t *Tx) SetExitPassword(scope, hash string, setAt int64, setBy, source string) error {
	if scope != ExitScopeAll {
		if _, err := t.StationByID(strings.TrimPrefix(scope, LocalPrefix)); err != nil {
			return err
		}
	}
	_, err := t.exec(`INSERT INTO exit_passwords (scope, hash, set_at, set_by, source) VALUES (?,?,?,?,?)
		ON CONFLICT(scope) DO UPDATE SET hash=excluded.hash, set_at=excluded.set_at, set_by=excluded.set_by, source=excluded.source`,
		scope, hash, setAt, setBy, source)
	return err
}

// ClearExitPassword removes a scope's password (a station then falls back to the global one).
func (t *Tx) ClearExitPassword(scope string) error {
	res, err := t.exec(`DELETE FROM exit_passwords WHERE scope=?`, scope)
	return mustAffect(res, err)
}

// ExitPasswordScope returns the password stored for exactly this scope.
func (t *Tx) ExitPasswordScope(scope string) (ExitPassword, error) {
	var e ExitPassword
	err := t.queryRow(`SELECT scope, hash, set_at, set_by, source FROM exit_passwords WHERE scope=?`, scope).
		Scan(&e.Scope, &e.Hash, &e.SetAt, &e.SetBy, &e.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// ExitPasswordFor returns the effective password of a station: its own override
// if it has one, otherwise the global one. ErrNotFound = exit disabled.
//
// A newer global password set by an admin also wins over an older station
// override, so "change it for everyone" really reaches every station.
func (t *Tx) ExitPasswordFor(stationID string) (ExitPassword, error) {
	st, errS := t.ExitPasswordScope(stationID)
	all, errA := t.ExitPasswordScope(ExitScopeAll)
	switch {
	case errS == nil && errA == nil:
		if all.SetAt > st.SetAt {
			return all, nil
		}
		return st, nil
	case errS == nil:
		return st, nil
	case errA == nil:
		return all, nil
	case errors.Is(errS, ErrNotFound) && errors.Is(errA, ErrNotFound):
		return ExitPassword{}, ErrNotFound
	case errS != nil && !errors.Is(errS, ErrNotFound):
		return ExitPassword{}, errS
	default:
		return ExitPassword{}, errA
	}
}

// LocalExitPasswordFor returns the station's local password (ErrNotFound = none).
func (t *Tx) LocalExitPasswordFor(stationID string) (ExitPassword, error) {
	return t.ExitPasswordScope(LocalScope(stationID))
}

// ListExitPasswords returns every stored scope (hashes included; the admin panel shows only metadata).
func (t *Tx) ListExitPasswords() ([]ExitPassword, error) {
	rows, err := t.query(`SELECT scope, hash, set_at, set_by, source FROM exit_passwords ORDER BY scope`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExitPassword
	for rows.Next() {
		var e ExitPassword
		if err := rows.Scan(&e.Scope, &e.Hash, &e.SetAt, &e.SetBy, &e.Source); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
