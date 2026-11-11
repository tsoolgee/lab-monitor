// Package store is the server's persistence layer over SQLite (spec section 4.2).
//
// Rules this package guarantees:
//   - every balance change goes through the ledger, atomically, and a balance can
//     never go negative (FR-ACC1, FR-ACC4);
//   - the audit log is append-only and hash-chained (SEC-V6);
//   - every state-changing call can be wrapped in one transaction together with
//     its audit entry (WithTx), so there is never a change without a record.
//
// The database uses a single connection: writes are serialized, which keeps the
// hash chain and balances race-free. A lab server's load is tiny, so this is fine.
// Do not call Store methods from inside a WithTx callback — use the Tx instead.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

var (
	ErrNotFound     = errors.New("not found")
	ErrInsufficient = errors.New("insufficient balance")
	ErrConflict     = errors.New("already exists")
)

// Store wraps the database. Now is the clock; tests replace it.
type Store struct {
	db  *sql.DB
	Now func() time.Time
}

// Tx is one database transaction. All write helpers live on Tx.
type Tx struct {
	tx  *sql.Tx
	now int64
}

// Now returns the transaction's fixed timestamp (unix seconds).
func (t *Tx) Now() int64 { return t.now }

// Open opens (and creates/migrates) the database at path. Use ":memory:" for tests.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db, Now: time.Now}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// BackupTo writes a consistent copy of the whole database to path (SQLite VACUUM INTO).
func (s *Store) BackupTo(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	_, err := s.db.Exec(`VACUUM INTO ?`, path)
	return err
}

// DB exposes the raw handle for read-only reporting queries.
func (s *Store) DB() *sql.DB { return s.db }

// WithTx runs fn in one transaction; any error rolls everything back.
func (s *Store) WithTx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	t := &Tx{tx: tx, now: s.Now().Unix()}
	if err := fn(t); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// read runs a read-only callback in a transaction (consistent snapshot).
func (s *Store) read(ctx context.Context, fn func(*Tx) error) error {
	return s.WithTx(ctx, fn)
}

func (t *Tx) exec(q string, args ...any) (sql.Result, error) { return t.tx.Exec(q, args...) }
func (t *Tx) queryRow(q string, args ...any) *sql.Row        { return t.tx.QueryRow(q, args...) }
func (t *Tx) query(q string, args ...any) (*sql.Rows, error) { return t.tx.Query(q, args...) }

// schema version, bumped by future migrations.
const schemaVersion = 3

func migrate(db *sql.DB) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > schemaVersion {
		return fmt.Errorf("database is newer (v%d) than this server (v%d)", v, schemaVersion)
	}
	if v >= 1 && v < 2 {
		// v2: per-user personal-area time limit (NULL = the global setting)
		if _, err := db.Exec(`ALTER TABLE users ADD COLUMN lobby_max_sec INTEGER`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	if v >= 1 && v < 3 {
		if err := migrateAppKinds(db); err != nil {
			return fmt.Errorf("v3 app kinds: %w", err)
		}
	}
	_, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
	return err
}

// migrateAppKinds (v3): app_catalog gets a kind (app / system) and the unique
// key becomes (path, kind). SQLite can't change a constraint in place, so the
// table is rebuilt (ids kept, so user_apps stays valid). explorer.exe entries
// existing before v3 were added for the desktop: they become "system".
func migrateAppKinds(db *sql.DB) error {
	var has int
	db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('app_catalog') WHERE name='kind'`).Scan(&has)
	if has > 0 {
		return nil
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	defer db.Exec(`PRAGMA foreign_keys=ON`)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`CREATE TABLE app_catalog_v3 (
		  id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL,
		  sha256 TEXT NOT NULL DEFAULT '', for_all INTEGER NOT NULL DEFAULT 0,
		  kind TEXT NOT NULL DEFAULT 'app', UNIQUE (path, kind))`,
		`INSERT INTO app_catalog_v3 (id, name, path, sha256, for_all, kind)
		  SELECT id, name, path, sha256, for_all,
		    CASE WHEN lower(path) LIKE '%\explorer.exe' THEN 'system' ELSE 'app' END FROM app_catalog`,
		`DROP TABLE app_catalog`,
		`ALTER TABLE app_catalog_v3 RENAME TO app_catalog`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func ptr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}
