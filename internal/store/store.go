// Package store persists users, onboarding registrations, account sessions,
// API keys, RBAC profiles, VPNs, metrics, events, and settings in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrKeyLimitReached = errors.New("maximum of 3 active API keys per user reached")
	ErrZone2Required   = errors.New("Zone 2 API key authentication required once an active key exists")
)

const MaxActiveAPIKeys = 3

// Store wraps separated serialized writer and concurrent read-only SQLite pools.
type Store struct {
	writer *sql.DB
	reader *sql.DB
}

// Open initializes vpnhub.db inside dataDir with WAL mode and dual writer/reader pools.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	path := filepath.Join(dataDir, "vpnhub.db")
	basePragmas := "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"

	writer, err := sql.Open("sqlite", "file:"+path+basePragmas)
	if err != nil {
		return nil, err
	}
	writer.SetMaxOpenConns(1)

	s := &Store{writer: writer, reader: writer}
	if err := s.migrate(context.Background()); err != nil {
		writer.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	reader, err := sql.Open("sqlite", "file:"+path+basePragmas+"&_pragma=query_only(1)")
	if err != nil {
		writer.Close()
		return nil, err
	}
	reader.SetMaxOpenConns(4)
	s.reader = reader
	return s, nil
}

// Close closes both database pools.
func (s *Store) Close() error {
	var err1, err2 error
	if s.reader != nil && s.reader != s.writer {
		err1 = s.reader.Close()
	}
	if s.writer != nil {
		err2 = s.writer.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.reader.PingContext(ctx); err != nil {
		return err
	}
	return s.writer.PingContext(ctx)
}

var migrations = []string{
	`CREATE TABLE users (
		id                   INTEGER PRIMARY KEY,
		username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
		display_name         TEXT NOT NULL DEFAULT '',
		email                TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
		email_verified_at    INTEGER,
		password_hash        TEXT NOT NULL,
		is_admin             INTEGER NOT NULL DEFAULT 0,
		is_bootstrap         INTEGER NOT NULL DEFAULT 0,
		disabled             INTEGER NOT NULL DEFAULT 0,
		must_change_password INTEGER NOT NULL DEFAULT 0,
		created_at           INTEGER NOT NULL,
		updated_at           INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX idx_users_email_unique
		ON users(email) WHERE email <> '';

	CREATE TABLE pending_registrations (
		id                 INTEGER PRIMARY KEY,
		kind               TEXT NOT NULL CHECK (kind IN ('signup', 'invite', 'email_change')),
		token_hash         TEXT NOT NULL UNIQUE,
		email              TEXT NOT NULL COLLATE NOCASE,
		username           TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
		display_name       TEXT NOT NULL DEFAULT '',
		password_hash      TEXT NOT NULL DEFAULT '',
		is_admin           INTEGER NOT NULL DEFAULT 0,
		profile_ids_json   TEXT NOT NULL DEFAULT '[]',
		target_user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
		invited_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
		created_at         INTEGER NOT NULL,
		expires_at         INTEGER NOT NULL,
		consumed_at        INTEGER
	);
	CREATE INDEX idx_pending_email_kind
		ON pending_registrations(email, kind) WHERE consumed_at IS NULL;
	CREATE INDEX idx_pending_expires
		ON pending_registrations(expires_at);

	CREATE TABLE account_sessions (
		token_hash   TEXT PRIMARY KEY,
		user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at   INTEGER NOT NULL,
		last_seen_at INTEGER NOT NULL,
		expires_at   INTEGER NOT NULL,
		ip           TEXT NOT NULL DEFAULT '',
		user_agent   TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX idx_account_sessions_user ON account_sessions(user_id);

	CREATE TABLE api_keys (
		id            INTEGER PRIMARY KEY,
		user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name          TEXT NOT NULL,
		key_id        TEXT NOT NULL UNIQUE,
		secret_hash   TEXT NOT NULL,
		secret_hint   TEXT NOT NULL DEFAULT '',
		created_at    INTEGER NOT NULL,
		last_used_at  INTEGER,
		expires_at    INTEGER,
		revoked_at    INTEGER
	);
	CREATE INDEX idx_api_keys_user_active
		ON api_keys(user_id) WHERE revoked_at IS NULL;
	CREATE UNIQUE INDEX idx_api_keys_user_name_active
		ON api_keys(user_id, name) WHERE revoked_at IS NULL;

	CREATE TABLE profiles (
		id            INTEGER PRIMARY KEY,
		name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
		description   TEXT NOT NULL DEFAULT '',
		perm_power    INTEGER NOT NULL DEFAULT 0,
		perm_edit     INTEGER NOT NULL DEFAULT 0,
		perm_reveal   INTEGER NOT NULL DEFAULT 0,
		perm_settings INTEGER NOT NULL DEFAULT 0,
		all_vpns      INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		updated_at    INTEGER NOT NULL
	);

	CREATE TABLE profile_vpns (
		profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
		vpn_id     INTEGER NOT NULL REFERENCES vpns(id) ON DELETE CASCADE,
		PRIMARY KEY (profile_id, vpn_id)
	);

	CREATE TABLE profile_members (
		profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
		user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		PRIMARY KEY (profile_id, user_id)
	);
	CREATE INDEX idx_profile_members_user ON profile_members(user_id);

	CREATE TABLE vpns (
		id             INTEGER PRIMARY KEY,
		container_name TEXT NOT NULL UNIQUE,
		type           TEXT NOT NULL,
		display_name   TEXT NOT NULL,
		latency_target TEXT NOT NULL DEFAULT '',
		missing        INTEGER NOT NULL DEFAULT 0,
		managed        INTEGER NOT NULL DEFAULT 0,
		spec           TEXT NOT NULL DEFAULT '',
		desired_state  TEXT NOT NULL DEFAULT '',
		created_at     INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL
	);

	CREATE TABLE samples (
		vpn_id   INTEGER NOT NULL REFERENCES vpns(id) ON DELETE CASCADE,
		minute   INTEGER NOT NULL,
		rx_bytes INTEGER NOT NULL DEFAULT 0,
		tx_bytes INTEGER NOT NULL DEFAULT 0,
		up_n     INTEGER NOT NULL DEFAULT 0,
		total_n  INTEGER NOT NULL DEFAULT 0,
		lat_sum  REAL NOT NULL DEFAULT 0,
		lat_n    INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (vpn_id, minute)
	) WITHOUT ROWID;
	CREATE INDEX idx_samples_minute ON samples(minute);

	CREATE TABLE events (
		id            INTEGER PRIMARY KEY,
		ts            INTEGER NOT NULL,
		severity      TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
		kind          TEXT NOT NULL CHECK (kind IN ('system', 'podman', 'audit')),
		action        TEXT NOT NULL DEFAULT '',
		vpn_id        INTEGER REFERENCES vpns(id) ON DELETE SET NULL,
		actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
		actor_key_id  INTEGER REFERENCES api_keys(id) ON DELETE SET NULL,
		source        TEXT NOT NULL DEFAULT '',
		actor         TEXT NOT NULL DEFAULT '',
		message       TEXT NOT NULL,
		detail        TEXT NOT NULL DEFAULT '',
		ip            TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX idx_events_ts ON events(ts);
	CREATE INDEX idx_events_vpn ON events(vpn_id, ts);
	CREATE INDEX idx_events_actor_user ON events(actor_user_id, ts);

	CREATE TABLE settings (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);`,
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.writer.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	err := s.writer.QueryRowContext(ctx, `SELECT v FROM schema_version`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := s.writer.ExecContext(ctx, `INSERT INTO schema_version (v) VALUES (0)`); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE schema_version SET v = ?`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func now() int64 { return time.Now().Unix() }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE")
}
