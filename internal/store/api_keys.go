package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// APIKey represents an operational credential belonging to a user.
type APIKey struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Name       string     `json:"name"`
	KeyID      string     `json:"key_id"`
	SecretHash string     `json:"-"`
	SecretHint string     `json:"secret_hint"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

const apiKeyCols = `id, user_id, name, key_id, secret_hash, secret_hint, created_at, last_used_at, expires_at, revoked_at`

func scanAPIKey(row interface{ Scan(...any) error }) (*APIKey, error) {
	var k APIKey
	var created int64
	var lastUsed, expires, revoked sql.NullInt64
	err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.KeyID, &k.SecretHash, &k.SecretHint,
		&created, &lastUsed, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt = time.Unix(created, 0)
	if lastUsed.Valid {
		t := time.Unix(lastUsed.Int64, 0)
		k.LastUsedAt = &t
	}
	if expires.Valid {
		t := time.Unix(expires.Int64, 0)
		k.ExpiresAt = &t
	}
	if revoked.Valid {
		t := time.Unix(revoked.Int64, 0)
		k.RevokedAt = &t
	}
	return &k, nil
}

// CreateAPIKey atomically enforces the rigid limit of 3 active keys per user and inserts the new key.
func (s *Store) CreateAPIKey(ctx context.Context, userID int64, name, keyID, secretHash, secretHint string, expiresAt *time.Time) (*APIKey, error) {
	return s.createAPIKey(ctx, userID, name, keyID, secretHash, secretHint, expiresAt, MaxActiveAPIKeys)
}

// CreateFirstAPIKey atomically ensures no active key exists yet before inserting the first key.
func (s *Store) CreateFirstAPIKey(ctx context.Context, userID int64, name, keyID, secretHash, secretHint string, expiresAt *time.Time) (*APIKey, error) {
	return s.createAPIKey(ctx, userID, name, keyID, secretHash, secretHint, expiresAt, 1)
}

func (s *Store) createAPIKey(ctx context.Context, userID int64, name, keyID, secretHash, secretHint string, expiresAt *time.Time, maxAllowed int) (*APIKey, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	t := now()
	var activeCount int
	err = tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM api_keys
		 WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		userID, t).Scan(&activeCount)
	if err != nil {
		return nil, err
	}
	if activeCount >= MaxActiveAPIKeys {
		return nil, ErrKeyLimitReached
	}
	if activeCount >= maxAllowed {
		return nil, ErrZone2Required
	}

	var exp any
	if expiresAt != nil {
		exp = expiresAt.Unix()
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO api_keys (user_id, name, key_id, secret_hash, secret_hint, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, name, keyID, secretHash, secretHint, t, exp)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: active API key name %q already exists", ErrConflict, name)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.APIKeyByID(ctx, id)
}

func (s *Store) APIKeyByID(ctx context.Context, id int64) (*APIKey, error) {
	return scanAPIKey(s.reader.QueryRowContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE id = ?`, id))
}

func (s *Store) APIKeyByKeyID(ctx context.Context, keyID string) (*APIKey, error) {
	return scanAPIKey(s.reader.QueryRowContext(ctx, `SELECT `+apiKeyCols+` FROM api_keys WHERE key_id = ?`, keyID))
}

func (s *Store) ListUserAPIKeys(ctx context.Context, userID int64) ([]APIKey, error) {
	rows, err := s.reader.QueryContext(ctx,
		`SELECT `+apiKeyCols+` FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIKey{}
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

func (s *Store) TouchAPIKeyLastUsed(ctx context.Context, id int64) error {
	_, err := s.writer.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, now(), id)
	return err
}

func (s *Store) RevokeAPIKey(ctx context.Context, userID, keyID int64) error {
	res, err := s.writer.ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
		now(), keyID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RevokeAllUserAPIKeys(ctx context.Context, userID int64) (int64, error) {
	res, err := s.writer.ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		now(), userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
