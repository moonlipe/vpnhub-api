package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	PendingSignup      = "signup"
	PendingInvite      = "invite"
	PendingEmailChange = "email_change"
)

// PendingRegistration stores unverified signup, admin invite, or email-change tokens.
type PendingRegistration struct {
	ID              int64      `json:"id"`
	Kind            string     `json:"kind"`
	TokenHash       string     `json:"-"`
	Email           string     `json:"email"`
	Username        string     `json:"username"`
	DisplayName     string     `json:"display_name"`
	PasswordHash    string     `json:"-"`
	IsAdmin         bool       `json:"is_admin"`
	ProfileIDs      []int64    `json:"profile_ids"`
	TargetUserID    *int64     `json:"target_user_id,omitempty"`
	InvitedByUserID *int64     `json:"invited_by_user_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	ConsumedAt      *time.Time `json:"consumed_at,omitempty"`
}

func scanPending(row interface{ Scan(...any) error }) (*PendingRegistration, error) {
	var p PendingRegistration
	var profileJSON string
	var targetUID, invitedBy sql.NullInt64
	var created, expires int64
	var consumed sql.NullInt64
	err := row.Scan(&p.ID, &p.Kind, &p.TokenHash, &p.Email, &p.Username, &p.DisplayName,
		&p.PasswordHash, &p.IsAdmin, &profileJSON, &targetUID, &invitedBy,
		&created, &expires, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(profileJSON), &p.ProfileIDs)
	if p.ProfileIDs == nil {
		p.ProfileIDs = []int64{}
	}
	if targetUID.Valid {
		v := targetUID.Int64
		p.TargetUserID = &v
	}
	if invitedBy.Valid {
		v := invitedBy.Int64
		p.InvitedByUserID = &v
	}
	p.CreatedAt = time.Unix(created, 0)
	p.ExpiresAt = time.Unix(expires, 0)
	if consumed.Valid {
		t := time.Unix(consumed.Int64, 0)
		p.ConsumedAt = &t
	}
	return &p, nil
}

const pendingCols = `id, kind, token_hash, email, username, display_name, password_hash, is_admin, profile_ids_json, target_user_id, invited_by_user_id, created_at, expires_at, consumed_at`

// CreatePendingRegistration replaces any unconsumed pending registration for the same email+kind.
func (s *Store) CreatePendingRegistration(ctx context.Context, p PendingRegistration) (*PendingRegistration, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM pending_registrations WHERE email = ? AND kind = ? AND consumed_at IS NULL`,
		p.Email, p.Kind); err != nil {
		return nil, err
	}
	profJSON, err := json.Marshal(p.ProfileIDs)
	if err != nil {
		return nil, err
	}
	t := now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO pending_registrations
		 (kind, token_hash, email, username, display_name, password_hash, is_admin, profile_ids_json, target_user_id, invited_by_user_id, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Kind, p.TokenHash, p.Email, p.Username, p.DisplayName, p.PasswordHash,
		b2i(p.IsAdmin), string(profJSON), p.TargetUserID, p.InvitedByUserID, t, p.ExpiresAt.Unix())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return scanPending(s.reader.QueryRowContext(ctx, `SELECT `+pendingCols+` FROM pending_registrations WHERE id = ?`, id))
}

func (s *Store) PendingByTokenHash(ctx context.Context, tokenHash string) (*PendingRegistration, error) {
	return scanPending(s.reader.QueryRowContext(ctx, `SELECT `+pendingCols+` FROM pending_registrations WHERE token_hash = ?`, tokenHash))
}

func (s *Store) PendingByEmailKind(ctx context.Context, email, kind string) (*PendingRegistration, error) {
	return scanPending(s.reader.QueryRowContext(ctx,
		`SELECT `+pendingCols+` FROM pending_registrations WHERE email = ? AND kind = ? AND consumed_at IS NULL ORDER BY id DESC LIMIT 1`,
		email, kind))
}

func (s *Store) UpdatePendingToken(ctx context.Context, id int64, tokenHash string, expires time.Time) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE pending_registrations SET token_hash = ?, expires_at = ? WHERE id = ? AND consumed_at IS NULL`,
		tokenHash, expires.Unix(), id)
	return err
}

func (s *Store) ListPendingInvitations(ctx context.Context) ([]PendingRegistration, error) {
	rows, err := s.reader.QueryContext(ctx,
		`SELECT `+pendingCols+` FROM pending_registrations WHERE kind = 'invite' AND consumed_at IS NULL ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingRegistration{}
	for rows.Next() {
		p, err := scanPending(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePendingInvitation(ctx context.Context, id int64) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM pending_registrations WHERE id = ? AND kind = 'invite' AND consumed_at IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumePendingVerification atomically marks the registration consumed and creates/updates the user.
func (s *Store) ConsumePendingVerification(ctx context.Context, tokenHash, finalUsername, finalDisplayName, finalPasswordHash string) (*User, string, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()

	p, err := scanPending(tx.QueryRowContext(ctx, `SELECT `+pendingCols+` FROM pending_registrations WHERE token_hash = ?`, tokenHash))
	if err != nil {
		return nil, "", err
	}
	t := now()
	if p.ConsumedAt != nil {
		return nil, "", fmt.Errorf("%w: verification token already consumed", ErrConflict)
	}
	if p.ExpiresAt.Unix() <= t {
		return nil, "", fmt.Errorf("%w: verification token expired", ErrConflict)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE pending_registrations SET consumed_at = ? WHERE id = ?`, t, p.ID); err != nil {
		return nil, "", err
	}

	var uid int64
	switch p.Kind {
	case PendingEmailChange:
		if p.TargetUserID == nil {
			return nil, "", fmt.Errorf("missing target user for email change")
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET email = ?, email_verified_at = ?, updated_at = ? WHERE id = ?`,
			p.Email, t, t, *p.TargetUserID); err != nil {
			if isUniqueErr(err) {
				return nil, "", fmt.Errorf("%w: email already in use", ErrConflict)
			}
			return nil, "", err
		}
		uid = *p.TargetUserID

	case PendingSignup, PendingInvite:
		uname := p.Username
		if finalUsername != "" {
			uname = finalUsername
		}
		dname := p.DisplayName
		if finalDisplayName != "" {
			dname = finalDisplayName
		}
		phash := p.PasswordHash
		if finalPasswordHash != "" {
			phash = finalPasswordHash
		}
		if uname == "" || phash == "" {
			return nil, "", fmt.Errorf("username and password hash are required")
		}
		isAdmin := p.Kind == PendingInvite && p.IsAdmin
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, display_name, email, email_verified_at, password_hash, is_admin, is_bootstrap, must_change_password, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`,
			uname, dname, p.Email, t, phash, b2i(isAdmin), t, t)
		if err != nil {
			if isUniqueErr(err) {
				return nil, "", fmt.Errorf("%w: username or email already exists", ErrConflict)
			}
			return nil, "", err
		}
		uid, _ = res.LastInsertId()
		if p.Kind == PendingInvite {
			for _, pid := range p.ProfileIDs {
				if _, err := tx.ExecContext(ctx,
					`INSERT OR IGNORE INTO profile_members (profile_id, user_id) VALUES (?, ?)`, pid, uid); err != nil {
					return nil, "", err
				}
			}
		}
	default:
		return nil, "", fmt.Errorf("unknown pending registration kind: %s", p.Kind)
	}

	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	u, err := s.UserByID(ctx, uid)
	return u, p.Kind, err
}

func (s *Store) PurgeExpiredPendingRegistrations(ctx context.Context) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM pending_registrations WHERE expires_at < ?`, now())
	return err
}
