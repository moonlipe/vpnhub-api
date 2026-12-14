package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// User represents an operator or administrator account.
type User struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Email              string     `json:"email"`
	EmailVerifiedAt    *time.Time `json:"email_verified_at,omitempty"`
	PasswordHash       string     `json:"-"`
	IsAdmin            bool       `json:"is_admin"`
	IsBootstrap        bool       `json:"is_bootstrap"`
	Disabled           bool       `json:"disabled"`
	MustChangePassword bool       `json:"must_change_password"`
	CreatedAt          time.Time  `json:"created_at"`
}

// Name returns DisplayName if non-empty, otherwise Username.
func (u *User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

const userCols = `id, username, display_name, email, email_verified_at, password_hash, is_admin, is_bootstrap, disabled, must_change_password, created_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var verifiedAt sql.NullInt64
	var created int64
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &verifiedAt, &u.PasswordHash,
		&u.IsAdmin, &u.IsBootstrap, &u.Disabled, &u.MustChangePassword, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if verifiedAt.Valid {
		t := time.Unix(verifiedAt.Int64, 0)
		u.EmailVerifiedAt = &t
	}
	u.CreatedAt = time.Unix(created, 0)
	return &u, nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0`).Scan(&n)
	return n, err
}

func (s *Store) CountVerifiedNonBootstrapAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users WHERE is_admin = 1 AND is_bootstrap = 0 AND disabled = 0 AND email_verified_at IS NOT NULL`).Scan(&n)
	return n, err
}

func (s *Store) HasBootstrapUser(ctx context.Context) (bool, error) {
	var exists bool
	err := s.reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE is_bootstrap = 1)`).Scan(&exists)
	return exists, err
}

type NewUser struct {
	Username, DisplayName, Email, PasswordHash string
	EmailVerified                              bool
	IsAdmin, IsBootstrap, MustChange           bool
}

func (s *Store) CreateUser(ctx context.Context, n NewUser) (*User, error) {
	t := now()
	var verifiedAt any
	if n.EmailVerified {
		verifiedAt = t
	}
	res, err := s.writer.ExecContext(ctx,
		`INSERT INTO users (username, display_name, email, email_verified_at, password_hash, is_admin, is_bootstrap, must_change_password, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.Username, n.DisplayName, n.Email, verifiedAt, n.PasswordHash, b2i(n.IsAdmin), b2i(n.IsBootstrap), b2i(n.MustChange), t, t)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: username or email already exists", ErrConflict)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.reader.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) UserByNameOrEmail(ctx context.Context, login string) (*User, error) {
	return scanUser(s.reader.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE username = ? OR (email <> '' AND email = ?)`, login, login))
}

func (s *Store) EmailExists(ctx context.Context, email string) (bool, error) {
	if email == "" {
		return false, nil
	}
	var exists bool
	err := s.reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = ?)`, email).Scan(&exists)
	return exists, err
}

func (s *Store) UsernameExists(ctx context.Context, username string) (bool, error) {
	var exists bool
	err := s.reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE username = ?)`, username).Scan(&exists)
	return exists, err
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.reader.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY COALESCE(NULLIF(display_name, ''), username) COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserDisplayName(ctx context.Context, id int64, displayName string) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?`, displayName, now(), id)
	return err
}

func (s *Store) SetPassword(ctx context.Context, id int64, hash string, mustChange bool) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE id = ?`,
		hash, b2i(mustChange), now(), id)
	return err
}

func (s *Store) SetUserFlags(ctx context.Context, id int64, displayName string, isAdmin, disabled bool) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE users SET display_name = ?, is_admin = ?, disabled = ?, updated_at = ? WHERE id = ?`,
		displayName, b2i(isAdmin), b2i(disabled), now(), id)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AccountSession represents a Zone 1 (user+password) session.
type AccountSession struct {
	TokenHash  string
	UserID     int64
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

func (s *Store) CreateAccountSession(ctx context.Context, tokenHash string, userID int64, expires time.Time, ip, ua string) error {
	t := now()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	_, err := s.writer.ExecContext(ctx,
		`INSERT INTO account_sessions (token_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`, tokenHash, userID, t, t, expires.Unix(), ip, ua)
	return err
}

func (s *Store) AccountSessionByHash(ctx context.Context, tokenHash string) (*AccountSession, error) {
	var ss AccountSession
	var c, l, e int64
	err := s.reader.QueryRowContext(ctx,
		`SELECT token_hash, user_id, created_at, last_seen_at, expires_at FROM account_sessions WHERE token_hash = ?`,
		tokenHash).Scan(&ss.TokenHash, &ss.UserID, &c, &l, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ss.CreatedAt, ss.LastSeenAt, ss.ExpiresAt = time.Unix(c, 0), time.Unix(l, 0), time.Unix(e, 0)
	return &ss, nil
}

func (s *Store) TouchAccountSession(ctx context.Context, tokenHash string, expires time.Time) error {
	_, err := s.writer.ExecContext(ctx,
		`UPDATE account_sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`, now(), expires.Unix(), tokenHash)
	return err
}

func (s *Store) DeleteAccountSession(ctx context.Context, tokenHash string) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM account_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteUserAccountSessions(ctx context.Context, userID int64, keepHash string) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM account_sessions WHERE user_id = ? AND token_hash <> ?`, userID, keepHash)
	return err
}

func (s *Store) DeleteAllAccountSessions(ctx context.Context, keepHash string) (int64, error) {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM account_sessions WHERE token_hash <> ?`, keepHash)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) PurgeExpiredAccountSessions(ctx context.Context) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM account_sessions WHERE expires_at < ?`, now())
	return err
}
