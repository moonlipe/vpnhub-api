// Package auth handles password hashing, rate limiting, disposable bootstrap
// admin setup, account sessions (Zone 1), and API key verification (Zone 2).
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/moonlipe/vpnhub-api/internal/store"
)

const (
	bcryptCost          = 12
	tokenBytes          = 32
	lastUsedThrottle    = time.Minute
	keyPrefix           = "vhk_"
	secretPrefix        = "vhs_"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrUserDisabled       = errors.New("user disabled")
	ErrPasswordChangeReq  = errors.New("password change required")
)

type Manager struct {
	st         *store.Store
	defaultTTL time.Duration
}

func New(st *store.Store, defaultSessionTTL time.Duration) *Manager {
	if defaultSessionTTL <= 0 {
		defaultSessionTTL = 7 * 24 * time.Hour
	}
	return &Manager{st: st, defaultTTL: defaultSessionTTL}
}

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

func CheckPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// HashToken returns hex-encoded SHA-256 of an opaque token or API secret.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func RandomToken(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func RandomHex(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureBootstrapAdmin creates a disposable superadmin when the database has zero users.
func (m *Manager) EnsureBootstrapAdmin(ctx context.Context, username string) (created bool, password string, err error) {
	n, err := m.st.CountUsers(ctx)
	if err != nil || n > 0 {
		return false, "", err
	}
	if username == "" {
		username = "admin"
	}
	pw, err := RandomToken(15)
	if err != nil {
		return false, "", err
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return false, "", err
	}
	_, err = m.st.CreateUser(ctx, store.NewUser{
		Username:     username,
		DisplayName:  "Bootstrap Admin",
		PasswordHash: hash,
		IsAdmin:      true,
		IsBootstrap:  true,
		MustChange:   false,
	})
	if err != nil {
		return false, "", fmt.Errorf("create bootstrap admin: %w", err)
	}
	return true, pw, nil
}

// BootstrapWarning reports whether the disposable bootstrap user still exists.
func (m *Manager) BootstrapWarning(ctx context.Context) (bool, error) {
	return m.st.HasBootstrapUser(ctx)
}

func (m *Manager) sessionPolicy(ctx context.Context) (ttl time.Duration, sliding bool) {
	ttl = m.defaultTTL
	sliding = true
	if st, err := m.st.GetSettings(ctx); err == nil {
		if st.AccountSessionTTLHours > 0 {
			ttl = time.Duration(st.AccountSessionTTLHours) * time.Hour
		}
		sliding = st.AccountSessionSliding
	}
	return ttl, sliding
}

// LoginAccount authenticates username/email + password and creates a Zone 1 account_session.
func (m *Manager) LoginAccount(ctx context.Context, login, password, ip, ua string) (*store.User, string, time.Time, error) {
	u, err := m.st.UserByNameOrEmail(ctx, login)
	if errors.Is(err, store.ErrNotFound) || (err == nil && u.Disabled) || (err == nil && !CheckPassword(u.PasswordHash, password)) {
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if err != nil {
		return nil, "", time.Time{}, err
	}
	tok, err := RandomToken(tokenBytes)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	ttl, _ := m.sessionPolicy(ctx)
	exp := time.Now().Add(ttl)
	if err := m.st.CreateAccountSession(ctx, HashToken(tok), u.ID, exp, ip, ua); err != nil {
		return nil, "", time.Time{}, err
	}
	return u, tok, exp, nil
}

// ResolveAccountSession validates a Zone 1 Bearer token.
func (m *Manager) ResolveAccountSession(ctx context.Context, rawToken string) (*store.User, string, error) {
	if rawToken == "" {
		return nil, "", ErrUnauthorized
	}
	h := HashToken(rawToken)
	ss, err := m.st.AccountSessionByHash(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", ErrUnauthorized
	}
	if err != nil {
		return nil, "", err
	}
	if time.Now().After(ss.ExpiresAt) {
		_ = m.st.DeleteAccountSession(ctx, h)
		return nil, "", ErrUnauthorized
	}
	u, err := m.st.UserByID(ctx, ss.UserID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && u.Disabled) {
		_ = m.st.DeleteAccountSession(ctx, h)
		return nil, "", ErrUnauthorized
	}
	if err != nil {
		return nil, "", err
	}
	ttl, sliding := m.sessionPolicy(ctx)
	if sliding && time.Since(ss.LastSeenAt) > 5*time.Minute {
		_ = m.st.TouchAccountSession(ctx, h, time.Now().Add(ttl))
	}
	return u, h, nil
}

func (m *Manager) LogoutAccount(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	return m.st.DeleteAccountSession(ctx, HashToken(rawToken))
}

// CreatedAPIKey holds the one-time plaintext secret alongside the stored key metadata.
type CreatedAPIKey struct {
	Key    *store.APIKey
	Secret string
}

// CreateAPIKey mints a new operational API key pair (enforcing the rigid 3-key limit).
func (m *Manager) CreateAPIKey(ctx context.Context, userID int64, name string, expiresAt *time.Time) (*CreatedAPIKey, error) {
	return m.CreateAPIKeyScoped(ctx, userID, name, expiresAt, true)
}

// CreateAPIKeyScoped mints a new operational API key pair, requiring Zone 2 once an active key exists.
func (m *Manager) CreateAPIKeyScoped(ctx context.Context, userID int64, name string, expiresAt *time.Time, hasZone2 bool) (*CreatedAPIKey, error) {
	keyHex, err := RandomHex(8)
	if err != nil {
		return nil, err
	}
	secHex, err := RandomHex(24)
	if err != nil {
		return nil, err
	}
	keyID := keyPrefix + keyHex
	secret := secretPrefix + secHex
	hint := secret[len(secret)-4:]

	var rec *store.APIKey
	if hasZone2 {
		rec, err = m.st.CreateAPIKey(ctx, userID, name, keyID, HashToken(secret), hint, expiresAt)
	} else {
		rec, err = m.st.CreateFirstAPIKey(ctx, userID, name, keyID, HashToken(secret), hint, expiresAt)
	}
	if err != nil {
		return nil, err
	}
	return &CreatedAPIKey{Key: rec, Secret: secret}, nil
}

// ResolveAPIKey validates X-API-Key + X-API-Secret for Zone 2 operational routes.
func (m *Manager) ResolveAPIKey(ctx context.Context, keyID, secret string) (*store.User, *store.APIKey, error) {
	if keyID == "" || secret == "" {
		return nil, nil, ErrUnauthorized
	}
	k, err := m.st.APIKeyByKeyID(ctx, keyID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrUnauthorized
	}
	if err != nil {
		return nil, nil, err
	}
	if k.RevokedAt != nil {
		return nil, nil, ErrUnauthorized
	}
	if k.ExpiresAt != nil && time.Now().After(*k.ExpiresAt) {
		return nil, nil, ErrUnauthorized
	}
	gotHash := HashToken(secret)
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(k.SecretHash)) != 1 {
		return nil, nil, ErrUnauthorized
	}

	u, err := m.st.UserByID(ctx, k.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrUnauthorized
	}
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled {
		return nil, nil, ErrUserDisabled
	}
	if u.MustChangePassword {
		return nil, nil, ErrPasswordChangeReq
	}

	if k.LastUsedAt == nil || time.Since(*k.LastUsedAt) >= lastUsedThrottle {
		_ = m.st.TouchAPIKeyLastUsed(ctx, k.ID)
	}
	return u, k, nil
}

// Limiter blocks keys after repeated failed attempts in a sliding window.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	block  time.Duration
	hits   map[string]*limitEntry
}

type limitEntry struct {
	fails   int
	firstAt time.Time
	until   time.Time
}

func NewLimiter(max int, window, block time.Duration) *Limiter {
	return &Limiter{max: max, window: window, block: block, hits: map[string]*limitEntry{}}
}

func (l *Limiter) Blocked(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		e, ok := l.hits[k]
		if !ok {
			continue
		}
		if now.Before(e.until) {
			return true
		}
		if now.Sub(e.firstAt) > l.window && e.until.IsZero() {
			delete(l.hits, k)
		}
	}
	return false
}

func (l *Limiter) Fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		e, ok := l.hits[k]
		if !ok || now.Sub(e.firstAt) > l.window {
			e = &limitEntry{firstAt: now}
			l.hits[k] = e
		}
		e.fails++
		if e.fails >= l.max {
			e.until = now.Add(l.block)
		}
	}
}

func (l *Limiter) Reset(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.hits, k)
	}
}
