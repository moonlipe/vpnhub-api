package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/moonlipe/vpnhub-api/internal/store"
)

func newTestAuth(t *testing.T) (*store.Store, *Manager) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, New(st, 24*time.Hour)
}

func TestBootstrapAndAccountSessionLifecycle(t *testing.T) {
	st, mgr := newTestAuth(t)
	ctx := context.Background()

	created, pw, err := mgr.EnsureBootstrapAdmin(ctx, "bootadmin")
	if err != nil || !created || pw == "" {
		t.Fatalf("EnsureBootstrapAdmin: created=%v pw=%q err=%v", created, pw, err)
	}
	// Idempotent second call.
	created2, _, err := mgr.EnsureBootstrapAdmin(ctx, "bootadmin")
	if err != nil || created2 {
		t.Fatalf("second EnsureBootstrapAdmin: created=%v err=%v", created2, err)
	}
	warn, err := mgr.BootstrapWarning(ctx)
	if err != nil || !warn {
		t.Fatalf("expected BootstrapWarning true, got %v err=%v", warn, err)
	}

	u, tok, _, err := mgr.LoginAccount(ctx, "bootadmin", pw, "127.0.0.1", "test-agent")
	if err != nil || u.Username != "bootadmin" || tok == "" {
		t.Fatalf("LoginAccount: u=%+v err=%v", u, err)
	}

	resolved, _, err := mgr.ResolveAccountSession(ctx, tok)
	if err != nil || resolved.ID != u.ID {
		t.Fatalf("ResolveAccountSession: u=%+v err=%v", resolved, err)
	}

	// API Key creation & verification.
	createdKey, err := mgr.CreateAPIKey(ctx, u.ID, "cli", nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if !strings.HasPrefix(createdKey.Key.KeyID, "vhk_") || !strings.HasPrefix(createdKey.Secret, "vhs_") {
		t.Fatalf("unexpected key format: %+v", createdKey)
	}

	ku, kk, err := mgr.ResolveAPIKey(ctx, createdKey.Key.KeyID, createdKey.Secret)
	if err != nil || ku.ID != u.ID || kk.ID != createdKey.Key.ID {
		t.Fatalf("ResolveAPIKey: u=%+v k=%+v err=%v", ku, kk, err)
	}

	if _, _, err := mgr.ResolveAPIKey(ctx, createdKey.Key.KeyID, "wrong-secret"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong secret, got %v", err)
	}

	if err := st.RevokeAPIKey(ctx, u.ID, createdKey.Key.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, _, err := mgr.ResolveAPIKey(ctx, createdKey.Key.KeyID, createdKey.Secret); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after revoke, got %v", err)
	}

	// Deleting bootstrap clears warning.
	if err := st.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	warn, _ = mgr.BootstrapWarning(ctx)
	if warn {
		t.Fatal("expected BootstrapWarning false after deleting bootstrap")
	}
}
