package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestOpenAndBootstrapEmailUniqueness(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Bootstrap user with empty email succeeds.
	boot, err := st.CreateUser(ctx, NewUser{
		Username:     "admin",
		PasswordHash: "hash1",
		IsAdmin:      true,
		IsBootstrap:  true,
	})
	if err != nil {
		t.Fatalf("CreateUser bootstrap: %v", err)
	}
	if !boot.IsBootstrap || boot.EmailVerifiedAt != nil {
		t.Fatalf("unexpected bootstrap user: %+v", boot)
	}

	// Verified user with email succeeds; duplicate email fails case-insensitively.
	_, err = st.CreateUser(ctx, NewUser{
		Username:      "alice",
		Email:         "Alice@Example.com",
		PasswordHash:  "hash2",
		EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	_, err = st.CreateUser(ctx, NewUser{
		Username:      "alice2",
		Email:         "alice@example.com",
		PasswordHash:  "hash3",
		EmailVerified: true,
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate email, got %v", err)
	}
}

func TestAPIKeyLimitAndConcurrency(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, NewUser{
		Username:      "op",
		Email:         "op@example.com",
		PasswordHash:  "hash",
		EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Concurrent creation of 6 keys should allow exactly 3.
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	limitCount := 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := st.CreateAPIKey(ctx, u.ID,
				fmt.Sprintf("key-%d", idx),
				fmt.Sprintf("vhk_%d", idx),
				"sec-hash", "1234", nil)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				okCount++
			} else if errors.Is(err, ErrKeyLimitReached) {
				limitCount++
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if okCount != 3 || limitCount != 3 {
		t.Fatalf("expected 3 created and 3 limit-rejected, got ok=%d limit=%d", okCount, limitCount)
	}

	keys, err := st.ListUserAPIKeys(ctx, u.ID)
	if err != nil || len(keys) != 3 {
		t.Fatalf("ListUserAPIKeys: len=%d err=%v", len(keys), err)
	}

	// Revoking one frees a slot.
	if err := st.RevokeAPIKey(ctx, u.ID, keys[0].ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, err := st.CreateAPIKey(ctx, u.ID, "replacement", "vhk_rep", "sec-hash-2", "5678", nil); err != nil {
		t.Fatalf("CreateAPIKey after revoke failed: %v", err)
	}

	// CreateFirstAPIKey only allows creating the first active key concurrently.
	u2, err := st.CreateUser(ctx, NewUser{
		Username: "bob-first", DisplayName: "Bob", Email: "bob-first@example.com",
		EmailVerified: true, PasswordHash: "hash",
	})
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}
	var wg2 sync.WaitGroup
	var mu2 sync.Mutex
	firstOK, zone2Req := 0, 0
	for i := 0; i < 6; i++ {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			_, err := st.CreateFirstAPIKey(ctx, u2.ID,
				fmt.Sprintf("first-%d", idx),
				fmt.Sprintf("vhk_f%d", idx),
				"sec-hash", "1234", nil)
			mu2.Lock()
			defer mu2.Unlock()
			if err == nil {
				firstOK++
			} else if errors.Is(err, ErrZone2Required) {
				zone2Req++
			} else {
				t.Errorf("unexpected error in CreateFirstAPIKey: %v", err)
			}
		}(i)
	}
	wg2.Wait()
	if firstOK != 1 || zone2Req != 5 {
		t.Fatalf("expected 1 created and 5 ErrZone2Required, got ok=%d zone2=%d", firstOK, zone2Req)
	}
}

func TestPendingOnboardingAndRBAC(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if err := st.CreateVPN(ctx, "vpn-corp", "wireguard"); err != nil {
		t.Fatalf("CreateVPN: %v", err)
	}
	vpn, err := st.VPNByName(ctx, "vpn-corp")
	if err != nil {
		t.Fatalf("VPNByName: %v", err)
	}
	pid, err := st.SaveProfile(ctx, &Profile{
		Name:   "ops",
		Perms:  Perms{Power: true},
		VPNIDs: []int64{vpn.ID},
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	_, err = st.CreatePendingRegistration(ctx, PendingRegistration{
		Kind:       PendingInvite,
		TokenHash:  "tok-hash-1",
		Email:      "bob@example.com",
		IsAdmin:    false,
		ProfileIDs: []int64{pid},
		ExpiresAt:  time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreatePendingRegistration: %v", err)
	}

	u, kind, err := st.ConsumePendingVerification(ctx, "tok-hash-1", "bob", "Bob", "bcrypt-hash")
	if err != nil {
		t.Fatalf("ConsumePendingVerification: %v", err)
	}
	if kind != PendingInvite || u.EmailVerifiedAt == nil {
		t.Fatalf("unexpected verified user: kind=%s user=%+v", kind, u)
	}

	acc, err := st.AccessFor(ctx, u)
	if err != nil {
		t.Fatalf("AccessFor: %v", err)
	}
	if !acc.CanView(vpn.ID) || !acc.On(vpn.ID).Power || acc.Settings() {
		t.Fatalf("unexpected RBAC access: %+v", acc)
	}

	// Re-using consumed token fails.
	if _, _, err := st.ConsumePendingVerification(ctx, "tok-hash-1", "", "", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict reusing token, got %v", err)
	}
}

func TestSamplesEventsAndPurge(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	_ = st.CreateVPN(ctx, "vpn-a", "forti")
	vpn, _ := st.VPNByName(ctx, "vpn-a")
	oldTime := time.Now().Add(-48 * time.Hour)
	newTime := time.Now()

	lat := 12.5
	if err := st.AddSample(ctx, Sample{VPNID: vpn.ID, At: oldTime, RxBytes: 100, TxBytes: 50, Up: true, LatencyMs: &lat}); err != nil {
		t.Fatalf("AddSample old: %v", err)
	}
	if err := st.AddSample(ctx, Sample{VPNID: vpn.ID, At: newTime, RxBytes: 200, TxBytes: 100, Up: true, LatencyMs: &lat}); err != nil {
		t.Fatalf("AddSample new: %v", err)
	}
	if _, err := st.AddEvent(ctx, Event{TS: oldTime, Severity: SevInfo, Kind: KindAudit, Action: "vpn.start", VPNID: &vpn.ID, Message: "old"}); err != nil {
		t.Fatalf("AddEvent old: %v", err)
	}
	if _, err := st.AddEvent(ctx, Event{TS: newTime, Severity: SevInfo, Kind: KindAudit, Action: "vpn.start", VPNID: &vpn.ID, Message: "new"}); err != nil {
		t.Fatalf("AddEvent new: %v", err)
	}

	cutoff := time.Now().Add(-24 * time.Hour)
	if err := st.PurgeSamples(ctx, cutoff); err != nil {
		t.Fatalf("PurgeSamples: %v", err)
	}
	if err := st.PurgeEvents(ctx, cutoff); err != nil {
		t.Fatalf("PurgeEvents: %v", err)
	}

	evs, err := st.ListEvents(ctx, EventFilter{Scope: EventScope{All: true}})
	if err != nil || len(evs) != 1 || evs[0].Message != "new" {
		t.Fatalf("unexpected events after purge: %+v err=%v", evs, err)
	}
}
