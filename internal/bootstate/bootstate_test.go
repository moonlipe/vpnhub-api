package bootstate

import (
	"context"
	"testing"

	"github.com/moonlipe/vpnhub-api/internal/store"
)

func TestBootIDMetaPersistence(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	if err := st.SetMeta(ctx, metaBootID, "boot-uuid-123"); err != nil {
		t.Fatalf("SetMeta: %v", err)
	}
	got, err := st.GetMeta(ctx, metaBootID)
	if err != nil || got != "boot-uuid-123" {
		t.Fatalf("GetMeta = %q, err=%v", got, err)
	}
}
