package monitor

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestMonitorBucketAndNew(t *testing.T) {
	m := New(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), 15*time.Second)
	if m == nil {
		t.Fatal("expected non-nil monitor")
	}
	if Bucket(StatusActive) != BucketActive || Bucket(StatusUnknown) != BucketDegraded {
		t.Fatalf("unexpected Bucket mapping")
	}
}
