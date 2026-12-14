package podman

import "testing"

func TestContainerName(t *testing.T) {
	c := Container{Names: []string{"/vpn-forti"}, State: "running"}
	if c.Name() != "vpn-forti" {
		t.Fatalf("expected vpn-forti, got %q", c.Name())
	}
	if New("/run/podman/podman.sock") == nil {
		t.Fatal("expected non-nil podman client")
	}
}
