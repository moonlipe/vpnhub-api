package inventory

import (
	"testing"

	"github.com/moonlipe/vpnhub-api/internal/podman"
)

func TestIsVPNFiltersSelfAndEphemeral(t *testing.T) {
	inv := New(nil, nil, "vpn-hub", nil)

	cases := []struct {
		name string
		c    podman.Container
		want bool
	}{
		{
			name: "api role ignored",
			c:    podman.Container{Image: "ghcr.io/moonlipe/vpnhub-api:latest", Labels: map[string]string{"vpnhub.role": "api"}},
			want: false,
		},
		{
			name: "panel role ignored",
			c:    podman.Container{Image: "ghcr.io/moonlipe/vpn-hub-panel:latest", Labels: map[string]string{"vpnhub.role": "panel"}},
			want: false,
		},
		{
			name: "vpnhub-api image ignored without role",
			c:    podman.Container{Image: "ghcr.io/moonlipe/vpnhub-api:v1"},
			want: false,
		},
		{
			name: "ephemeral container ignored",
			c:    podman.Container{Image: "ghcr.io/moonlipe/vpn-hub:latest", AutoRemove: true},
			want: false,
		},
		{
			name: "labeled vpn adopted",
			c:    podman.Container{Image: "custom-vpn:latest", Labels: map[string]string{"vpnhub.type": "wireguard"}},
			want: true,
		},
		{
			name: "image matched vpn adopted",
			c:    podman.Container{Image: "ghcr.io/moonlipe/vpn-hub:latest"},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inv.IsVPN(tc.c); got != tc.want {
				t.Fatalf("IsVPN(%+v) = %v, want %v", tc.c, got, tc.want)
			}
		})
	}
}
