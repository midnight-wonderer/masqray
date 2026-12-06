package config

import "testing"

func TestConfigIsZeroTrust(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want bool
	}{
		{
			name: "nil config",
			cfg:  nil,
			want: false,
		},
		{
			name: "explicit zero_trust true with consumer-style IPs",
			cfg: &Config{
				IPv4:      "172.16.0.2",
				IPv6:      "2606:4700:110::1",
				ZeroTrust: true,
			},
			want: true,
		},
		{
			name: "legacy config with CGNAT IPv4 and Cloudflare IPv6",
			cfg: &Config{
				IPv4: "100.96.0.3",
				IPv6: "2606:4700:110::1",
			},
			want: true,
		},
		{
			name: "legacy config with ULA IPv6",
			cfg: &Config{
				IPv4: "172.16.0.2",
				IPv6: "fd01::1",
			},
			want: true,
		},
		{
			name: "legacy config with CIDR suffix",
			cfg: &Config{
				IPv4: "100.96.0.3/32",
			},
			want: true,
		},
		{
			name: "consumer config",
			cfg: &Config{
				IPv4:      "172.16.0.2",
				IPv6:      "2606:4700:110::1",
				ZeroTrust: false,
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.IsZeroTrust(); got != tc.want {
				t.Fatalf("IsZeroTrust() = %v, want %v", got, tc.want)
			}
		})
	}
}
