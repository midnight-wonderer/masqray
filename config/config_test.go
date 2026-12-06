package config

import (
	"encoding/json"
	"testing"
)

func TestConfigZeroTrustJSON(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "omitted defaults to false",
			raw:  `{"ipv4":"100.96.0.3","ipv6":"fd01::1"}`,
			want: false,
		},
		{
			name: "explicit false",
			raw:  `{"ipv4":"172.16.0.2","zero_trust":false}`,
			want: false,
		},
		{
			name: "explicit true",
			raw:  `{"ipv4":"172.16.0.2","zero_trust":true}`,
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			if cfg.ZeroTrust != tc.want {
				t.Fatalf("ZeroTrust = %v, want %v", cfg.ZeroTrust, tc.want)
			}
		})
	}
}
