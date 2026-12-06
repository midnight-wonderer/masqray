package cmd

import (
	"testing"

	"github.com/midnight-wonderer/masqray/config"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/models"
	"github.com/spf13/cobra"
)

func TestAccountDataIsZeroTrust(t *testing.T) {
	tests := []struct {
		name string
		data *models.AccountData
		want bool
	}{
		{name: "nil", data: nil, want: false},
		{
			name: "consumer free",
			data: &models.AccountData{Account: models.Account{AccountType: "free"}},
			want: false,
		},
		{
			name: "team account type",
			data: &models.AccountData{Account: models.Account{AccountType: "team"}},
			want: true,
		},
		{
			name: "team account type case-insensitive",
			data: &models.AccountData{Account: models.Account{AccountType: "TEAM"}},
			want: true,
		},
		{
			name: "account organization",
			data: &models.AccountData{Account: models.Account{Organization: "example"}},
			want: true,
		},
		{
			name: "account managed",
			data: &models.AccountData{Account: models.Account{Managed: "not_api_managed"}},
			want: true,
		},
		{
			name: "policy organization",
			data: &models.AccountData{Policy: models.Policy{Organization: "example"}},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.data.IsZeroTrust(); got != tc.want {
				t.Fatalf("IsZeroTrust() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDefaultSNIForConfig(t *testing.T) {
	consumer := &config.Config{IPv4: "172.16.0.2", IPv6: "2606:4700:110::1", ZeroTrust: false}
	ztFlag := &config.Config{IPv4: "172.16.0.2", ZeroTrust: true}
	unflaggedCGNAT := &config.Config{IPv4: "100.96.0.3", IPv6: "2606:4700:110::1", ZeroTrust: false}

	tests := []struct {
		name string
		cfg  *config.Config
		isL4 bool
		want string
	}{
		{name: "nil config L3", cfg: nil, isL4: false, want: internal.ConnectSNI},
		{name: "nil config L4", cfg: nil, isL4: true, want: internal.L4ConnectSNI},
		{name: "consumer L3", cfg: consumer, isL4: false, want: internal.ConnectSNI},
		{name: "consumer L4", cfg: consumer, isL4: true, want: internal.L4ConnectSNI},
		{name: "zt flag L3", cfg: ztFlag, isL4: false, want: internal.ZeroTierSNI},
		{name: "zt flag L4", cfg: ztFlag, isL4: true, want: internal.L4ZeroTierSNI},
		{name: "unflagged CGNAT stays consumer L3", cfg: unflaggedCGNAT, isL4: false, want: internal.ConnectSNI},
		{name: "unflagged CGNAT stays consumer L4", cfg: unflaggedCGNAT, isL4: true, want: internal.L4ConnectSNI},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultSNIForConfig(tc.cfg, tc.isL4); got != tc.want {
				t.Fatalf("defaultSNIForConfig(%v) = %q, want %q", tc.isL4, got, tc.want)
			}
		})
	}
}

func TestResolveSNIRespectsExplicitFlag(t *testing.T) {
	orig := config.AppConfig
	t.Cleanup(func() { config.AppConfig = orig })
	config.AppConfig = config.Config{ZeroTrust: true, IPv4: "100.96.0.3"}

	newCmd := func() *cobra.Command {
		c := &cobra.Command{Use: "test"}
		addNetstackTunnelFlags(c, "dns")
		return c
	}

	c1 := newCmd()
	if got, err := resolveSNI(c1, false); err != nil || got != internal.ZeroTierSNI {
		t.Fatalf("L3 default SNI = %q, %v; want %q", got, err, internal.ZeroTierSNI)
	}
	if got, err := resolveSNI(c1, true); err != nil || got != internal.L4ZeroTierSNI {
		t.Fatalf("L4 default SNI = %q, %v; want %q", got, err, internal.L4ZeroTierSNI)
	}

	c2 := newCmd()
	if err := c2.Flags().Set("sni-address", "custom.example.com"); err != nil {
		t.Fatalf("Set flag: %v", err)
	}
	if got, err := resolveSNI(c2, false); err != nil || got != "custom.example.com" {
		t.Fatalf("L3 explicit SNI = %q, %v; want custom.example.com", got, err)
	}
	if got, err := resolveSNI(c2, true); err != nil || got != "custom.example.com" {
		t.Fatalf("L4 explicit SNI = %q, %v; want custom.example.com", got, err)
	}
}
