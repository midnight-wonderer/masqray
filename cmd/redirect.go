package cmd

import (
	"log"
	"net"
	"time"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var redirectCmd = &cobra.Command{
	Use:   "redirect",
	Short: "Expose Warp as a Linux transparent proxy (REDIRECT / TPROXY)",
	Long: "Transparent proxy using Linux REDIRECT (SO_ORIGINAL_DST) or TPROXY (IP_TRANSPARENT).\n" +
		"UDP requires --udp with Linux TPROXY policy routing (ip rule / ip route local).\n" +
		"Exclude masqray's own outbound QUIC/HTTP3 and local DNS sockets in your firewall rules to avoid routing loops.",
	Run: func(cmd *cobra.Command, args []string) {
		alwaysReconnect, err := cmd.Flags().GetBool("always-reconnect")
		if err != nil {
			cmd.Printf("Failed to get always-reconnect flag: %v\n", err)
			return
		}
		bind, err := cmd.Flags().GetString("bind")
		if err != nil {
			cmd.Printf("Failed to get bind address: %v\n", err)
			return
		}
		port, err := cmd.Flags().GetString("port")
		if err != nil {
			cmd.Printf("Failed to get port: %v\n", err)
			return
		}
		tproxy, err := cmd.Flags().GetBool("tproxy")
		if err != nil {
			cmd.Printf("Failed to get tproxy flag: %v\n", err)
			return
		}
		enableUDP, err := cmd.Flags().GetBool("udp")
		if err != nil {
			cmd.Printf("Failed to get udp flag: %v\n", err)
			return
		}
		udpTTL, err := cmd.Flags().GetDuration("udp-ttl")
		if err != nil {
			cmd.Printf("Failed to get udp-ttl flag: %v\n", err)
			return
		}
		sniffing, err := cmd.Flags().GetBool("sniffing")
		if err != nil {
			cmd.Printf("Failed to get sniffing flag: %v\n", err)
			return
		}
		sniffTimeout, err := cmd.Flags().GetDuration("sniffing-timeout")
		if err != nil {
			cmd.Printf("Failed to get sniffing-timeout flag: %v\n", err)
			return
		}
		bypass, err := cmd.Flags().GetStringArray("bypass")
		if err != nil {
			cmd.Printf("Failed to get bypass rules: %v\n", err)
			return
		}

		opts, tunDev, tunNet, err := buildNetstackTunnel(cmd, "redirect", alwaysReconnect, nil)
		if err != nil {
			cmd.Println(err)
			return
		}
		defer opts.shutdown(tunDev, 3*time.Second)

		addr := net.JoinHostPort(bind, port)
		var server core.ProxyServer
		server, err = proxy.NewRedirectServer(proxy.RedirectConfig{
			Addr:         addr,
			TProxy:       tproxy,
			EnableUDP:    enableUDP,
			UDPTTL:       udpTTL,
			Sniffing:     sniffing,
			SniffTimeout: sniffTimeout,
			Dialer:       tunNet,
			Bypass:       bypass,
		})
		if err != nil {
			cmd.Printf("Failed to create redirect proxy: %v\n", err)
			return
		}

		log.Printf("Transparent redirect proxy listening on %s (tproxy=%v, udp=%v)", addr, tproxy, enableUDP)
		if err := runProxyServer(opts.ctx, server); err != nil {
			cmd.Printf("Failed to start redirect proxy: %v\n", err)
		}
	},
}

func init() {
	redirectCmd.Flags().StringP("bind", "b", "127.0.0.1", "Address to bind the transparent redirect listener to")
	redirectCmd.Flags().StringP("port", "p", "12345", "Port to listen on for transparent redirect traffic")
	redirectCmd.Flags().Bool("tproxy", false, "Use Linux TPROXY (IP_TRANSPARENT) instead of NAT REDIRECT for TCP")
	redirectCmd.Flags().Bool("udp", false, "Also listen for redirected UDP traffic via Linux TPROXY")
	redirectCmd.Flags().Duration("udp-ttl", 30*time.Second, "Idle TTL for transparent UDP sessions")
	redirectCmd.Flags().Bool("sniffing", false, "Sniff HTTP Host / TLS SNI / QUIC SNI for domain-based --bypass rules")
	redirectCmd.Flags().Duration("sniffing-timeout", 500*time.Millisecond, "Timeout for initial protocol sniffing")
	redirectCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to split-tunnel directly over the host network")
	redirectCmd.Flags().Bool("always-reconnect", false, "Always reconnect after tunnel loss, even when idle")
	addNetstackTunnelFlags(redirectCmd, "DNS servers for the tunnel stack")
	rootCmd.AddCommand(redirectCmd)
}
