package cmd

import (
	"context"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Expose Warp as a unified SOCKS5 / HTTP proxy",
	Long: "Auto-detecting SOCKS5 and HTTP proxy (default) on a single port, with optional --l4 TCP-only fast path.\n" +
		"Use --bypass for true split-tunneling (matching CIDRs, IPs, or domains dial directly instead of through WARP).",
	Run: func(cmd *cobra.Command, args []string) {
		proto, err := cmd.Flags().GetString("proto")
		if err != nil {
			cmd.Printf("Failed to get proto flag: %v\n", err)
			return
		}
		useL4, err := cmd.Flags().GetBool("l4")
		if err != nil {
			cmd.Printf("Failed to get l4 flag: %v\n", err)
			return
		}
		bypass, err := cmd.Flags().GetStringArray("bypass")
		if err != nil {
			cmd.Printf("Failed to get bypass rules: %v\n", err)
			return
		}

		var (
			cfg     proxy.ProxyConfig
			sigCtx  context.Context
			cleanup func()
		)
		cfg.Proto = proto
		cfg.Bypass = bypass

		if useL4 {
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			sigCtx = ctx
			opts, l4, err := buildL4Proxy(cmd, "proxy")
			if err != nil {
				stop()
				cmd.Println(err)
				return
			}
			cleanup = func() {
				stop()
				_ = l4.Close()
			}
			cfg.Addr = net.JoinHostPort(opts.bind, opts.port)
			cfg.Username = opts.username
			cfg.Password = opts.password
			cfg.Dialer = proxy.NewL4Dialer(l4)
			cfg.TCPOnly = true
		} else {
			alwaysReconnect, err := cmd.Flags().GetBool("always-reconnect")
			if err != nil {
				cmd.Printf("Failed to get always-reconnect flag: %v\n", err)
				return
			}
			udpTimeout, err := cmd.Flags().GetDuration("udp-timeout")
			if err != nil {
				cmd.Printf("Failed to get UDP timeout: %v\n", err)
				return
			}
			if udpTimeout <= 0 {
				log.Println("Warning: --udp-timeout is 0; idle UDP ASSOCIATE exchanges will never expire. Memory will grow under heavy UDP traffic (DHT, uTP, etc.).")
			}

			opts, tunDev, tunNet, err := buildNetstackTunnel(cmd, "proxy", alwaysReconnect, nil)
			if err != nil {
				cmd.Println(err)
				return
			}
			sigCtx = opts.ctx
			cleanup = func() {
				opts.shutdown(tunDev, 3*time.Second)
			}

			resolver := &internal.TunnelDNSResolver{
				DNSAddrs:      opts.dnsAddrs,
				Timeout:       opts.dnsTimeout,
				UseOSResolver: opts.localDNS && opts.systemDNS,
			}
			if !opts.localDNS {
				resolver.Dialer = tunNet
			}

			cfg.Addr = net.JoinHostPort(opts.bind, opts.port)
			cfg.Username = opts.username
			cfg.Password = opts.password
			cfg.Dialer = tunNet
			cfg.DNSResolver = resolver
			cfg.LocalDNS = opts.localDNS
			cfg.UDPTimeout = udpTimeout
		}
		defer cleanup()

		var server core.ProxyServer
		server, err = proxy.NewProxyServer(cfg)
		if err != nil {
			cmd.Printf("Failed to create proxy: %v\n", err)
			return
		}

		log.Printf("Proxy (%s, l4=%v) listening on %s", proto, useL4, cfg.Addr)
		if err := runProxyServer(sigCtx, server); err != nil {
			cmd.Printf("Failed to start proxy: %v\n", err)
		}
	},
}

func init() {
	addProxyServerFlags(proxyCmd, "1080", "SOCKS/HTTP", "proxy")
	addNetstackTunnelFlags(proxyCmd, "DNS servers for the tunnel stack; with -l also used for proxy name lookups (unless --system-dns)")
	proxyCmd.Flags().String("proto", "auto", "Proxy protocol to serve: auto, socks5, or http")
	proxyCmd.Flags().Bool("l4", false, "Use L4 HTTP/3 CONNECT streams (TCP-only fast path) instead of L3 CONNECT-IP + netstack")
	proxyCmd.Flags().Duration("udp-timeout", 60*time.Second, "Idle read deadline for each remote UDP relay (SOCKS5 ASSOCIATE). 0 disables the deadline")
	proxyCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to split-tunnel directly over the host network")
	rootCmd.AddCommand(proxyCmd)
}
