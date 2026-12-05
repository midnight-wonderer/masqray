package cmd

import (
	"log"
	"net"
	"time"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var socksCmd = &cobra.Command{
	Use:   "socks",
	Short: "Expose Warp as a SOCKS5 proxy",
	Long:  "Dual-stack SOCKS5 proxy with optional authentication. Doesn't require elevated privileges.",
	Run: func(cmd *cobra.Command, args []string) {
		log.Println("Hint: l4-socks is faster for TCP-only SOCKS use cases.")

		alwaysReconnect, err := cmd.Flags().GetBool("always-reconnect")
		if err != nil {
			cmd.Printf("Failed to get always-reconnect flag: %v\n", err)
			return
		}
		opts, tunDev, tunNet, err := buildNetstackTunnel(cmd, "socks", alwaysReconnect)
		if err != nil {
			cmd.Println(err)
			return
		}
		defer func() { _ = tunDev.Close() }()

		udpTimeout, err := cmd.Flags().GetDuration("udp-timeout")
		if err != nil {
			cmd.Printf("Failed to get UDP timeout: %v\n", err)
			return
		}
		if udpTimeout <= 0 {
			log.Println("Warning: --udp-timeout is 0; idle UDP ASSOCIATE exchanges will never expire. Memory will grow under heavy UDP traffic (DHT, uTP, etc.).")
		}
		bypass, err := cmd.Flags().GetStringArray("bypass")
		if err != nil {
			cmd.Printf("Failed to get bypass rules: %v\n", err)
			return
		}

		resolver := &internal.TunnelDNSResolver{
			DNSAddrs:      opts.dnsAddrs,
			Timeout:       opts.dnsTimeout,
			UseOSResolver: opts.localDNS && opts.systemDNS,
		}
		if !opts.localDNS {
			resolver.Dialer = tunNet
		}

		var server core.ProxyServer
		server, err = proxy.NewSOCKS5Server(proxy.SOCKS5Config{
			Addr:       net.JoinHostPort(opts.bind, opts.port),
			Username:   opts.username,
			Password:   opts.password,
			Resolver:   resolver,
			Dialer:     tunNet,
			LocalDNS:   opts.localDNS,
			UDPTimeout: udpTimeout,
			Bypass:     bypass,
		})
		if err != nil {
			cmd.Printf("Failed to create SOCKS proxy: %v\n", err)
			return
		}

		log.Printf("SOCKS proxy listening on %s:%s", opts.bind, opts.port)
		if err := server.Start(); err != nil {
			cmd.Printf("Failed to start SOCKS proxy: %v\n", err)
		}
	},
}

func init() {
	addProxyServerFlags(socksCmd, "1080", "SOCKS", "SOCKS")
	addNetstackTunnelFlags(socksCmd, "DNS servers for the tunnel stack; with -l also used for SOCKS name lookups (unless --system-dns)")
	socksCmd.Flags().Duration("udp-timeout", 60*time.Second, "Idle read deadline for each remote UDP relay (SOCKS5 ASSOCIATE). Shorter frees memory sooner; raise (e.g. 300s) if a quiet peer needs longer silence. 0 disables the deadline and risks unbounded growth under DHT/uTP")
	socksCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to reject/bypass from the proxy")
	rootCmd.AddCommand(socksCmd)
}
