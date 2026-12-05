package cmd

import (
	"log"
	"net"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var httpProxyCmd = &cobra.Command{
	Use:   "http-proxy",
	Short: "Expose Warp as an HTTP proxy with CONNECT support",
	Long:  "Dual-stack HTTP proxy with CONNECT support. Doesn't require elevated privileges.",
	Run: func(cmd *cobra.Command, args []string) {
		log.Println("Hint: l4-http-proxy is faster for TCP-only HTTP proxy use cases.")

		alwaysReconnect, err := cmd.Flags().GetBool("always-reconnect")
		if err != nil {
			cmd.Printf("Failed to get always-reconnect flag: %v\n", err)
			return
		}
		opts, tunDev, tunNet, err := buildNetstackTunnel(cmd, "http-proxy", alwaysReconnect)
		if err != nil {
			cmd.Println(err)
			return
		}
		defer func() { _ = tunDev.Close() }()

		resolver := internal.GetProxyResolver(opts.localDNS, opts.systemDNS, tunNet, opts.dnsAddrs, opts.dnsTimeout)
		bypass, err := cmd.Flags().GetStringArray("bypass")
		if err != nil {
			cmd.Printf("Failed to get bypass rules: %v\n", err)
			return
		}
		addr := net.JoinHostPort(opts.bind, opts.port)

		var server core.ProxyServer
		server, err = proxy.NewHTTPProxyServer(proxy.HTTPProxyConfig{
			Addr:     addr,
			Username: opts.username,
			Password: opts.password,
			Dialer:   tunNet,
			Resolver: resolver,
			Bypass:   bypass,
		})
		if err != nil {
			cmd.Printf("Failed to create HTTP proxy: %v\n", err)
			return
		}

		log.Printf("HTTP proxy listening on %s", addr)
		if err := server.Start(); err != nil {
			cmd.Printf("Failed to start HTTP proxy: %v\n", err)
		}
	},
}

func init() {
	addProxyServerFlags(httpProxyCmd, "8000", "HTTP", "proxy")
	addNetstackTunnelFlags(httpProxyCmd, "DNS servers for the tunnel stack; with -l also used for proxy name lookups (unless --system-dns)")
	httpProxyCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to reject/bypass from the proxy")
	rootCmd.AddCommand(httpProxyCmd)
}
