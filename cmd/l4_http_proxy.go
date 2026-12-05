package cmd

import (
	"log"
	"net"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var l4HTTPProxyCmd = &cobra.Command{
	Use:   "l4-http-proxy",
	Short: "Expose Warp as an L4 TCP-only HTTP proxy with CONNECT support",
	Long:  "TCP-only HTTP proxy using direct HTTP/3 CONNECT streams. Doesn't require elevated privileges.",
	Run: func(cmd *cobra.Command, args []string) {
		opts, l4, err := buildL4Proxy(cmd, "l4-http-proxy")
		if err != nil {
			cmd.Println(err)
			return
		}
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
			Dialer:   proxy.NewL4Dialer(l4),
			Bypass:   bypass,
		})
		if err != nil {
			cmd.Printf("Failed to create HTTP proxy: %v\n", err)
			return
		}

		log.Printf("L4 HTTP proxy listening on %s", addr)
		if err := server.Start(); err != nil {
			cmd.Printf("Failed to start HTTP proxy: %v\n", err)
		}
	},
}

func init() {
	addL4ProxyFlags(l4HTTPProxyCmd, "8000", "HTTP")
	l4HTTPProxyCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to reject/bypass from the proxy")
	rootCmd.AddCommand(l4HTTPProxyCmd)
}
