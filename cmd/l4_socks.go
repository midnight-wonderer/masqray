package cmd

import (
	"log"
	"net"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var l4SocksCmd = &cobra.Command{
	Use:   "l4-socks",
	Short: "Expose Warp as an L4 TCP-only SOCKS5 proxy",
	Long:  "TCP-only SOCKS5 proxy using direct HTTP/3 CONNECT streams. Doesn't require elevated privileges.",
	Run: func(cmd *cobra.Command, args []string) {
		opts, l4, err := buildL4Proxy(cmd, "l4-socks")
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
		server, err = proxy.NewSOCKS5Server(proxy.SOCKS5Config{
			Addr:     addr,
			Username: opts.username,
			Password: opts.password,
			Dialer:   proxy.NewL4Dialer(l4),
			TCPOnly:  true,
			Bypass:   bypass,
		})
		if err != nil {
			cmd.Printf("Failed to create SOCKS proxy: %v\n", err)
			return
		}

		log.Printf("L4 SOCKS proxy listening on %s", addr)
		if err := server.Start(); err != nil {
			cmd.Printf("Failed to start SOCKS proxy: %v\n", err)
		}
	},
}

func init() {
	addL4ProxyFlags(l4SocksCmd, "1080", "SOCKS")
	l4SocksCmd.Flags().StringArray("bypass", nil, "CIDR, IP, or domain patterns to reject/bypass from the proxy")
	rootCmd.AddCommand(l4SocksCmd)
}
