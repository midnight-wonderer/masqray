package cmd

import (
	"log"
	"net/http"

	"github.com/midnight-wonderer/masqray/config"
	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
)

var portFwCmd = &cobra.Command{
	Use:   "portfw",
	Short: "Forward ports through a MASQUE tunnel",
	Long: "This tool is useful if you have Cloudflare Zero Trust Gateway enabled and want to forward ports to/from the tunnel." +
		" It creates a virtual TUN device and forward ports through it either from or to the client. It works a bit like SSH port forwarding. TCP only at the moment." +
		"Doesn't require elevated privileges.",
	Run: func(cmd *cobra.Command, args []string) {
		localPorts, err := cmd.Flags().GetStringArray("local-ports")
		if err != nil {
			cmd.Printf("Failed to get local ports: %v\n", err)
			return
		}
		remotePorts, err := cmd.Flags().GetStringArray("remote-ports")
		if err != nil {
			cmd.Printf("Failed to get remote ports: %v\n", err)
			return
		}

		var localPortMappings []internal.PortMapping
		for _, port := range localPorts {
			pms, err := internal.ParsePortMappings(port)
			if err != nil {
				cmd.Printf("Failed to parse local port mapping: %v\n", err)
				return
			}
			localPortMappings = append(localPortMappings, pms...)
		}

		var remoteDefaultBinds []string
		noTunnelIPv4, _ := cmd.Flags().GetBool("no-tunnel-ipv4")
		noTunnelIPv6, _ := cmd.Flags().GetBool("no-tunnel-ipv6")
		if !noTunnelIPv4 && config.AppConfig.IPv4 != "" {
			remoteDefaultBinds = append(remoteDefaultBinds, config.AppConfig.IPv4)
		}
		if !noTunnelIPv6 && config.AppConfig.IPv6 != "" {
			remoteDefaultBinds = append(remoteDefaultBinds, config.AppConfig.IPv6)
		}

		var remotePortMappings []internal.PortMapping
		for _, port := range remotePorts {
			pms, err := internal.ParsePortMappings(port, remoteDefaultBinds...)
			if err != nil {
				cmd.Printf("Failed to parse remote port mapping: %v\n", err)
				return
			}
			remotePortMappings = append(remotePortMappings, pms...)
		}

		alwaysReconnect := true
		alwaysChanged := cmd.Flags().Changed("always-reconnect")
		dontAlwaysChanged := cmd.Flags().Changed("dont-always-reconnect")
		if alwaysChanged && dontAlwaysChanged {
			cmd.Printf("Use either --always-reconnect or --dont-always-reconnect, not both\n")
			return
		}
		if alwaysChanged {
			alwaysReconnect, err = cmd.Flags().GetBool("always-reconnect")
			if err != nil {
				cmd.Printf("Failed to get always-reconnect flag: %v\n", err)
				return
			}
		}
		if dontAlwaysChanged {
			dontAlwaysReconnect, err := cmd.Flags().GetBool("dont-always-reconnect")
			if err != nil {
				cmd.Printf("Failed to get dont-always-reconnect flag: %v\n", err)
				return
			}
			alwaysReconnect = !dontAlwaysReconnect
		}

		_, tunDev, tunNet, err := buildNetstackTunnel(cmd, "portfw", alwaysReconnect)
		if err != nil {
			cmd.Println(err)
			return
		}
		defer func() { _ = tunDev.Close() }()

		log.Printf("Virtual tunnel created, forwarding ports")

		var server core.ProxyServer
		server, err = proxy.NewPortForwarder(proxy.PortForwardConfig{
			Local:   localPortMappings,
			Remote:  remotePortMappings,
			Dialer:  tunNet,
			Inbound: proxy.NetstackInboundListener{Net: tunNet},
		})
		if err != nil {
			cmd.Printf("Failed to create port forwarder: %v\n", err)
			return
		}
		go func() {
			if err := server.Start(); err != nil {
				cmd.Printf("Failed to start port forwarder: %v\n", err)
			}
		}()

		// One packet must be sent in order to listen for incoming packets;
		// a ping may suffice as well, but we use a simple GET request.
		client := &http.Client{
			Transport: &http.Transport{
				DialContext: tunNet.DialContext,
			},
		}
		resp, err := client.Get("https://cloudflareok.com/test")
		if err != nil {
			cmd.Printf("Failed to make request to cloudflare.com: %v\n", err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != 204 {
			cmd.Printf("Failed to make request to cloudflare.com: %s\n", resp.Status)
			return
		}
		log.Println("Successfully connected to Cloudflare")

		select {}
	},
}

func init() {
	portFwCmd.Flags().StringArrayP("local-ports", "L", []string{}, "List of port mappings to forward (SSH like e.g. localhost:8080:100.96.0.2:8080)")
	portFwCmd.Flags().StringArrayP("remote-ports", "R", []string{}, "List of port mappings to forward (SSH like e.g. 100.96.0.3:8080:localhost:8080)")
	addNetstackTunnelFlags(portFwCmd, "DNS servers to use inside the MASQUE tunnel")
	portFwCmd.Flags().Bool("always-reconnect", false, "Always reconnect after tunnel loss, even when idle (default behavior in portfw)")
	portFwCmd.Flags().Bool("dont-always-reconnect", false, "Disable always reconnect in portfw; reconnect only when new activity arrives")
	rootCmd.AddCommand(portFwCmd)
}
