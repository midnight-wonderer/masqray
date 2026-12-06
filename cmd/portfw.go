package cmd

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/midnight-wonderer/masqray/config"
	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/proxy"
	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/tun/netstack"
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

		listenersReady := make(chan struct{})
		firstWarmupDone := make(chan struct{})
		var warmedOnce atomic.Bool

		onSessionReady := func(sessionCtx context.Context, tunNet *netstack.Net) {
			select {
			case <-listenersReady:
			case <-sessionCtx.Done():
				return
			}
			client := &http.Client{
				Timeout: warmupAttemptTimeout,
				Transport: &http.Transport{
					DialContext:       tunNet.DialContext,
					IdleConnTimeout:   90 * time.Second,
					ForceAttemptHTTP2: true,
				},
			}
			defer client.CloseIdleConnections()
			runPortfwSessionKeepalive(sessionCtx, client, tunnelKeepaliveInterval, func() {
				if !warmedOnce.Swap(true) {
					log.Println("Successfully connected to Cloudflare")
					close(firstWarmupDone)
				} else {
					log.Println("Tunnel re-warmed after reconnect")
				}
			})
		}

		opts, tunDev, tunNet, err := buildNetstackTunnel(cmd, "portfw", alwaysReconnect, onSessionReady)
		if err != nil {
			cmd.Println(err)
			return
		}
		defer opts.shutdown(tunDev, 3*time.Second)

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
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			if err := runProxyServer(opts.ctx, server); err != nil {
				cmd.Printf("Failed to start port forwarder: %v\n", err)
			}
		}()
		defer func() {
			if closer, ok := server.(io.Closer); ok {
				_ = closer.Close()
			}
			<-serverDone
		}()

		// Signal that -R listeners are bound so the initial warmup packet can
		// safely enable Cloudflare inbound routing and start session keepalives.
		close(listenersReady)

		warmupTimer := time.NewTimer(warmupTotalTimeout)
		defer warmupTimer.Stop()
		select {
		case <-firstWarmupDone:
		case <-opts.ctx.Done():
			return
		case <-warmupTimer.C:
			cmd.Printf("Failed to make request to cloudflare.com: tunnel warmup timed out after %s\n", warmupTotalTimeout)
			return
		}

		<-opts.ctx.Done()
	},
}

const (
	warmupAttemptTimeout    = 5 * time.Second
	warmupTotalTimeout      = 30 * time.Second
	tunnelKeepaliveInterval = 45 * time.Second
	warmupURL               = "https://cloudflareok.com/test"
)

func runPortfwSessionKeepalive(sessionCtx context.Context, client *http.Client, interval time.Duration, onWarmup func()) {
	if err := warmupTunnelWithTimeout(sessionCtx, client, warmupTotalTimeout, time.Second); err != nil {
		if sessionCtx.Err() == nil {
			log.Printf("Session warmup failed (%v)", err)
		}
		return
	}
	if onWarmup != nil {
		onWarmup()
	}
	if interval <= 0 {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-sessionCtx.Done():
			return
		case <-ticker.C:
			if err := sendWarmupRequest(sessionCtx, client); err != nil && sessionCtx.Err() == nil {
				log.Printf("Tunnel keepalive failed (%v)", err)
			}
		}
	}
}

func sendWarmupRequest(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, warmupURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}

func warmupTunnelWithTimeout(ctx context.Context, client *http.Client, totalTimeout, initialBackoff time.Duration) error {
	warmupCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	timeoutErr := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("tunnel warmup timed out after %s: %w", totalTimeout, err)
	}

	backoff := initialBackoff
	for {
		err := sendWarmupRequest(warmupCtx, client)
		if err == nil {
			return nil
		}
		if warmupCtx.Err() != nil {
			return timeoutErr(err)
		}
		log.Printf("Warmup request failed (%v); retrying in %s...", err, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-warmupCtx.Done():
			t.Stop()
			return timeoutErr(err)
		case <-t.C:
		}
		if backoff < 5*time.Second {
			backoff += time.Second
		}
	}
}

func init() {
	portFwCmd.Flags().StringArrayP("local-ports", "L", []string{}, "List of port mappings to forward (SSH like e.g. localhost:8080:100.96.0.2:8080)")
	portFwCmd.Flags().StringArrayP("remote-ports", "R", []string{}, "List of port mappings to forward (SSH like e.g. 100.96.0.3:8080:localhost:8080)")
	addNetstackTunnelFlags(portFwCmd, "DNS servers to use inside the MASQUE tunnel")
	portFwCmd.Flags().Bool("always-reconnect", false, "Always reconnect after tunnel loss, even when idle (default behavior in portfw)")
	portFwCmd.Flags().Bool("dont-always-reconnect", false, "Disable always reconnect in portfw; reconnect only when new activity arrives")
	rootCmd.AddCommand(portFwCmd)
}
