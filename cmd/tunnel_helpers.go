package cmd

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os/signal"
	"syscall"
	"time"

	"github.com/midnight-wonderer/masqray/config"
	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/api"
	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type netstackTunnelOptions struct {
	bind            string
	port            string
	username        string
	password        string
	dnsAddrs        []netip.Addr
	dnsTimeout      time.Duration
	localDNS        bool
	systemDNS       bool
	alwaysReconnect bool
	ctx             context.Context
	stop            context.CancelFunc
	tunnelDone      chan struct{}
}

func (o netstackTunnelOptions) shutdown(tunDev tun.Device, grace time.Duration) {
	if o.stop != nil {
		o.stop()
	}
	if tunDev != nil {
		_ = tunDev.Close()
	}
	if o.tunnelDone == nil {
		return
	}
	select {
	case <-o.tunnelDone:
	case <-time.After(grace):
	}
}

// runProxyServer runs server.Start() and closes it when ctx is canceled so callers
// can flush tunnel/session teardown on SIGINT/SIGTERM instead of blocking until killed.
func runProxyServer(ctx context.Context, server core.ProxyServer) error {
	if closer, ok := server.(io.Closer); ok && ctx != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				_ = closer.Close()
			case <-done:
			}
		}()
	}
	err := server.Start()
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	return err
}

func addNetstackTunnelFlags(cmd *cobra.Command, dnsDesc string) {
	cmd.Flags().IntP("connect-port", "P", 443, "Used port for MASQUE connection")
	cmd.Flags().StringArrayP("dns", "d", []string{"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"}, dnsDesc)
	cmd.Flags().BoolP("ipv6", "6", false, "Use IPv6 for MASQUE connection")
	cmd.Flags().BoolP("no-tunnel-ipv4", "F", false, "Disable IPv4 inside the MASQUE tunnel")
	cmd.Flags().BoolP("no-tunnel-ipv6", "S", false, "Disable IPv6 inside the MASQUE tunnel")
	cmd.Flags().StringP("sni-address", "s", "", "SNI address to use for MASQUE connection (default: auto-selected from config and mode)")
	cmd.Flags().DurationP("keepalive-period", "k", 30*time.Second, "Keepalive period for MASQUE connection")
	cmd.Flags().IntP("mtu", "m", 1280, "MTU for MASQUE connection")
	cmd.Flags().Uint16P("initial-packet-size", "i", internal.DefaultInitialPacketSize, "Custom initial packet size for MASQUE connection (0 = auto with PMTU discovery)")
	cmd.Flags().DurationP("reconnect-delay", "r", 1*time.Second, "Delay between reconnect attempts")
	cmd.Flags().Bool("http2", false, "Use HTTP/2 over TCP+TLS instead of HTTP/3 over QUIC."+config.EndpointHelpSuffixH2)
	cmd.Flags().Bool("insecure", false, "Disable endpoint certificate pinning and trust any certificate")
	cmd.Flags().Int("mark", 0, "Linux only: Set SO_MARK on outbound MASQUE sockets (for TPROXY/redirect loop prevention)")
	cmd.Flags().String("on-connect", "", "Path to an executable to run after each successful tunnel connect (no args; context via MASQRAY_* env vars)")
	cmd.Flags().String("on-disconnect", "", "Path to an executable to run after each tunnel disconnect (no args; context via MASQRAY_* env vars)")
}

func addProxyServerFlags(cmd *cobra.Command, defaultPort, proxyName, dnsSubject string) {
	cmd.Flags().StringP("bind", "b", "0.0.0.0", "Address to bind the "+proxyName+" proxy to")
	cmd.Flags().StringP("port", "p", defaultPort, "Port to listen on for "+proxyName+" proxy")
	cmd.Flags().StringP("username", "u", "", "Username for proxy authentication (specify both username and password to enable)")
	cmd.Flags().StringP("password", "w", "", "Password for proxy authentication (specify both username and password to enable)")
	cmd.Flags().DurationP("dns-timeout", "t", 2*time.Second, "Timeout for DNS queries")
	cmd.Flags().Bool("always-reconnect", false, "Always reconnect after tunnel loss, even when idle")
	cmd.Flags().BoolP("local-dns", "l", false, "Do not send proxy DNS through the tunnel; use -d over the host instead. Add --system-dns to use the OS resolver instead of -d")
	cmd.Flags().Bool("system-dns", false, "With -l, resolve names via the OS (e.g. /etc/resolv.conf) instead of -d")
	_ = dnsSubject
}

func buildNetstackTunnel(cmd *cobra.Command, mode string, alwaysReconnect bool, onSessionReady func(context.Context, *netstack.Net)) (netstackTunnelOptions, tun.Device, *netstack.Net, error) {
	var opts netstackTunnelOptions
	opts.alwaysReconnect = alwaysReconnect

	if !config.ConfigLoaded {
		return opts, nil, nil, fmt.Errorf("config not loaded: please register first")
	}

	sni, err := resolveSNI(cmd, false)
	if err != nil {
		return opts, nil, nil, err
	}
	log.Printf("Using MASQUE SNI %s", sni)
	privKey, err := config.AppConfig.GetEcPrivateKey()
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get private key: %w", err)
	}
	peerPubKey, err := config.AppConfig.GetEcEndpointPublicKey()
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get public key: %w", err)
	}
	cert, err := internal.GenerateCert(privKey, &privKey.PublicKey)
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to generate cert: %w", err)
	}
	insecure, err := cmd.Flags().GetBool("insecure")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get insecure flag: %w", err)
	}
	tlsConfig, err := api.PrepareTlsConfig(privKey, peerPubKey, cert, sni, insecure)
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to prepare TLS config: %w", err)
	}

	keepalivePeriod, err := cmd.Flags().GetDuration("keepalive-period")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get keepalive period: %w", err)
	}
	initialPacketSize, err := cmd.Flags().GetUint16("initial-packet-size")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get initial packet size: %w", err)
	}
	connectPort, err := cmd.Flags().GetInt("connect-port")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get connect port: %w", err)
	}
	useHTTP2, err := cmd.Flags().GetBool("http2")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get HTTP/2 flag: %w", err)
	}
	useIPv6, err := cmd.Flags().GetBool("ipv6")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get ipv6 flag: %w", err)
	}
	endpoint, err := config.SelectEndpointFromConfig(useHTTP2, useIPv6, connectPort)
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to select endpoint: %w", err)
	}
	if insecure {
		config.WarnInsecure()
	}
	if useHTTP2 {
		config.LogHTTP2Endpoint(endpoint)
	}

	tunnelIPv4, err := cmd.Flags().GetBool("no-tunnel-ipv4")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get no tunnel IPv4: %w", err)
	}
	tunnelIPv6, err := cmd.Flags().GetBool("no-tunnel-ipv6")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get no tunnel IPv6: %w", err)
	}

	var localAddresses []netip.Addr
	if !tunnelIPv4 {
		v4, err := netip.ParseAddr(config.AppConfig.IPv4)
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to parse IPv4 address: %w", err)
		}
		localAddresses = append(localAddresses, v4)
	}
	if !tunnelIPv6 {
		v6, err := netip.ParseAddr(config.AppConfig.IPv6)
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to parse IPv6 address: %w", err)
		}
		localAddresses = append(localAddresses, v6)
	}

	dnsServers, err := cmd.Flags().GetStringArray("dns")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get DNS servers: %w", err)
	}
	opts.dnsAddrs, err = parseDNSAddrs(dnsServers)
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to parse DNS server: %w", err)
	}

	mtu, err := cmd.Flags().GetInt("mtu")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get MTU: %w", err)
	}
	if mtu != 1280 {
		log.Println("Warning: MTU is not the default 1280. This is not supported. Packet loss and other issues may occur.")
	}

	reconnectDelay, err := cmd.Flags().GetDuration("reconnect-delay")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get reconnect delay: %w", err)
	}
	onConnect, err := cmd.Flags().GetString("on-connect")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get on-connect flag: %w", err)
	}
	onDisconnect, err := cmd.Flags().GetString("on-disconnect")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get on-disconnect flag: %w", err)
	}
	socketMark, err := cmd.Flags().GetInt("mark")
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to get mark flag: %w", err)
	}

	if cmd.Flags().Lookup("bind") != nil {
		opts.bind, err = cmd.Flags().GetString("bind")
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to get bind address: %w", err)
		}
		opts.port, err = cmd.Flags().GetString("port")
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to get port: %w", err)
		}
		opts.username, _ = cmd.Flags().GetString("username")
		opts.password, _ = cmd.Flags().GetString("password")
		opts.dnsTimeout, err = cmd.Flags().GetDuration("dns-timeout")
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to get DNS timeout: %w", err)
		}
		opts.localDNS, err = cmd.Flags().GetBool("local-dns")
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to get local-dns flag: %w", err)
		}
		opts.systemDNS, err = cmd.Flags().GetBool("system-dns")
		if err != nil {
			return opts, nil, nil, fmt.Errorf("failed to get system-dns flag: %w", err)
		}
		if opts.systemDNS && !opts.localDNS {
			log.Println("Warning: --system-dns only applies with -l; ignoring")
			opts.systemDNS = false
		}
	}

	tunDev, tunNet, err := netstack.CreateNetTUN(localAddresses, opts.dnsAddrs, mtu)
	if err != nil {
		return opts, nil, nil, fmt.Errorf("failed to create virtual TUN device: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	opts.ctx = ctx
	opts.stop = stop
	opts.tunnelDone = make(chan struct{})

	var readyHook func(context.Context)
	if onSessionReady != nil {
		readyHook = func(sessionCtx context.Context) {
			onSessionReady(sessionCtx, tunNet)
		}
	}

	go func() {
		defer close(opts.tunnelDone)
		api.MaintainTunnel(ctx, api.MaintainTunnelConfig{
			TLSConfig:         tlsConfig,
			KeepalivePeriod:   keepalivePeriod,
			InitialPacketSize: initialPacketSize,
			Endpoint:          endpoint,
			Device:            api.NewNetstackAdapter(tunDev),
			MTU:               mtu,
			ReconnectDelay:    reconnectDelay,
			AlwaysReconnect:   opts.alwaysReconnect,
			UseHTTP2:          useHTTP2,
			SocketMark:        socketMark,
			OnConnect:         onConnect,
			OnDisconnect:      onDisconnect,
			OnSessionReady:    readyHook,
			HookEnv: map[string]string{
				"MASQRAY_MODE": mode,
				"MASQRAY_IPV4": config.AppConfig.IPv4,
				"MASQRAY_IPV6": config.AppConfig.IPv6,
			},
		})
	}()

	return opts, tunDev, tunNet, nil
}

func resolveSNI(cmd *cobra.Command, isL4 bool) (string, error) {
	if cmd != nil && cmd.Flags().Lookup("sni-address") != nil {
		sni, err := cmd.Flags().GetString("sni-address")
		if err != nil {
			return "", fmt.Errorf("failed to get SNI address: %w", err)
		}
		if cmd.Flags().Changed("sni-address") {
			return sni, nil
		}
	}
	return defaultSNIForConfig(&config.AppConfig, isL4), nil
}

func defaultSNIForConfig(cfg *config.Config, isL4 bool) string {
	zt := cfg != nil && cfg.ZeroTrust
	if isL4 {
		if zt {
			return internal.L4ZeroTierSNI
		}
		return internal.L4ConnectSNI
	}
	if zt {
		return internal.ZeroTierSNI
	}
	return internal.ConnectSNI
}
