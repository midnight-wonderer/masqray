package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	gostservice "github.com/go-gost/core/service"
	xbypass "github.com/go-gost/x/bypass"
	"github.com/go-gost/x/handler/forward/local"
	httphandler "github.com/go-gost/x/handler/http"
	redtcp "github.com/go-gost/x/handler/redirect/tcp"
	redudp "github.com/go-gost/x/handler/redirect/udp"
	socksv5 "github.com/go-gost/x/handler/socks/v5"
	tcplistener "github.com/go-gost/x/listener/tcp"
	redtcplistener "github.com/go-gost/x/listener/redirect/tcp"
	redudplistener "github.com/go-gost/x/listener/redirect/udp"
	xlogger "github.com/go-gost/x/logger"
	xmetadata "github.com/go-gost/x/metadata"
	xservice "github.com/go-gost/x/service"
)

// SOCKS5Config configures a GOST-backed SOCKS5 proxy server.
type SOCKS5Config struct {
	Addr       string
	Username   string
	Password   string
	Resolver   core.DNSResolver
	Dialer     core.StreamDialer
	LocalDNS   bool
	TCPOnly    bool
	TCPTimeout time.Duration
	UDPTimeout time.Duration
	Bypass     []string
}

// HTTPProxyConfig configures a GOST-backed HTTP/HTTPS proxy server.
type HTTPProxyConfig struct {
	Addr     string
	Username string
	Password string
	Dialer   core.StreamDialer
	// Resolver optionally resolves hostnames before dialing. If nil, hostnames pass to Dialer unchanged.
	Resolver *net.Resolver
	Bypass   []string
}

// PortForwardConfig configures local (-L) and remote (-R) TCP port forwarding.
type PortForwardConfig struct {
	Local   []internal.PortMapping
	Remote  []internal.PortMapping
	Dialer  core.StreamDialer
	Inbound core.InboundListener
}

// RedirectConfig configures a Linux transparent proxy (REDIRECT / TPROXY) service.
type RedirectConfig struct {
	Addr         string
	TProxy       bool
	EnableUDP    bool
	UDPTTL       time.Duration
	Sniffing     bool
	SniffTimeout time.Duration
	Dialer       core.StreamDialer
	Bypass       []string
}

type gostProxyServer struct {
	services []gostservice.Service
}

func (s *gostProxyServer) Start() error {
	if len(s.services) == 0 {
		return nil
	}
	if len(s.services) == 1 {
		return s.services[0].Serve()
	}

	errCh := make(chan error, len(s.services))
	var wg sync.WaitGroup
	for _, svc := range s.services {
		wg.Add(1)
		go func(svc gostservice.Service) {
			defer wg.Done()
			errCh <- svc.Serve()
		}(svc)
	}
	err := <-errCh
	for _, svc := range s.services {
		_ = svc.Close()
	}
	wg.Wait()
	return err
}

func defaultLogger() logger.Logger {
	return xlogger.NewLogger(xlogger.LevelOption(logger.WarnLevel))
}

func newBypass(patterns []string, log logger.Logger) bypass.Bypass {
	if len(patterns) == 0 {
		return nil
	}
	return xbypass.NewBypass(
		xbypass.MatchersOption(patterns),
		xbypass.LoggerOption(log),
	)
}

// NewSOCKS5Server builds a GOST-backed SOCKS5 server satisfying core.ProxyServer.
func NewSOCKS5Server(cfg SOCKS5Config) (core.ProxyServer, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("socks5: Dialer is required")
	}
	if cfg.LocalDNS && cfg.Resolver == nil {
		return nil, errors.New("socks5: Resolver is required when LocalDNS is enabled")
	}

	log := defaultLogger()
	var dnsRes core.DNSResolver
	if cfg.LocalDNS {
		dnsRes = cfg.Resolver
	}
	router := newGostRouter(cfg.Dialer, dnsRes, nil, cfg.UDPTimeout, log)
	auther := newSingleUserAuth(cfg.Username, cfg.Password)
	bp := newBypass(cfg.Bypass, log)

	ln := tcplistener.NewListener(
		listener.AddrOption(cfg.Addr),
		listener.ServiceOption("socks5"),
		listener.RouterOption(router),
		listener.LoggerOption(log),
	)
	if err := ln.Init(xmetadata.NewMetadata(nil)); err != nil {
		return nil, err
	}

	h := socksv5.NewHandler(
		handler.ServiceOption("socks5"),
		handler.RouterOption(router),
		handler.AutherOption(auther),
		handler.BypassOption(bp),
		handler.LoggerOption(log),
	)
	hMeta := map[string]any{
		"udp":           !cfg.TCPOnly,
		"udpBufferSize": maxUDPPacketSize,
		"notls":         true,
	}
	if cfg.TCPTimeout > 0 {
		hMeta["readTimeout"] = cfg.TCPTimeout
	}
	if err := h.Init(xmetadata.NewMetadata(hMeta)); err != nil {
		_ = ln.Close()
		return nil, err
	}

	svc := xservice.NewService("socks5", ln, h, xservice.LoggerOption(log))
	return &gostProxyServer{services: []gostservice.Service{svc}}, nil
}

// NewHTTPProxyServer builds a GOST-backed HTTP/CONNECT proxy server satisfying core.ProxyServer.
func NewHTTPProxyServer(cfg HTTPProxyConfig) (core.ProxyServer, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("http proxy: Dialer is required")
	}

	log := defaultLogger()
	router := newGostRouter(cfg.Dialer, nil, cfg.Resolver, 0, log)
	auther := newSingleUserAuth(cfg.Username, cfg.Password)
	bp := newBypass(cfg.Bypass, log)

	ln := tcplistener.NewListener(
		listener.AddrOption(cfg.Addr),
		listener.ServiceOption("http"),
		listener.RouterOption(router),
		listener.LoggerOption(log),
	)
	if err := ln.Init(xmetadata.NewMetadata(nil)); err != nil {
		return nil, err
	}

	h := httphandler.NewHandler(
		handler.ServiceOption("http"),
		handler.RouterOption(router),
		handler.AutherOption(auther),
		handler.BypassOption(bp),
		handler.LoggerOption(log),
	)
	if err := h.Init(xmetadata.NewMetadata(map[string]any{
		"authBasicRealm": "Proxy",
	})); err != nil {
		_ = ln.Close()
		return nil, err
	}

	svc := xservice.NewService("http", ln, h, xservice.LoggerOption(log))
	return &gostProxyServer{services: []gostservice.Service{svc}}, nil
}

// NewPortForwarder builds a GOST-backed port forwarder for -L and -R mappings.
func NewPortForwarder(cfg PortForwardConfig) (core.ProxyServer, error) {
	if len(cfg.Local) > 0 && cfg.Dialer == nil {
		return nil, errors.New("portfw: Dialer is required for local forwarding")
	}
	if len(cfg.Remote) > 0 && cfg.Inbound == nil {
		return nil, errors.New("portfw: Inbound listener is required for remote forwarding")
	}

	log := defaultLogger()
	localRouter := newGostRouter(cfg.Dialer, nil, nil, 0, log)
	hostDialer := core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})
	remoteRouter := newGostRouter(hostDialer, nil, nil, 0, log)

	var services []gostservice.Service
	closeAll := func() {
		for _, s := range services {
			_ = s.Close()
		}
	}

	for i, pm := range cfg.Local {
		listenAddr := net.JoinHostPort(pm.BindAddress, strconv.Itoa(pm.LocalPort))
		remoteAddr := net.JoinHostPort(pm.RemoteIP, strconv.Itoa(pm.RemotePort))
		name := fmt.Sprintf("portfw-local-%d", i)

		ln := tcplistener.NewListener(
			listener.AddrOption(listenAddr),
			listener.ServiceOption(name),
			listener.RouterOption(localRouter),
			listener.LoggerOption(log),
		)
		if err := ln.Init(xmetadata.NewMetadata(nil)); err != nil {
			closeAll()
			return nil, err
		}

		h := local.NewHandler(
			handler.ServiceOption(name),
			handler.RouterOption(localRouter),
			handler.LoggerOption(log),
		)
		if err := h.Init(xmetadata.NewMetadata(nil)); err != nil {
			_ = ln.Close()
			closeAll()
			return nil, err
		}
		if fwd, ok := h.(handler.Forwarder); ok {
			fwd.Forward(staticHop{node: &chain.Node{Name: name, Addr: remoteAddr}})
		}
		services = append(services, xservice.NewService(name, ln, h, xservice.LoggerOption(log)))
	}

	for i, pm := range cfg.Remote {
		listenAddr := net.JoinHostPort(pm.BindAddress, strconv.Itoa(pm.LocalPort))
		addrPort, err := netip.ParseAddrPort(listenAddr)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("invalid local address: %w", err)
		}
		remoteAddr := net.JoinHostPort(pm.RemoteIP, strconv.Itoa(pm.RemotePort))
		name := fmt.Sprintf("portfw-remote-%d", i)

		rawLn, err := cfg.Inbound.ListenTCPAddrPort(addrPort)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("failed to listen on %s: %w", addrPort, err)
		}
		ln := &netListenerAdapter{ln: rawLn}

		h := local.NewHandler(
			handler.ServiceOption(name),
			handler.RouterOption(remoteRouter),
			handler.LoggerOption(log),
		)
		if err := h.Init(xmetadata.NewMetadata(nil)); err != nil {
			_ = ln.Close()
			closeAll()
			return nil, err
		}
		if fwd, ok := h.(handler.Forwarder); ok {
			fwd.Forward(staticHop{node: &chain.Node{Name: name, Addr: remoteAddr}})
		}
		services = append(services, xservice.NewService(name, ln, h, xservice.LoggerOption(log)))
	}

	return &gostProxyServer{services: services}, nil
}

// NewRedirectServer builds a GOST-backed transparent proxy server (Linux REDIRECT / TPROXY).
func NewRedirectServer(cfg RedirectConfig) (core.ProxyServer, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("redirect: Dialer is required")
	}

	log := defaultLogger()
	router := newGostRouter(cfg.Dialer, nil, nil, cfg.UDPTTL, log)
	bp := newBypass(cfg.Bypass, log)

	var services []gostservice.Service
	closeAll := func() {
		for _, s := range services {
			_ = s.Close()
		}
	}

	tcpLn := redtcplistener.NewListener(
		listener.AddrOption(cfg.Addr),
		listener.ServiceOption("redirect-tcp"),
		listener.RouterOption(router),
		listener.LoggerOption(log),
	)
	if err := tcpLn.Init(xmetadata.NewMetadata(map[string]any{
		"tproxy": cfg.TProxy,
	})); err != nil {
		return nil, err
	}

	tcpMeta := map[string]any{
		"tproxy": cfg.TProxy,
	}
	if cfg.Sniffing {
		tcpMeta["sniffing"] = true
		tcpMeta["sniffing.dialOriginalDst"] = true
		tcpMeta["sniffing.fallback"] = true
		if cfg.SniffTimeout > 0 {
			tcpMeta["sniffing.timeout"] = cfg.SniffTimeout
		}
	}
	tcpHandler := redtcp.NewHandler(
		handler.ServiceOption("redirect-tcp"),
		handler.RouterOption(router),
		handler.BypassOption(bp),
		handler.LoggerOption(log),
	)
	if err := tcpHandler.Init(xmetadata.NewMetadata(tcpMeta)); err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	services = append(services, xservice.NewService("redirect-tcp", tcpLn, tcpHandler, xservice.LoggerOption(log)))

	if cfg.EnableUDP {
		udpLn := redudplistener.NewListener(
			listener.AddrOption(cfg.Addr),
			listener.ServiceOption("redirect-udp"),
			listener.RouterOption(router),
			listener.LoggerOption(log),
		)
		udpLnMeta := map[string]any{
			"readBufferSize": maxUDPPacketSize,
		}
		if cfg.UDPTTL > 0 {
			udpLnMeta["ttl"] = cfg.UDPTTL
		}
		if err := udpLn.Init(xmetadata.NewMetadata(udpLnMeta)); err != nil {
			closeAll()
			return nil, err
		}

		udpHandler := redudp.NewHandler(
			handler.ServiceOption("redirect-udp"),
			handler.RouterOption(router),
			handler.BypassOption(bp),
			handler.LoggerOption(log),
		)
		udpMeta := map[string]any{}
		if cfg.Sniffing {
			udpMeta["sniffing"] = true
			if cfg.SniffTimeout > 0 {
				udpMeta["sniffing.timeout"] = cfg.SniffTimeout
			}
		}
		if err := udpHandler.Init(xmetadata.NewMetadata(udpMeta)); err != nil {
			_ = udpLn.Close()
			closeAll()
			return nil, err
		}
		services = append(services, xservice.NewService("redirect-udp", udpLn, udpHandler, xservice.LoggerOption(log)))
	}

	return &gostProxyServer{services: services}, nil
}

type netListenerAdapter struct {
	ln net.Listener
}

func (l *netListenerAdapter) Init(_ md.Metadata) error { return nil }
func (l *netListenerAdapter) Accept() (net.Conn, error) {
	return l.ln.Accept()
}
func (l *netListenerAdapter) Addr() net.Addr { return l.ln.Addr() }
func (l *netListenerAdapter) Close() error   { return l.ln.Close() }
