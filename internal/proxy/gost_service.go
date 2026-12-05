package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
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
	autohandler "github.com/go-gost/x/handler/auto"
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

// ProxyConfig configures a unified GOST-backed proxy server (auto/socks5/http).
type ProxyConfig struct {
	Addr        string
	Proto       string // "auto" (default), "socks5", or "http"
	Username    string
	Password    string
	Dialer      core.StreamDialer
	DNSResolver core.DNSResolver
	NetResolver *net.Resolver
	LocalDNS    bool
	TCPOnly     bool
	TCPTimeout  time.Duration
	UDPTimeout  time.Duration
	Bypass      []string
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

// Close closes all underlying GOST services so Start returns cleanly.
func (s *gostProxyServer) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	for _, svc := range s.services {
		if svc != nil {
			if err := svc.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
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

// NewProxyServer builds a GOST-backed proxy server (auto-detecting HTTP + SOCKS5 by default).
func NewProxyServer(cfg ProxyConfig) (core.ProxyServer, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("proxy: Dialer is required")
	}

	proto := cfg.Proto
	if proto == "" {
		proto = "auto"
	}

	log := defaultLogger()
	var dnsRes core.DNSResolver
	if cfg.LocalDNS {
		dnsRes = cfg.DNSResolver
	}
	bp := newBypass(cfg.Bypass, log)
	router := newGostRouter(cfg.Dialer, dnsRes, cfg.NetResolver, bp, cfg.UDPTimeout, log)
	auther := newSingleUserAuth(cfg.Username, cfg.Password)

	ln := tcplistener.NewListener(
		listener.AddrOption(cfg.Addr),
		listener.ServiceOption(proto),
		listener.RouterOption(router),
		listener.LoggerOption(log),
	)
	if err := ln.Init(xmetadata.NewMetadata(nil)); err != nil {
		return nil, err
	}

	hOpts := []handler.Option{
		handler.ServiceOption(proto),
		handler.RouterOption(router),
		handler.AutherOption(auther),
		handler.LoggerOption(log),
	}

	var h handler.Handler
	hMeta := map[string]any{
		"udp":            !cfg.TCPOnly,
		"udpBufferSize":  maxUDPPacketSize,
		"notls":          true,
		"authBasicRealm": "Proxy",
	}
	if cfg.TCPTimeout > 0 {
		hMeta["readTimeout"] = cfg.TCPTimeout
	}

	switch proto {
	case "auto":
		h = autohandler.NewHandler(hOpts...)
	case "socks5":
		h = socksv5.NewHandler(hOpts...)
	case "http":
		h = httphandler.NewHandler(hOpts...)
	default:
		_ = ln.Close()
		return nil, fmt.Errorf("proxy: unsupported protocol %q (expected auto, socks5, or http)", proto)
	}

	if err := h.Init(xmetadata.NewMetadata(hMeta)); err != nil {
		_ = ln.Close()
		return nil, err
	}

	svc := xservice.NewService(proto, ln, h, xservice.LoggerOption(log))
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
	localRouter := newGostRouter(cfg.Dialer, nil, nil, nil, 0, log)
	remoteRouter := newGostRouter(directHostDialer, nil, nil, nil, 0, log)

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
	bp := newBypass(cfg.Bypass, log)
	router := newGostRouter(cfg.Dialer, nil, nil, bp, cfg.UDPTTL, log)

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
	ln     net.Listener
	closed atomic.Bool
}

func (l *netListenerAdapter) Init(_ md.Metadata) error { return nil }
func (l *netListenerAdapter) Accept() (net.Conn, error) {
	c, err := l.ln.Accept()
	if err != nil && l.closed.Load() {
		return nil, listener.ErrClosed
	}
	return c, err
}
func (l *netListenerAdapter) Addr() net.Addr { return l.ln.Addr() }
func (l *netListenerAdapter) Close() error {
	l.closed.Store(true)
	return l.ln.Close()
}
