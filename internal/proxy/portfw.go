package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"

	"github.com/Diniboy1123/usque/core"
	"github.com/Diniboy1123/usque/internal"
)

// PortForwardConfig configures local (-L) and remote (-R) TCP port forwarding.
type PortForwardConfig struct {
	Local   []internal.PortMapping
	Remote  []internal.PortMapping
	Dialer  core.StreamDialer
	Inbound core.InboundListener
}

// PortForwarder runs local and remote port forwarding loops.
type PortForwarder struct {
	cfg PortForwardConfig
}

// NewPortForwarder creates a validated PortForwarder.
func NewPortForwarder(cfg PortForwardConfig) (*PortForwarder, error) {
	if len(cfg.Local) > 0 && cfg.Dialer == nil {
		return nil, errors.New("portfw: Dialer is required for local forwarding")
	}
	if len(cfg.Remote) > 0 && cfg.Inbound == nil {
		return nil, errors.New("portfw: Inbound listener is required for remote forwarding")
	}
	return &PortForwarder{cfg: cfg}, nil
}

// Start launches all configured forwarding listeners in background goroutines.
func (p *PortForwarder) Start() error {
	for _, pm := range p.cfg.Local {
		go func(pm internal.PortMapping) {
			if err := p.forwardPort(pm, false); err != nil {
				log.Printf("Error in local forwarding %d: %v", pm.LocalPort, err)
			}
		}(pm)
	}
	for _, pm := range p.cfg.Remote {
		go func(pm internal.PortMapping) {
			if err := p.forwardPort(pm, true); err != nil {
				log.Printf("Error in remote forwarding %d: %v", pm.LocalPort, err)
			}
		}(pm)
	}
	return nil
}

func (p *PortForwarder) forwardPort(pm internal.PortMapping, isRemote bool) error {
	listenAddr := net.JoinHostPort(pm.BindAddress, strconv.Itoa(pm.LocalPort))
	var listener net.Listener
	var err error

	if isRemote {
		addrPort, err := netip.ParseAddrPort(listenAddr)
		if err != nil {
			return fmt.Errorf("invalid local address: %w", err)
		}
		listener, err = p.cfg.Inbound.ListenTCPAddrPort(addrPort)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", addrPort, err)
		}
		log.Printf("Remote forwarding: Listening on MASQUE network %s, forwarding to local %s:%d", addrPort, pm.RemoteIP, pm.RemotePort)
	} else {
		listener, err = net.Listen("tcp", listenAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
		}
		log.Printf("Local forwarding: Listening on %s, forwarding to remote %s:%d", listenAddr, pm.RemoteIP, pm.RemotePort)
	}
	defer func() { _ = listener.Close() }()

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Accept error on %s: %v", listenAddr, err)
			continue
		}
		go p.handleConnection(conn, pm, isRemote)
	}
}

func (p *PortForwarder) handleConnection(localConn net.Conn, pm internal.PortMapping, isRemote bool) {
	defer func() { _ = localConn.Close() }()

	remoteAddr := net.JoinHostPort(pm.RemoteIP, strconv.Itoa(pm.RemotePort))
	if _, err := netip.ParseAddrPort(remoteAddr); err != nil {
		log.Printf("Invalid remote address: %v", err)
		return
	}

	var remoteConn net.Conn
	var err error
	if isRemote {
		remoteConn, err = net.Dial("tcp", remoteAddr)
	} else {
		remoteConn, err = p.cfg.Dialer.DialContext(context.Background(), "tcp", remoteAddr)
	}
	if err != nil {
		log.Printf("Failed to connect to remote %s: %v", remoteAddr, err)
		return
	}
	defer func() { _ = remoteConn.Close() }()

	go func() { _, _ = io.Copy(remoteConn, localConn) }()
	_, _ = io.Copy(localConn, remoteConn)
}
