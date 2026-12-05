package core

import (
	"context"
	"net"
	"net/netip"
)

// StreamDialer dials outbound network connections (TCP or UDP) through a tunnel or host stack.
type StreamDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// StreamDialerFunc adapts a dial function to StreamDialer.
type StreamDialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialContext delegates to the underlying function.
func (f StreamDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// InboundListener accepts incoming TCP connections from inside a virtual tunnel (e.g. remote port forwarding).
type InboundListener interface {
	ListenTCPAddrPort(addr netip.AddrPort) (net.Listener, error)
}

// DNSResolver resolves hostnames to IP addresses.
type DNSResolver interface {
	Resolve(ctx context.Context, name string) (net.IP, error)
}

// ProxyServer represents a runnable local proxy or forwarding frontend (SOCKS5, HTTP, portfw, redirect).
// Both built-in implementations and future integrations (such as go-gost/x) sit behind this interface.
type ProxyServer interface {
	Start() error
}
