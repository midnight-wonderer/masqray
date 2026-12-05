package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/midnight-wonderer/masqray/internal/api"
	"github.com/midnight-wonderer/masqray/core"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// NewL4Dialer adapts an L4Proxy (TCP-only HTTP/3 CONNECT) to core.StreamDialer.
func NewL4Dialer(p *api.L4Proxy) core.StreamDialer {
	return core.StreamDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
			return p.DialContext(ctx, address)
		default:
			return nil, fmt.Errorf("unsupported network %s", network)
		}
	})
}

// NetstackInboundListener adapts *netstack.Net to core.InboundListener.
type NetstackInboundListener struct {
	Net *netstack.Net
}

// ListenTCPAddrPort listens for incoming TCP connections inside the netstack tunnel.
func (l NetstackInboundListener) ListenTCPAddrPort(addr netip.AddrPort) (net.Listener, error) {
	return l.Net.ListenTCPAddrPort(addr)
}
