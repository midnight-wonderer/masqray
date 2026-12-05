package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/midnight-wonderer/masqray/core"
	"github.com/go-gost/core/auth"
	"github.com/go-gost/core/bypass"
	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/resolver"
	xchain "github.com/go-gost/x/chain"
	xlogger "github.com/go-gost/x/logger"
)

const (
	maxConcurrentUDPRelays = 256
	udpRelayQueueSize      = 256
	maxUDPPacketSize       = 65507
)

var udpReadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPPacketSize)
		return &b
	},
}

var directHostDialer core.StreamDialer = core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
})

func newGostRouter(dialer core.StreamDialer, dnsResolver core.DNSResolver, netResolver *net.Resolver, bp bypass.Bypass, udpTimeout time.Duration, log logger.Logger) chain.Router {
	if log == nil {
		log = xlogger.Nop()
	}
	opts := []chain.RouterOption{
		chain.ChainRouterOption(&streamChainer{
			dialer:     dialer,
			bypass:     bp,
			udpTimeout: udpTimeout,
		}),
		chain.LoggerRouterOption(log),
	}
	if dnsResolver != nil {
		opts = append(opts, chain.ResolverRouterOption(&dnsResolverAdapter{r: dnsResolver}))
	} else if netResolver != nil {
		opts = append(opts, chain.ResolverRouterOption(&netResolverAdapter{r: netResolver}))
	}
	return xchain.NewRouter(opts...)
}

type streamChainer struct {
	dialer     core.StreamDialer
	bypass     bypass.Bypass
	udpTimeout time.Duration
}

func (c *streamChainer) Route(ctx context.Context, network, address string, opts ...chain.RouteOption) chain.Route {
	var routeOpts chain.RouteOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&routeOpts)
		}
	}
	if c.shouldBypass(ctx, network, address, routeOpts.Host) {
		return &streamRoute{
			dialer:     directHostDialer,
			udpTimeout: c.udpTimeout,
		}
	}
	return &streamRoute{
		dialer:     c.dialer,
		bypass:     c.bypass,
		udpTimeout: c.udpTimeout,
	}
}

func (c *streamChainer) shouldBypass(ctx context.Context, network, address, host string) bool {
	if c.bypass == nil {
		return false
	}
	if address != "" && c.bypass.Contains(ctx, network, address) {
		return true
	}
	if host != "" && host != address && c.bypass.Contains(ctx, network, host) {
		return true
	}
	return false
}

type streamRoute struct {
	dialer     core.StreamDialer
	bypass     bypass.Bypass
	udpTimeout time.Duration
}

func (r *streamRoute) Dial(ctx context.Context, network, address string, _ ...chain.DialOption) (net.Conn, error) {
	if address == "" && isUDPNetwork(network) {
		return newUDPPacketConn(r.dialer, r.bypass, r.udpTimeout), nil
	}
	return r.dialer.DialContext(ctx, network, address)
}

func (r *streamRoute) Bind(_ context.Context, _, _ string, _ ...chain.BindOption) (net.Listener, error) {
	return nil, errors.New("proxy: bind is not supported")
}

func (r *streamRoute) Nodes() []*chain.Node {
	return nil
}

func isUDPNetwork(network string) bool {
	return network == "udp" || network == "udp4" || network == "udp6"
}

type dnsResolverAdapter struct {
	r core.DNSResolver
}

func (a *dnsResolverAdapter) Resolve(ctx context.Context, _ string, host string, _ ...resolver.Option) ([]net.IP, error) {
	ip, err := a.r.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return []net.IP{ip}, nil
}

type netResolverAdapter struct {
	r *net.Resolver
}

func (a *netResolverAdapter) Resolve(ctx context.Context, network, host string, _ ...resolver.Option) ([]net.IP, error) {
	if network == "" {
		network = "ip"
	}
	return a.r.LookupIP(ctx, network, host)
}

type singleUserAuth struct {
	username string
	password string
}

func newSingleUserAuth(username, password string) auth.Authenticator {
	if username == "" || password == "" {
		return nil
	}
	return &singleUserAuth{username: username, password: password}
}

func (a *singleUserAuth) Authenticate(_ context.Context, user, password string, _ ...auth.Option) (string, bool) {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(password), []byte(a.password)) == 1
	if userOK && passOK {
		return user, true
	}
	return "", false
}

type staticHop struct {
	node *chain.Node
}

func (h staticHop) Select(_ context.Context, _ ...hop.SelectOption) *chain.Node {
	return h.node
}

type udpPacket struct {
	data []byte
	addr net.Addr
}

// udpPacketConn multiplexes an unconnected net.PacketConn (used by GOST SOCKS5
// UDP ASSOCIATE) over per-destination core.StreamDialer UDP connections, with
// bounded concurrency, pooled read buffers, and per-flow idle timeouts.
type udpPacketConn struct {
	dialer     core.StreamDialer
	bypass     bypass.Bypass
	udpTimeout time.Duration

	mu        sync.Mutex
	flows     map[string]net.Conn
	closed    bool
	closeOnce sync.Once
	closeCh   chan struct{}

	recvCh chan udpPacket

	deadlineMu   sync.Mutex
	readDeadline time.Time
}

func newUDPPacketConn(dialer core.StreamDialer, bp bypass.Bypass, udpTimeout time.Duration) *udpPacketConn {
	return &udpPacketConn{
		dialer:     dialer,
		bypass:     bp,
		udpTimeout: udpTimeout,
		flows:      make(map[string]net.Conn),
		closeCh:    make(chan struct{}),
		recvCh:     make(chan udpPacket, udpRelayQueueSize),
	}
}

func (c *udpPacketConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *udpPacketConn) Write(b []byte) (int, error) {
	return 0, errors.New("udpPacketConn: Write without destination address is unsupported")
}

func (c *udpPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.deadlineMu.Lock()
	dl := c.readDeadline
	c.deadlineMu.Unlock()

	var timerCh <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, context.DeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timerCh = t.C
	}

	select {
	case <-c.closeCh:
		return 0, nil, net.ErrClosed
	case <-timerCh:
		return 0, nil, context.DeadlineExceeded
	case pkt := <-c.recvCh:
		n := copy(b, pkt.data)
		return n, pkt.addr, nil
	}
}

func (c *udpPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("udpPacketConn: nil destination address")
	}
	target := addr.String()

	rc, err := c.getOrDialFlow(target, addr)
	if err != nil {
		return 0, err
	}
	return rc.Write(b)
}

func (c *udpPacketConn) getOrDialFlow(target string, addr net.Addr) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if rc, ok := c.flows[target]; ok {
		c.mu.Unlock()
		return rc, nil
	}
	if len(c.flows) >= maxConcurrentUDPRelays {
		c.mu.Unlock()
		return nil, fmt.Errorf("too many active UDP relay flows (%d)", maxConcurrentUDPRelays)
	}
	c.mu.Unlock()

	dialer := c.dialer
	if c.bypass != nil && c.bypass.Contains(context.Background(), "udp", target) {
		dialer = directHostDialer
	}
	rc, err := dialer.DialContext(context.Background(), "udp", target)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = rc.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.flows[target]; ok {
		c.mu.Unlock()
		_ = rc.Close()
		return existing, nil
	}
	if len(c.flows) >= maxConcurrentUDPRelays {
		c.mu.Unlock()
		_ = rc.Close()
		return nil, fmt.Errorf("too many active UDP relay flows (%d)", maxConcurrentUDPRelays)
	}
	c.flows[target] = rc
	c.mu.Unlock()

	go c.pumpFlow(target, addr, rc)
	return rc, nil
}

func (c *udpPacketConn) pumpFlow(target string, addr net.Addr, rc net.Conn) {
	defer func() {
		_ = rc.Close()
		c.mu.Lock()
		if cur, ok := c.flows[target]; ok && cur == rc {
			delete(c.flows, target)
		}
		c.mu.Unlock()
	}()

	bp := udpReadBufPool.Get().(*[]byte)
	buf := *bp
	defer udpReadBufPool.Put(bp)

	for {
		if c.udpTimeout > 0 {
			if err := rc.SetReadDeadline(time.Now().Add(c.udpTimeout)); err != nil {
				return
			}
		}
		n, err := rc.Read(buf)
		if err != nil {
			return
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])

		select {
		case c.recvCh <- udpPacket{data: payload, addr: addr}:
		case <-c.closeCh:
			return
		default:
			// Drop datagram if consumer queue is full to keep memory bounded.
		}
	}
}

func (c *udpPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.mu.Lock()
		c.closed = true
		for k, rc := range c.flows {
			_ = rc.Close()
			delete(c.flows, k)
		}
		c.mu.Unlock()
	})
	return nil
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *udpPacketConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(_ time.Time) error {
	return nil
}
