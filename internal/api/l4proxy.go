package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	defaultL4ConnectTimeout    = 15 * time.Second
	defaultL4ConnectRetryCount = 2
)

// DNSResolver resolves a hostname for L4Proxy local DNS mode.
type DNSResolver interface {
	Resolve(ctx context.Context, name string) (net.IP, error)
}

// L4ProxyConfig configures a new L4Proxy.
type L4ProxyConfig struct {
	TLSConfig         *tls.Config
	QUICConfig        *quic.Config
	Endpoint          *net.UDPAddr
	DNSResolver       DNSResolver
	ResolveLocally    bool
	OnConnect         func(target string)
	OnDisconnect      func(target string)
	ConnectTimeout    time.Duration
	ConnectRetryCount int
	SocketMark        int
}

// L4Proxy opens one HTTP/3 CONNECT stream for each proxied TCP connection.
type L4Proxy struct {
	tlsConfig         *tls.Config
	quicConfig        *quic.Config
	endpoint          *net.UDPAddr
	dnsResolver       DNSResolver
	resolveLocally    bool
	onConnect         func(target string)
	onDisconnect      func(target string)
	connectTimeout    time.Duration
	connectRetryCount int
	socketMark        int
	connMu            sync.Mutex
	client            *l4HTTP3Client
	dialFn            func(context.Context, string) (*l4TCPConn, error)
}

type l4HTTP3Client struct {
	udpConn    *net.UDPConn
	transport  *quic.Transport
	quicConn   *quic.Conn
	clientConn *http3.ClientConn
}

// NewL4Proxy creates an L4 proxy dialer from a configuration struct.
func NewL4Proxy(cfg L4ProxyConfig) (*L4Proxy, error) {
	if cfg.TLSConfig == nil {
		return nil, fmt.Errorf("missing TLS config")
	}
	if cfg.Endpoint == nil {
		return nil, fmt.Errorf("missing HTTP/3 UDP endpoint")
	}
	if cfg.ResolveLocally && cfg.DNSResolver == nil {
		return nil, fmt.Errorf("missing DNS resolver")
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultL4ConnectTimeout
	}
	if cfg.ConnectRetryCount <= 0 {
		cfg.ConnectRetryCount = defaultL4ConnectRetryCount
	}

	proxy := &L4Proxy{
		tlsConfig:         cfg.TLSConfig,
		quicConfig:        cfg.QUICConfig,
		endpoint:          cfg.Endpoint,
		dnsResolver:       cfg.DNSResolver,
		resolveLocally:    cfg.ResolveLocally,
		onConnect:         cfg.OnConnect,
		onDisconnect:      cfg.OnDisconnect,
		connectTimeout:    cfg.ConnectTimeout,
		connectRetryCount: cfg.ConnectRetryCount,
		socketMark:        cfg.SocketMark,
	}
	return proxy, nil
}

// DialContext connects target over an L4 MASQUE HTTP/3 CONNECT stream.
func (p *L4Proxy) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if p == nil || p.tlsConfig == nil {
		return nil, fmt.Errorf("missing TLS config")
	}
	if p.endpoint == nil {
		return nil, fmt.Errorf("missing HTTP/3 UDP endpoint")
	}
	target, err := p.resolveTarget(ctx, target)
	if err != nil {
		return nil, err
	}

	timeout := p.connectTimeout
	if timeout <= 0 {
		timeout = defaultL4ConnectTimeout
	}
	attempts := p.connectRetryCount
	if attempts <= 0 {
		attempts = defaultL4ConnectRetryCount
	}

	var lastErr error
	for range attempts {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		var (
			conn *l4TCPConn
			err  error
		)
		if p.dialFn != nil {
			conn, err = p.dialFn(dialCtx, target)
		} else {
			conn, err = p.dialWithCaller(ctx, dialCtx, target)
		}
		cancel()
		if err == nil {
			if p.onConnect != nil {
				p.onConnect(target)
			}
			conn.onClose = func() {
				if p.onDisconnect != nil {
					p.onDisconnect(target)
				}
			}
			return conn, nil
		}
		lastErr = err
		var statusErr *l4ConnectStatusError
		if errors.As(err, &statusErr) {
			return nil, lastErr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (p *L4Proxy) resolveTarget(ctx context.Context, target string) (string, error) {
	if !p.resolveLocally {
		return target, nil
	}
	if p.dnsResolver == nil {
		return "", fmt.Errorf("missing DNS resolver")
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", target, err)
	}
	if net.ParseIP(host) != nil {
		return target, nil
	}
	ip, err := p.dnsResolver.Resolve(ctx, host)
	if err != nil {
		return "", fmt.Errorf("DNS resolution failed for %s: %w", host, err)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

type l4ConnectStatusError struct {
	statusCode int
}

func (e *l4ConnectStatusError) Error() string {
	return fmt.Sprintf("CONNECT rejected with status %d", e.statusCode)
}

func (p *L4Proxy) dial(ctx context.Context, target string) (*l4TCPConn, error) {
	return p.dialWithCaller(ctx, ctx, target)
}

func (p *L4Proxy) dialWithCaller(callerCtx, dialCtx context.Context, target string) (*l4TCPConn, error) {
	h3Client, err := p.getOrCreateClientConn(dialCtx)
	if err != nil {
		return nil, err
	}

	conn, err := dialL4Stream(dialCtx, h3Client, target)
	if err == nil {
		return conn, nil
	}
	if !shouldEvictL4Client(callerCtx, h3Client, err) {
		return nil, err
	}

	// Reconnect once if the cached HTTP/3 session died, timed out, or errored on CONNECT.
	p.closeClientConnIfCurrent(h3Client)
	h3Client, err = p.getOrCreateClientConn(dialCtx)
	if err != nil {
		return nil, err
	}
	conn, err = dialL4Stream(dialCtx, h3Client, target)
	if err != nil {
		if shouldEvictL4Client(callerCtx, h3Client, err) {
			p.closeClientConnIfCurrent(h3Client)
		}
		return nil, err
	}
	return conn, nil
}

func dialL4Stream(ctx context.Context, h3Client *l4HTTP3Client, target string) (*l4TCPConn, error) {
	stream, err := h3Client.clientConn.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	})
	defer stopCancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+target, nil)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	req.Host = target
	if err := stream.SendRequestHeader(req); err != nil {
		_ = stream.Close()
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		_ = stream.Close()
		return nil, &l4ConnectStatusError{statusCode: response.StatusCode}
	}
	_ = stream.SetDeadline(time.Time{})

	var localAddr net.Addr
	if h3Client.udpConn != nil {
		localAddr = h3Client.udpConn.LocalAddr()
	}
	return &l4TCPConn{stream: stream, local: localAddr, remote: l4Addr(target)}, nil
}

func shouldEvictL4Client(callerCtx context.Context, client *l4HTTP3Client, err error) bool {
	if err == nil {
		return false
	}
	if !client.isAlive() {
		return true
	}
	var statusErr *l4ConnectStatusError
	if errors.As(err, &statusErr) {
		return false
	}
	// Preserve shared sessions when only the local caller canceled; otherwise
	// (including dialCtx timeouts and stream/header errors) evict the stale client.
	return callerCtx == nil || callerCtx.Err() == nil
}

func (c *l4HTTP3Client) isAlive() bool {
	if c == nil {
		return false
	}
	if c.clientConn != nil && c.clientConn.Context().Err() != nil {
		return false
	}
	if c.quicConn != nil && c.quicConn.Context().Err() != nil {
		return false
	}
	return true
}

func (p *L4Proxy) getOrCreateClientConn(ctx context.Context) (*l4HTTP3Client, error) {
	p.connMu.Lock()
	if p.client != nil {
		client := p.client
		if client.isAlive() {
			p.connMu.Unlock()
			return client, nil
		}
		p.client = nil
		p.connMu.Unlock()
		_ = closeL4HTTP3(client)
	} else {
		p.connMu.Unlock()
	}

	udpConn, err := listenUDPForEndpointWithMark(ctx, p.endpoint, p.socketMark)
	if err != nil {
		return nil, err
	}
	// without ConnectionIDLength set, backend occasionally throws PROTOCOL_VIOLATION
	// and that closes our connection
	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
	quicConn, err := qtr.Dial(ctx, p.endpoint, p.tlsConfig, p.quicConfig)
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}

	newClient := &l4HTTP3Client{
		udpConn:    udpConn,
		transport:  qtr,
		quicConn:   quicConn,
		clientConn: (&http3.Transport{}).NewClientConn(quicConn),
	}

	p.connMu.Lock()
	if p.client != nil && p.client.isAlive() {
		current := p.client
		p.connMu.Unlock()
		_ = closeL4HTTP3(newClient)
		return current, nil
	}
	stale := p.client
	p.client = newClient
	p.connMu.Unlock()
	if stale != nil {
		_ = closeL4HTTP3(stale)
	}

	return newClient, nil
}

// Close closes the active HTTP/3 QUIC connection, transport, and UDP socket cleanly.
func (p *L4Proxy) Close() error {
	if p == nil {
		return nil
	}

	p.connMu.Lock()
	client := p.client
	p.client = nil
	p.connMu.Unlock()

	return closeL4HTTP3(client)
}

func (p *L4Proxy) closeClientConnIfCurrent(expected *l4HTTP3Client) {
	if expected == nil {
		return
	}

	p.connMu.Lock()
	if p.client != expected {
		p.connMu.Unlock()
		return
	}
	p.client = nil
	p.connMu.Unlock()

	_ = closeL4HTTP3(expected)
}

func closeL4HTTP3(client *l4HTTP3Client) error {
	if client == nil {
		return nil
	}
	var errs []error
	if client.quicConn != nil {
		if err := client.quicConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), ""); err != nil {
			errs = append(errs, err)
		}
	}
	if client.transport != nil {
		if err := client.transport.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if client.udpConn != nil {
		if err := client.udpConn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type l4TCPConn struct {
	stream  l4Stream
	local   net.Addr
	remote  net.Addr
	once    sync.Once
	onClose func()
}

type l4Stream interface {
	io.ReadWriteCloser
	CancelRead(quic.StreamErrorCode)
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

func (c *l4TCPConn) Read(b []byte) (int, error) {
	if c.stream == nil {
		return 0, net.ErrClosed
	}
	return c.stream.Read(b)
}

func (c *l4TCPConn) Write(b []byte) (int, error) {
	if c.stream == nil {
		return 0, net.ErrClosed
	}
	return c.stream.Write(b)
}

func (c *l4TCPConn) CloseWrite() error {
	if c.stream == nil {
		return nil
	}
	return c.stream.Close()
}
func (c *l4TCPConn) CloseRead() error {
	if c.stream == nil {
		return nil
	}
	c.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	return nil
}
func (c *l4TCPConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.CloseWrite()
		_ = c.CloseRead()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
func (c *l4TCPConn) LocalAddr() net.Addr {
	if c.local == nil {
		return l4Addr("l4")
	}
	return c.local
}
func (c *l4TCPConn) RemoteAddr() net.Addr { return c.remote }
func (c *l4TCPConn) SetDeadline(t time.Time) error {
	if c.stream == nil {
		return nil
	}
	return c.stream.SetDeadline(t)
}
func (c *l4TCPConn) SetReadDeadline(t time.Time) error {
	if c.stream == nil {
		return nil
	}
	return c.stream.SetReadDeadline(t)
}
func (c *l4TCPConn) SetWriteDeadline(t time.Time) error {
	if c.stream == nil {
		return nil
	}
	return c.stream.SetWriteDeadline(t)
}

type l4Addr string

func (a l4Addr) Network() string { return "masque-l4-tcp" }
func (a l4Addr) String() string  { return string(a) }

type closeWriter interface {
	CloseWrite() error
}

// RelayTCP copies bytes in both directions and preserves TCP half-close.
func RelayTCP(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go relay(a, b)
	go relay(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
