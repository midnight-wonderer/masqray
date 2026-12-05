package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
	"github.com/midnight-wonderer/masqray/internal/api"
)

func TestNewL4DialerRejectsUDP(t *testing.T) {
	dialer := NewL4Dialer(&api.L4Proxy{})
	_, err := dialer.DialContext(context.Background(), "udp", "1.1.1.1:53")
	if err == nil || !strings.Contains(err.Error(), "unsupported network") {
		t.Fatalf("expected unsupported network error, got %v", err)
	}
}

func TestSingleUserAuth(t *testing.T) {
	if a := newSingleUserAuth("", ""); a != nil {
		t.Fatalf("expected nil authenticator when credentials empty, got %v", a)
	}
	a := newSingleUserAuth("alice", "secret")
	if _, ok := a.Authenticate(context.Background(), "alice", "wrong"); ok {
		t.Fatal("expected wrong password to fail")
	}
	if id, ok := a.Authenticate(context.Background(), "alice", "secret"); !ok || id != "alice" {
		t.Fatalf("expected alice auth to succeed, got id=%q ok=%v", id, ok)
	}
}

func TestProxyAutoHTTPAndSOCKS5(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello from upstream"))
	}))
	defer upstream.Close()

	srv, err := NewProxyServer(ProxyConfig{
		Addr:     "127.0.0.1:0",
		Username: "alice",
		Password: "secret",
		Dialer: core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
		TCPOnly: true,
	})
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}

	gp := srv.(*gostProxyServer)
	defer func() { _ = gp.services[0].Close() }()
	go func() { _ = srv.Start() }()

	// 1. Unauthenticated HTTP request should fail with 407.
	unauthClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: gp.services[0].Addr().String()}),
		},
	}
	resp, err := unauthClient.Get(upstream.URL)
	if err != nil {
		t.Fatalf("unauthenticated Get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407, got %d", resp.StatusCode)
	}

	// 2. Authenticated HTTP request on the same port should succeed.
	proxyURL, _ := url.Parse("http://alice:secret@" + gp.services[0].Addr().String())
	authClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err = authClient.Get(upstream.URL)
	if err != nil {
		t.Fatalf("authenticated Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello from upstream" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 3. Authenticated SOCKS5 CONNECT on the exact same port should also succeed.
	c, err := net.DialTimeout("tcp", gp.services[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer func() { _ = c.Close() }()

	// Greeting: VER=5, NMETHODS=1, USERPASS=2.
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	var methodResp [2]byte
	if _, err := io.ReadFull(c, methodResp[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x02} {
		t.Fatalf("unexpected method reply: %v", methodResp)
	}

	// UserPass auth: VER=1, ULEN=5 "alice", PLEN=6 "secret".
	authReq := append([]byte{0x01, 0x05}, []byte("alice")...)
	authReq = append(authReq, 0x06)
	authReq = append(authReq, []byte("secret")...)
	_, _ = c.Write(authReq)
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil {
		t.Fatalf("read auth reply: %v", err)
	}
	if authResp != [2]byte{0x01, 0x00} {
		t.Fatalf("unexpected auth reply: %v", authResp)
	}

	u, _ := url.Parse(upstream.URL)
	ap := netip.MustParseAddrPort(u.Host)
	ip4 := ap.Addr().As4()
	req := []byte{
		0x05, 0x01, 0x00, 0x01,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(ap.Port() >> 8), byte(ap.Port()),
	}
	_, _ = c.Write(req)

	var connResp [10]byte
	if _, err := io.ReadFull(c, connResp[:]); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if connResp[1] != 0x00 {
		t.Fatalf("expected SOCKS5 success reply, got %d", connResp[1])
	}
}

func TestSplitTunnelBypassDialsDirect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct ok"))
	}))
	defer upstream.Close()

	var warpDialCount atomic.Int32
	srv, err := NewProxyServer(ProxyConfig{
		Addr:  "127.0.0.1:0",
		Proto: "http",
		Dialer: core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			warpDialCount.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
		Bypass: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	gp := srv.(*gostProxyServer)
	defer func() { _ = gp.services[0].Close() }()
	go func() { _ = srv.Start() }()

	proxyURL, _ := url.Parse("http://" + gp.services[0].Addr().String())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "direct ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := warpDialCount.Load(); got != 0 {
		t.Fatalf("expected bypassed request to dial direct without hitting WARP dialer, got warpDialCount=%d", got)
	}
}

func TestUDPPacketConnRelayAndTimeout(t *testing.T) {
	udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = udpLn.Close() }()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteTo(buf[:n], addr)
		}
	}()

	pc := newUDPPacketConn(core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}), nil, 2*time.Second)
	defer func() { _ = pc.Close() }()

	if _, err := pc.WriteTo([]byte("hello-udp"), udpLn.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "hello-udp" || from.String() != udpLn.LocalAddr().String() {
		t.Fatalf("got (%q, %v), want (%q, %v)", string(buf[:n]), from, "hello-udp", udpLn.LocalAddr())
	}
}

func TestPortForwarderValidation(t *testing.T) {
	if _, err := NewPortForwarder(PortForwardConfig{
		Local: []internal.PortMapping{{BindAddress: "127.0.0.1", LocalPort: 8080, RemoteIP: "1.1.1.1", RemotePort: 80}},
	}); err == nil {
		t.Fatal("expected error when Local mappings lack Dialer")
	}
	if _, err := NewPortForwarder(PortForwardConfig{
		Remote: []internal.PortMapping{{BindAddress: "100.96.0.2", LocalPort: 8080, RemoteIP: "127.0.0.1", RemotePort: 80}},
	}); err == nil {
		t.Fatal("expected error when Remote mappings lack Inbound listener")
	}
}

type stubInvalidStateListener struct {
	closed chan struct{}
}

func (l *stubInvalidStateListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, errors.New("accept tcp 100.96.0.3:22: endpoint is in invalid state")
}
func (l *stubInvalidStateListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
func (l *stubInvalidStateListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestNetListenerAdapterCloseReturnsListenerErrClosed(t *testing.T) {
	adapter := &netListenerAdapter{ln: &stubInvalidStateListener{closed: make(chan struct{})}}
	_ = adapter.Close()

	_, err := adapter.Accept()
	if !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
