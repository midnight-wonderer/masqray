package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/midnight-wonderer/masqray/internal/api"
	"github.com/midnight-wonderer/masqray/core"
	"github.com/midnight-wonderer/masqray/internal"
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

func TestHTTPProxyAuthForwardAndBypass(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello from upstream"))
	}))
	defer upstream.Close()

	srv, err := NewHTTPProxyServer(HTTPProxyConfig{
		Addr:     "127.0.0.1:0",
		Username: "alice",
		Password: "secret",
		Dialer: core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
		Bypass: []string{"blocked.example"},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxyServer: %v", err)
	}

	gp := srv.(*gostProxyServer)
	defer func() { _ = gp.services[0].Close() }()
	go func() { _ = srv.Start() }()

	proxyURL, err := url.Parse("http://alice:secret@" + gp.services[0].Addr().String())
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	// Unauthenticated request should fail with 407.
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

	// Authenticated request should succeed through Dialer.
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

	// Bypassed domain should be rejected with 403.
	rawConn, err := net.Dial("tcp", gp.services[0].Addr().String())
	if err != nil {
		t.Fatalf("net.Dial proxy: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	creds := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	_, _ = io.WriteString(rawConn, "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nProxy-Authorization: Basic "+creds+"\r\n\r\n")
	statusLine, err := bufio.NewReader(rawConn).ReadString('\n')
	if err != nil {
		t.Fatalf("ReadString: %v", err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 for bypassed host, got %q", statusLine)
	}
}

func TestSOCKS5ConnectTCP(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	srv, err := NewSOCKS5Server(SOCKS5Config{
		Addr: "127.0.0.1:0",
		Dialer: core.StreamDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
		TCPOnly: true,
	})
	if err != nil {
		t.Fatalf("NewSOCKS5Server: %v", err)
	}
	gp := srv.(*gostProxyServer)
	defer func() { _ = gp.services[0].Close() }()
	go func() { _ = srv.Start() }()

	c, err := net.DialTimeout("tcp", gp.services[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer func() { _ = c.Close() }()

	// Greeting: VER=5, NMETHODS=1, NOAUTH=0.
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	var methodResp [2]byte
	if _, err := io.ReadFull(c, methodResp[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodResp != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected method reply: %v", methodResp)
	}

	ap := netip.MustParseAddrPort(echoLn.Addr().String())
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

	_, _ = c.Write([]byte("ping"))
	var out [4]byte
	if _, err := io.ReadFull(c, out[:]); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(out[:]) != "ping" {
		t.Fatalf("expected ping, got %q", string(out[:]))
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
	}), 2*time.Second)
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
