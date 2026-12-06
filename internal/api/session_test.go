package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestTunnelSessionCloseLIFOAndIdempotent(t *testing.T) {
	var calls []string
	var count atomic.Int32
	errFirst := errors.New("first closer failed")
	errThird := errors.New("third closer failed")

	var s TunnelSession
	s.deferClose(nil)
	s.deferClose(func() error {
		count.Add(1)
		calls = append(calls, "udpConn")
		return errFirst
	})
	s.deferClose(func() error {
		count.Add(1)
		calls = append(calls, "quicTransport")
		return nil
	})
	s.deferClose(func() error {
		count.Add(1)
		calls = append(calls, "quicConn")
		return errThird
	})

	err1 := s.Close()
	if !errors.Is(err1, errFirst) || !errors.Is(err1, errThird) {
		t.Fatalf("expected joined errors, got %v", err1)
	}

	wantOrder := []string{"quicConn", "quicTransport", "udpConn"}
	if !reflect.DeepEqual(calls, wantOrder) {
		t.Fatalf("close order = %v, want %v", calls, wantOrder)
	}

	// Subsequent and concurrent Close calls must be no-ops and return the cached error.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := s.Close(); !errors.Is(got, errFirst) || !errors.Is(got, errThird) {
				t.Errorf("concurrent Close returned %v, want joined errors", got)
			}
		}()
	}
	wg.Wait()

	if got := count.Load(); got != 3 {
		t.Fatalf("closer invocation count = %d, want 3", got)
	}
}

func TestTunnelSessionCloseNil(t *testing.T) {
	var s *TunnelSession
	if err := s.Close(); err != nil {
		t.Fatalf("nil session Close returned error: %v", err)
	}
}

func TestL4ProxyCloseIdempotent(t *testing.T) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}

	p := &L4Proxy{
		client: &l4HTTP3Client{
			udpConn: udpConn,
		},
	}

	if err := p.Close(); err != nil {
		t.Fatalf("first L4Proxy.Close failed: %v", err)
	}
	if p.client != nil {
		t.Fatal("expected p.client to be cleared after Close")
	}
	// Second Close must be a safe no-op.
	if err := p.Close(); err != nil {
		t.Fatalf("second L4Proxy.Close failed: %v", err)
	}
	// Nil L4Proxy must also be safe to close.
	var nilProxy *L4Proxy
	if err := nilProxy.Close(); err != nil {
		t.Fatalf("nil L4Proxy.Close failed: %v", err)
	}
}

func startTestConnectIPServer(t *testing.T) (*net.UDPAddr, <-chan *connectip.Conn, func()) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}, &x509.Certificate{}, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   []string{http3.NextProtoH3},
	}

	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	srvConnCh := make(chan *connectip.Conn, 4)
	mux := http.NewServeMux()
	tpl := uritemplate.MustNew("https://cloudflareaccess.com")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Proto == "cf-connect-ip" {
			r.Proto = "connect-ip"
		}
		req, err := connectip.ParseProxyRequest(r, tpl)
		if err != nil {
			t.Errorf("ParseProxyRequest: %v", err)
			return
		}
		c, err := (&connectip.Proxy{}).Proxy(w, req)
		if err != nil {
			t.Errorf("Proxy: %v", err)
			return
		}
		srvConnCh <- c
	})
	h3Srv := http3.Server{
		Handler:         mux,
		TLSConfig:       srvTLS,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		EnableDatagrams: true,
	}
	go func() { _ = h3Srv.Serve(udpLn) }()

	return udpLn.LocalAddr().(*net.UDPAddr), srvConnCh, func() {
		_ = h3Srv.Close()
		_ = udpLn.Close()
	}
}

func TestConnectTunnelShutdownDoesNotExceedPumpGrace(t *testing.T) {
	endpoint, srvConnCh, stopSrv := startTestConnectIPServer(t)
	defer stopSrv()

	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}

	tunDev, tunNet, err := netstack.CreateNetTUN(
		[]netip.Addr{
			netip.MustParseAddr("100.96.0.3"),
			netip.MustParseAddr("2606:4700:cf1:1000::3"),
		},
		[]netip.Addr{netip.MustParseAddr("9.9.9.9")},
		1280,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate portfw -R listener on tunNet
	ln, err := tunNet.ListenTCPAddrPort(netip.MustParseAddrPort("100.96.0.3:22"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		MaintainTunnel(ctx, MaintainTunnelConfig{
			TLSConfig:         clientTLS,
			KeepalivePeriod:   30 * time.Second,
			InitialPacketSize: 0,
			Endpoint:          endpoint,
			Device:            NewNetstackAdapter(tunDev),
			MTU:               1280,
			ReconnectDelay:    time.Second,
			AlwaysReconnect:   true,
		})
	}()

	// Wait for tunnel to connect
	select {
	case <-srvConnCh:
	case <-time.After(3 * time.Second):
		cancel()
		_ = tunDev.Close()
		t.Fatal("timed out waiting for MaintainTunnel to connect")
	}

	// Trigger full-MTU (1280B) IPv6 packets (hitting DatagramTooLargeError -> icmpCh)
	// alongside outbound dial activity while closing.
	go func() {
		uc, err := tunNet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("[2606:4700:4700::1111]:443"))
		if err == nil {
			defer uc.Close()
			_, _ = uc.Write(make([]byte, 1232))
			_, _ = uc.Write(make([]byte, 1232))
		}
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: tunNet.DialContext}}
		_, _ = c.Get("https://cloudflareok.com/test")
	}()
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	cancel()
	time.Sleep(20 * time.Millisecond)
	_ = tunDev.Close()
	select {
	case <-tunnelDone:
	case <-time.After(3 * time.Second):
		t.Fatal("MaintainTunnel did not exit within 3s")
	}
	elapsed := time.Since(start)
	t.Logf("Shutdown completed in %v", elapsed)
	if elapsed > time.Second {
		t.Fatalf("shutdown took too long: %v", elapsed)
	}
}

func TestMaintainTunnelReconnectDoesNotLeakReaderOrHitPumpGrace(t *testing.T) {
	endpoint, srvConnCh, stopSrv := startTestConnectIPServer(t)
	defer stopSrv()

	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}

	tunDev, tunNet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("100.96.0.3")},
		[]netip.Addr{netip.MustParseAddr("9.9.9.9")},
		1280,
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sessionCtxCh := make(chan context.Context, 4)
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		MaintainTunnel(ctx, MaintainTunnelConfig{
			TLSConfig:         clientTLS,
			KeepalivePeriod:   30 * time.Second,
			InitialPacketSize: 1350,
			Endpoint:          endpoint,
			Device:            NewNetstackAdapter(tunDev),
			MTU:               1280,
			ReconnectDelay:    20 * time.Millisecond,
			AlwaysReconnect:   true,
			OnSessionReady: func(sessionCtx context.Context) {
				sessionCtxCh <- sessionCtx
			},
		})
	}()
	defer func() {
		cancel()
		_ = tunDev.Close()
		<-tunnelDone
	}()

	srv1 := <-srvConnCh
	sCtx1 := <-sessionCtxCh

	// Close server-side stream while TUN is completely idle; persistent reader
	// must avoid the 2s pump grace and cancel session 1's context.
	reconnectStart := time.Now()
	_ = srv1.Close()

	select {
	case <-sCtx1.Done():
	case <-time.After(time.Second):
		t.Fatal("session 1 OnSessionReady context was not canceled on disconnect")
	}

	var srv2 *connectip.Conn
	select {
	case srv2 = <-srvConnCh:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("reconnect took >=1.5s (%v), expected <1.5s without 2s pump grace", time.Since(reconnectStart))
	}
	<-sessionCtxCh

	// Outbound packet on tunNet must arrive on srv2 immediately rather than being
	// swallowed by a stale Cycle 1 reader.
	uc, err := tunNet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("1.1.1.1:53"))
	if err != nil {
		t.Fatalf("DialUDPAddrPort: %v", err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("ping")); err != nil {
		t.Fatalf("uc.Write: %v", err)
	}

	pktCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		pkt, err := srv2.ReadPacketZeroCopy(true)
		if err != nil {
			errCh <- err
			return
		}
		pktCh <- pkt
	}()

	select {
	case pkt := <-pktCh:
		if len(pkt) == 0 {
			t.Fatal("expected non-empty forwarded packet on reconnected session")
		}
	case err := <-errCh:
		t.Fatalf("srv2.ReadPacketZeroCopy failed: %v", err)
	case <-time.After(time.Second):
		t.Fatal("outbound packet after reconnect was not forwarded to srv2")
	}
}
