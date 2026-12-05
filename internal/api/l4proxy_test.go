package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func startTestHTTP3Server(t *testing.T, addr *net.UDPAddr, handler http.HandlerFunc) (*net.UDPAddr, func()) {
	t.Helper()

	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}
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

	udpConn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}

	srv := &http3.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
			NextProtos:   []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{},
	}
	go func() { _ = srv.Serve(udpConn) }()

	return udpConn.LocalAddr().(*net.UDPAddr), func() {
		_ = srv.Close()
		_ = udpConn.Close()
	}
}

func okConnectHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	_, _ = io.Copy(io.Discard, r.Body)
}

func TestL4ProxyReconnectsAfterStalledConnectTimeout(t *testing.T) {
	var connSeq atomic.Int32

	endpoint, stopSrv := startTestHTTP3Server(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if connSeq.Add(1) == 1 {
			// Simulate a stalled/blackholed CONNECT response on the first connection.
			<-r.Context().Done()
			return
		}
		okConnectHandler(w, r)
	})
	defer stopSrv()

	proxy, err := NewL4Proxy(L4ProxyConfig{
		TLSConfig:         &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:        &quic.Config{KeepAlivePeriod: 5 * time.Second},
		Endpoint:          endpoint,
		ConnectTimeout:    150 * time.Millisecond,
		ConnectRetryCount: 2,
	})
	if err != nil {
		t.Fatalf("NewL4Proxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	// Attempt 1 stalls (150ms) -> L4Proxy must evict stale p.client and reconnect -> Attempt 2 succeeds.
	conn, err := proxy.DialContext(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("expected DialContext to recover after stalled CONNECT timeout, got %v", err)
	}
	_ = conn.Close()

	if got := connSeq.Load(); got != 2 {
		t.Fatalf("CONNECT attempts = %d, want 2", got)
	}
}

func TestL4ProxyReconnectsAfterServerRestart(t *testing.T) {
	endpoint, stopFirst := startTestHTTP3Server(t, nil, okConnectHandler)

	proxy, err := NewL4Proxy(L4ProxyConfig{
		TLSConfig:         &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:        &quic.Config{KeepAlivePeriod: 5 * time.Second},
		Endpoint:          endpoint,
		ConnectTimeout:    500 * time.Millisecond,
		ConnectRetryCount: 2,
	})
	if err != nil {
		stopFirst()
		t.Fatalf("NewL4Proxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	conn1, err := proxy.DialContext(context.Background(), "example.com:443")
	if err != nil {
		stopFirst()
		t.Fatalf("initial DialContext: %v", err)
	}
	localBefore := conn1.LocalAddr().String()
	_ = conn1.Close()

	// Kill the server and restart a fresh server on the same endpoint address.
	stopFirst()
	_, stopSecond := startTestHTTP3Server(t, endpoint, okConnectHandler)
	defer stopSecond()

	conn2, err := proxy.DialContext(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("expected DialContext to reconnect after server restart, got %v", err)
	}
	localAfter := conn2.LocalAddr().String()
	_ = conn2.Close()

	if localBefore == localAfter {
		t.Fatalf("expected fresh UDP socket after reconnect, still saw %s", localAfter)
	}
}

func TestL4ProxyPreservesHealthyConnOnTargetRejectionAndCallerCancel(t *testing.T) {
	var rejectNext atomic.Bool
	endpoint, stopSrv := startTestHTTP3Server(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if rejectNext.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		okConnectHandler(w, r)
	})
	defer stopSrv()

	proxy, err := NewL4Proxy(L4ProxyConfig{
		TLSConfig:         &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:        &quic.Config{KeepAlivePeriod: 5 * time.Second},
		Endpoint:          endpoint,
		ConnectTimeout:    time.Second,
		ConnectRetryCount: 2,
	})
	if err != nil {
		t.Fatalf("NewL4Proxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	conn1, err := proxy.DialContext(context.Background(), "good.example:443")
	if err != nil {
		t.Fatalf("initial DialContext: %v", err)
	}
	local1 := conn1.LocalAddr().String()
	_ = conn1.Close()

	// Target 502 rejection must NOT evict the cached HTTP/3 client.
	rejectNext.Store(true)
	if _, err := proxy.DialContext(context.Background(), "bad.example:443"); err == nil {
		t.Fatal("expected error for 502 target rejection")
	}
	rejectNext.Store(false)

	// Caller-canceled dial must also leave the shared healthy client intact.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := proxy.DialContext(canceledCtx, "canceled.example:443"); err == nil {
		t.Fatal("expected error for canceled caller context")
	}

	conn2, err := proxy.DialContext(context.Background(), "good.example:443")
	if err != nil {
		t.Fatalf("DialContext after rejection/cancel: %v", err)
	}
	local2 := conn2.LocalAddr().String()
	_ = conn2.Close()

	if local1 != local2 {
		t.Fatalf("expected healthy HTTP/3 connection (%s) to be reused, got %s", local1, local2)
	}
}
