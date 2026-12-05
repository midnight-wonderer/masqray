package api

import (
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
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
