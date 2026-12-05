package proxy

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/core"
	"github.com/Diniboy1123/usque/internal"
)

func TestNewL4DialerRejectsUDP(t *testing.T) {
	dialer := NewL4Dialer(&api.L4Proxy{})
	_, err := dialer.DialContext(context.Background(), "udp", "1.1.1.1:53")
	if err == nil || !strings.Contains(err.Error(), "unsupported network") {
		t.Fatalf("expected unsupported network error, got %v", err)
	}
}

func TestAuthorityWithPort(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.com", "example.com:443", false},
		{"example.com:8443", "example.com:8443", false},
		{"[::1]", "[::1]:443", false},
		{"[::1]:8443", "[::1]:8443", false},
		{"", "", true},
	}
	for _, tc := range cases {
		got, err := authorityWithPort(tc.in, "443")
		if (err != nil) != tc.wantErr {
			t.Errorf("authorityWithPort(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("authorityWithPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHTTPProxyAuthAndForward(t *testing.T) {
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
	})
	if err != nil {
		t.Fatalf("NewHTTPProxyServer: %v", err)
	}
	handler := srv.handler()

	// Unauthenticated request should be rejected with 407.
	req := httptest.NewRequest(http.MethodGet, upstream.URL, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407, got %d", rec.Code)
	}

	// Authenticated request should be forwarded through Dialer.
	req = httptest.NewRequest(http.MethodGet, upstream.URL, nil)
	creds := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	req.Header.Set("Proxy-Authorization", "Basic "+creds)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	if string(body) != "hello from upstream" {
		t.Fatalf("unexpected body %q", string(body))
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
