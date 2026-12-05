package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/core"
	"github.com/Diniboy1123/usque/internal"
)

// HTTPProxyConfig configures an HTTPProxyServer.
type HTTPProxyConfig struct {
	Addr     string
	Username string
	Password string
	Dialer   core.StreamDialer
	// Resolver optionally resolves hostnames before dialing. If nil, address is passed directly to Dialer.
	Resolver *net.Resolver
}

// HTTPProxyServer serves HTTP forward and CONNECT proxy requests over a core.StreamDialer.
type HTTPProxyServer struct {
	cfg        HTTPProxyConfig
	authHeader string
}

// NewHTTPProxyServer creates a validated HTTPProxyServer.
func NewHTTPProxyServer(cfg HTTPProxyConfig) (*HTTPProxyServer, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("http proxy: Dialer is required")
	}
	var authHeader string
	if cfg.Username != "" && cfg.Password != "" {
		authHeader = "Basic " + internal.LoginToBase64(cfg.Username, cfg.Password)
	}
	return &HTTPProxyServer{
		cfg:        cfg,
		authHeader: authHeader,
	}, nil
}

// Start runs the HTTP proxy server until it returns an error.
func (s *HTTPProxyServer) Start() error {
	server := &http.Server{
		Addr:    s.cfg.Addr,
		Handler: s.handler(),
	}
	return server.ListenAndServe()
}

func (s *HTTPProxyServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authHeader != "" && r.Header.Get("Proxy-Authorization") != s.authHeader {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Proxy"`)
			http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			s.handleConnect(w, r)
			return
		}
		s.handleForward(w, r)
	})
}

func (s *HTTPProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	target, err := authorityWithPort(r.Host, "443")
	if err != nil {
		http.Error(w, "Invalid host", http.StatusBadRequest)
		return
	}

	destConn, err := s.dialResolved(r.Context(), "tcp", target)
	if err != nil {
		log.Printf("http proxy: connect %s failed: %v", target, err)
		http.Error(w, "Unable to connect to destination", http.StatusServiceUnavailable)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		_ = destConn.Close()
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = destConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = destConn.Close()
		return
	}

	api.RelayTCP(clientConn, destConn)
}

func (s *HTTPProxyServer) handleForward(w http.ResponseWriter, r *http.Request) {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialResolved(ctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()

	req := r.Clone(r.Context())
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.Header = r.Header.Clone()
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")

	resp, err := transport.RoundTrip(req)
	if err != nil {
		log.Printf("http proxy: request to %s failed: %v", req.URL, err)
		http.Error(w, "Failed to reach destination", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *HTTPProxyServer) dialResolved(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.cfg.Resolver == nil {
		return s.cfg.Dialer.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}
	if net.ParseIP(host) == nil {
		ips, err := s.cfg.Resolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("DNS resolution failed for %s: %w", host, err)
		}
		addr = net.JoinHostPort(ips[0].String(), port)
	}
	return s.cfg.Dialer.DialContext(ctx, network, addr)
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func authorityWithPort(authority, defaultPort string) (string, error) {
	if authority == "" {
		return "", fmt.Errorf("empty authority")
	}
	if strings.HasPrefix(authority, "[") || strings.Count(authority, ":") == 1 {
		host, port, err := net.SplitHostPort(authority)
		if err == nil {
			return net.JoinHostPort(host, port), nil
		}
	}
	host := authority
	if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = strings.TrimPrefix(strings.TrimSuffix(authority, "]"), "[")
	}
	return net.JoinHostPort(host, defaultPort), nil
}
