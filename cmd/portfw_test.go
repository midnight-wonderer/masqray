package cmd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestWarmupTunnelRetriesAndSucceeds(t *testing.T) {
	var attempts atomic.Int32
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Status:     "503 Service Unavailable",
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Status:     "204 No Content",
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	}

	if err := warmupTunnelWithTimeout(context.Background(), client, time.Second, 5*time.Millisecond); err != nil {
		t.Fatalf("expected warmup success after retry, got %v", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

func TestWarmupTunnelBoundedTimeout(t *testing.T) {
	sentinel := errors.New("dial failed")
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, sentinel
		}),
	}

	err := warmupTunnelWithTimeout(context.Background(), client, 40*time.Millisecond, 10*time.Millisecond)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected wrapped sentinel error, got %v", err)
	}
}

func TestWarmupTunnelCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, r.Context().Err()
		}),
	}

	err := warmupTunnelWithTimeout(ctx, client, time.Second, 10*time.Millisecond)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestRunPortfwSessionKeepalive(t *testing.T) {
	var hits atomic.Int32
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits.Add(1)
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Status:     "204 No Content",
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	}

	sessionCtx, cancel := context.WithCancel(context.Background())
	var warmed atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPortfwSessionKeepalive(sessionCtx, client, 15*time.Millisecond, func() {
			warmed.Store(true)
		})
	}()

	deadline := time.Now().Add(time.Second)
	for hits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if !warmed.Load() {
		t.Fatal("expected onWarmup to run")
	}
	if got := hits.Load(); got < 3 {
		t.Fatalf("expected initial warmup + periodic keepalives (>=3 hits), got %d", got)
	}
}
