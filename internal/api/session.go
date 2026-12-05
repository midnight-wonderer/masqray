package api

import (
	"errors"
	"net/http"
	"sync"

	connectip "github.com/quic-go/connect-ip-go"
)

// TunnelSession owns an established MASQUE CONNECT-IP tunnel and all underlying
// transport resources created for it, releasing them once in LIFO order on Close.
type TunnelSession struct {
	IPConn   *connectip.Conn
	Response *http.Response

	closeOnce sync.Once
	closeErr  error
	closers   []func() error
}

// deferClose registers a cleanup hook to execute on Close in reverse registration (LIFO) order.
// Must only be called during session construction before handing the session to callers.
func (s *TunnelSession) deferClose(fn func() error) {
	if fn != nil {
		s.closers = append(s.closers, fn)
	}
}

// Close tears down the session and all underlying transport resources once in
// reverse creation order (LIFO). It is safe to call on a nil receiver or
// concurrently from multiple goroutines.
func (s *TunnelSession) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		var errs []error
		for i := len(s.closers) - 1; i >= 0; i-- {
			if err := s.closers[i](); err != nil {
				errs = append(errs, err)
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}
