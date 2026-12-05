//go:build !linux

package api

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

func socketControlWithMark(mark int) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("SO_MARK (--mark=%d) is only supported on Linux", mark)
	}
}

func listenUDPForEndpointWithMark(_ context.Context, endpoint *net.UDPAddr, mark int) (*net.UDPConn, error) {
	if mark != 0 {
		return nil, fmt.Errorf("SO_MARK (--mark=%d) is only supported on Linux", mark)
	}
	if endpoint.IP.To4() == nil {
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero})
	}
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
}
