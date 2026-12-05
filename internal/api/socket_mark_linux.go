//go:build linux

package api

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func socketControlWithMark(mark int) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("setsockopt SO_MARK=%d: %w", mark, sockErr)
		}
		return nil
	}
}

func listenUDPForEndpointWithMark(ctx context.Context, endpoint *net.UDPAddr, mark int) (*net.UDPConn, error) {
	network := "udp4"
	laddr := "0.0.0.0:0"
	if endpoint.IP.To4() == nil {
		network = "udp6"
		laddr = "[::]:0"
	}
	lc := net.ListenConfig{
		Control: socketControlWithMark(mark),
	}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	return udpConn, nil
}
