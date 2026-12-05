package connectip

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

type stubDatagramStream struct {
	sent [][]byte
	ch   chan struct{}
}

func (s *stubDatagramStream) Read(_ []byte) (int, error) {
	<-s.ch
	return 0, io.EOF
}
func (s *stubDatagramStream) Write(b []byte) (int, error) { return len(b), nil }
func (s *stubDatagramStream) Close() error {
	select {
	case <-s.ch:
	default:
		close(s.ch)
	}
	return nil
}
func (s *stubDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (s *stubDatagramStream) SendDatagram(b []byte) error {
	cp := make([]byte, len(b))
	copy(cp, b)
	s.sent = append(s.sent, cp)
	return nil
}
func (s *stubDatagramStream) CancelRead(quic.StreamErrorCode)  { _ = s.Close() }
func (s *stubDatagramStream) CancelWrite(quic.StreamErrorCode) { _ = s.Close() }
func (s *stubDatagramStream) SetWriteDeadline(time.Time) error { return nil }
func (s *stubDatagramStream) StreamID() quic.StreamID          { return 0 }
func (s *stubDatagramStream) QlogTrace() qlogwriter.Trace      { return nil }

func TestWritePacketBufferWithoutPeerRoutes(t *testing.T) {
	str := &stubDatagramStream{ch: make(chan struct{})}
	conn := newProxiedConn(str, nil)
	defer func() { _ = conn.Close() }()

	// Build a minimal IPv4 UDP packet (20B IPv4 header + 8B UDP header) to 9.9.9.9:53.
	const offset = 1
	pktLen := 28
	buf := make([]byte, offset+pktLen)
	pkt := buf[offset:]
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(pktLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{172, 16, 0, 2})
	copy(pkt[16:20], []byte{9, 9, 9, 9})
	binary.BigEndian.PutUint16(pkt[10:12], calculateIPv4Checksum(pkt[:20]))

	icmp, err := conn.WritePacketBuffer(buf, offset, pktLen)
	require.NoError(t, err)
	require.Nil(t, icmp)
	require.Len(t, str.sent, 1)
	require.Equal(t, byte(0), str.sent[0][0])
	require.Equal(t, byte(63), str.sent[0][offset+8])
}
