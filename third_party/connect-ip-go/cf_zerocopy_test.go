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
	sent    [][]byte
	sendErr error
	ch      chan struct{}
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
	if s.sendErr != nil {
		return s.sendErr
	}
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

func TestWritePacketBufferDatagramTooLarge(t *testing.T) {
	str := &stubDatagramStream{
		ch:      make(chan struct{}),
		sendErr: &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1241},
	}
	conn := newProxiedConn(str, nil)
	defer func() { _ = conn.Close() }()

	// IPv4 1280-byte packet: ICMP Fragmentation Needed should advertise actual MTU (1240).
	const offset = 1
	const pktLen = 1280
	buf := make([]byte, offset+pktLen)
	pkt := buf[offset:]
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], pktLen)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], []byte{100, 96, 0, 3})
	copy(pkt[16:20], []byte{9, 9, 9, 9})
	binary.BigEndian.PutUint16(pkt[10:12], calculateIPv4Checksum(pkt[:20]))

	icmpPkt, err := conn.WritePacketBuffer(buf, offset, pktLen)
	require.NoError(t, err)
	require.NotEmpty(t, icmpPkt)
	// Next-hop MTU sits at IPv4 payload bytes 6..7 (offset 20+6=26).
	require.Equal(t, uint16(1240), binary.BigEndian.Uint16(icmpPkt[26:28]))

	// IPv6 1280-byte packet: ICMPv6 Packet Too Big keeps RFC 8200 floor (1280).
	buf6 := make([]byte, offset+pktLen)
	pkt6 := buf6[offset:]
	pkt6[0] = 0x60
	binary.BigEndian.PutUint16(pkt6[4:6], pktLen-40)
	pkt6[6] = 17
	pkt6[7] = 64
	pkt6[8], pkt6[23] = 0x26, 0x03
	pkt6[24], pkt6[39] = 0x26, 0x01

	icmp6Pkt, err := conn.WritePacketBuffer(buf6, offset, pktLen)
	require.NoError(t, err)
	require.NotEmpty(t, icmp6Pkt)
	// ICMPv6 Packet Too Big MTU sits at IPv6 payload bytes 4..7 (offset 40+4=44).
	require.Equal(t, uint32(1280), binary.BigEndian.Uint32(icmp6Pkt[44:48]))
}
