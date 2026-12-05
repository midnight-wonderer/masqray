package connectip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"

	"github.com/quic-go/connect-ip-go/qlog"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// ReadPacketZeroCopy reads an IP packet without copying it into a caller-supplied buffer.
// When allowAny is true, incoming packets are returned without route/address validation.
func (c *Conn) ReadPacketZeroCopy(allowAny bool) ([]byte, error) {
	if c.qlogger != nil && c.addQlogProducer() {
		defer c.removeQlogProducer()
	}
start:
	data, err := c.str.ReceiveDatagram(c.ctx)
	if err != nil {
		return nil, err
	}
	contextID, n, err := quicvarint.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("connect-ip: malformed datagram: %w", err)
	}
	if contextID != 0 {
		goto start
	}
	if !allowAny {
		if err := c.handleIncomingProxiedPacket(data[n:]); err != nil {
			log.Printf("dropping proxied packet: %s", err)
			goto start
		}
	}
	return data[n:], nil
}

// WritePacketBuffer writes an IP packet located at buf[packetOffset:packetOffset+packetLen],
// using the headroom at buf[packetOffset-1] for context ID 0 when available to avoid allocation.
// When the peer has not advertised any RFC 9484 routes/addresses (e.g. Cloudflare WARP),
// destination route filtering is skipped.
func (c *Conn) WritePacketBuffer(buf []byte, packetOffset, packetLen int) (icmp []byte, err error) {
	if c.qlogger != nil && c.addQlogProducer() {
		defer c.removeQlogProducer()
	}
	select {
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	default:
	}

	pkt := buf[packetOffset : packetOffset+packetLen]
	data, qlogPacket, err := c.prepareOutboundPacket(buf, packetOffset, packetLen)
	if err != nil {
		log.Printf("dropping proxied packet (%d bytes) that can't be proxied: %s", len(pkt), err)
		return nil, nil
	}

	if err := c.str.SendDatagram(data); err != nil {
		if dtlErr, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			mtu := uint32(minMTU)
			if ipVersion(pkt) == 4 && dtlErr.MaxDatagramPayloadSize > 1 {
				if actual := uint32(dtlErr.MaxDatagramPayloadSize - 1); actual < mtu {
					mtu = max(actual, 576)
				}
			}
			resp := newICMPTooLargePacket(pkt, mtu)
			icmpPacket, err := resp.Marshal()
			if err != nil {
				log.Printf("failed to compose ICMP too large packet: %s", err)
				c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropTooLarge, nil)
				return nil, nil
			}
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropTooLarge, new(toQlogICMPPacket(resp, len(icmpPacket))))
			return icmpPacket, nil
		}
		c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropSendError, nil)
		select {
		case <-c.ctx.Done():
			return nil, context.Cause(c.ctx)
		default:
			return nil, err
		}
	}
	c.recordForwardedPacket(qlog.EndpointApplication, qlogPacket)
	return nil, nil
}

func (c *Conn) prepareOutboundPacket(buf []byte, packetOffset, packetLen int) ([]byte, qlog.Packet, error) {
	pkt := buf[packetOffset : packetOffset+packetLen]

	c.mu.Lock()
	hasPeerPolicy := len(c.peerAddresses) > 0 || len(c.peerRoutes) > 0
	c.mu.Unlock()

	if hasPeerPolicy {
		data, qlogPacket, err := c.composeDatagram(pkt)
		if err != nil {
			return nil, qlog.Packet{}, err
		}
		if packetOffset >= len(contextIDZero) {
			copy(buf[packetOffset-len(contextIDZero):packetOffset], contextIDZero)
			return buf[packetOffset-len(contextIDZero) : packetOffset+packetLen], qlogPacket, nil
		}
		return data, qlogPacket, nil
	}

	src, dst, ipProto, err := parseIPHeader(pkt)
	if err != nil {
		c.recordDroppedPacket(
			qlog.EndpointApplication,
			qlog.Packet{Raw: qlog.RawInfo{Length: len(pkt), PayloadLength: qlog.OmitLength}},
			qlog.PacketDropInvalid,
			nil,
		)
		return nil, qlog.Packet{}, err
	}
	var qlogPacket qlog.Packet
	if c.qlogger != nil {
		qlogPacket = toQlogPacket(pkt, src, dst, ipProto)
	}

	switch ipVersion(pkt) {
	case 4:
		ttl := pkt[8]
		if ttl <= 1 {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropHopLimitExceeded, nil)
			return nil, qlog.Packet{}, fmt.Errorf("connect-ip: datagram TTL too small: %d", ttl)
		}
		pkt[8]--
		hdrLen := int(pkt[0]&0x0f) * 4
		binary.BigEndian.PutUint16(pkt[10:12], calculateIPv4Checksum(pkt[:hdrLen]))
	case 6:
		hopLimit := pkt[7]
		if hopLimit <= 1 {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropHopLimitExceeded, nil)
			return nil, qlog.Packet{}, fmt.Errorf("connect-ip: datagram Hop Limit too small: %d", hopLimit)
		}
		pkt[7]--
	}

	if packetOffset >= len(contextIDZero) {
		copy(buf[packetOffset-len(contextIDZero):packetOffset], contextIDZero)
		return buf[packetOffset-len(contextIDZero) : packetOffset+packetLen], qlogPacket, nil
	}
	data := make([]byte, 0, len(contextIDZero)+len(pkt))
	data = append(data, contextIDZero...)
	data = append(data, pkt...)
	return data, qlogPacket, nil
}
