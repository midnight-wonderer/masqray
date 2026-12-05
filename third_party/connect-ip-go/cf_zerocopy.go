package connectip

import (
	"context"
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
	data, qlogPacket, err := c.composeDatagram(pkt)
	if err != nil {
		log.Printf("dropping proxied packet (%d bytes) that can't be proxied: %s", len(pkt), err)
		return nil, nil
	}
	if packetOffset >= len(contextIDZero) {
		copy(buf[packetOffset-len(contextIDZero):packetOffset], contextIDZero)
		data = buf[packetOffset-len(contextIDZero) : packetOffset+packetLen]
	}

	if err := c.str.SendDatagram(data); err != nil {
		if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			resp := newICMPTooLargePacket(pkt, minMTU)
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
