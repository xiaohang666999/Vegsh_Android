package main

import (
	"context"
	"io"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type tunnelNetwork interface {
	probeDialer
	DialUDPAddrPort(netip.AddrPort, netip.AddrPort) (*gonet.UDPConn, error)
}

// Read the stack's bounded queue directly. Close wakes readers and drains
// pending packets without racing a final TCP reset in a WriteNotify callback.
type packetLink struct {
	queue  *channel.Endpoint
	events chan tun.Event
	ipv6   bool
}

var _ tun.Device = (*packetLink)(nil)

func (l *packetLink) Name() (string, error)    { return "warp-link", nil }
func (l *packetLink) File() *os.File           { return nil }
func (l *packetLink) MTU() (int, error)        { return int(l.queue.MTU()), nil }
func (l *packetLink) BatchSize() int           { return 1 }
func (l *packetLink) Events() <-chan tun.Event { return l.events }

func (l *packetLink) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := l.queue.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	dst := bufs[0][offset:]
	if pkt.Size() > len(dst) {
		return 0, io.ErrShortBuffer
	}
	n := 0
	for _, view := range pkt.AsSlices() {
		n += copy(dst[n:], view)
	}
	sizes[0] = n
	return 1, nil
}

func (l *packetLink) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		if len(buf) <= offset {
			continue
		}
		proto := header.IPv4ProtocolNumber
		switch buf[offset] >> 4 {
		case 4:
		case 6:
			if !l.ipv6 {
				continue
			}
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		// The caller reuses the input buffer as soon as Write returns.
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[offset:])})
		l.queue.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (l *packetLink) Close() error {
	l.queue.Close()
	close(l.events)
	return nil
}
