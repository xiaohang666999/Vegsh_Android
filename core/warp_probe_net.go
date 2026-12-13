package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// A probe is a short-lived owner of one WireGuard device. Its outer peer may
// be IPv4 or IPv6. Only the inner DNS, HTTPS and region requests use IPv4.
// Do not use netstack.CreateNetTUN's unbuffered WriteNotify for these probes:
// a final TCP reset can race its channel close even after both requests exit.
// Instead, read the stack's own bounded queue, whose Close synchronizes with
// writers. No extra forwarding goroutine or notification channel is needed.
type warpProbeLink struct {
	queue  *channel.Endpoint
	events chan tun.Event
}

var _ tun.Device = (*warpProbeLink)(nil)

func (l *warpProbeLink) Name() (string, error)    { return "warp-probe", nil }
func (l *warpProbeLink) File() *os.File           { return nil }
func (l *warpProbeLink) MTU() (int, error)        { return int(l.queue.MTU()), nil }
func (l *warpProbeLink) BatchSize() int           { return 1 }
func (l *warpProbeLink) Events() <-chan tun.Event { return l.events }

func (l *warpProbeLink) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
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

func (l *warpProbeLink) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		if len(buf) <= offset || buf[offset]>>4 != 4 {
			continue
		}
		// WireGuard reuses its decrypted buffers as soon as Write returns.
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[offset:])})
		l.queue.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

// Called once by the owning WireGuard device, before its receive workers exit.
func (l *warpProbeLink) Close() error {
	l.queue.Close()
	close(l.events)
	return nil
}

type warpProbeNet struct {
	stack *stack.Stack
	wg    *device.Device
}

func (n *warpProbeNet) Close() {
	// Join all WireGuard senders and receivers before stopping the stack,
	// then wait for its TCP workers rather than leaving them to the next IP.
	n.wg.Close()
	n.stack.Destroy()
}

func (n *warpProbeNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().Is4() {
		return nil, net.InvalidAddrError(address)
	}
	target := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}
	switch network {
	case "tcp":
		return gonet.DialContextTCP(ctx, n.stack, target, ipv4.ProtocolNumber)
	case "udp":
		return gonet.DialUDP(n.stack, nil, &target, ipv4.ProtocolNumber)
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

func startWarpProbe(ctx context.Context, cfg WireGuardConfig, bind *warpProbeBind) (*warpProbeNet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	uapi, err := buildWireGuardUAPI(cfg)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(cfg.AddressV4))
	if err != nil || !ip.Is4() {
		ip = netip.MustParseAddr("172.16.0.2")
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := &warpProbeLink{queue: channel.New(32, 1280, ""), events: make(chan tun.Event)}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(ip.As4()).WithPrefix()}
	if e := s.CreateNIC(1, link.queue); e != nil {
		s.Destroy()
		return nil, fmt.Errorf("probe NIC: %v", e)
	}
	if e := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); e != nil {
		s.Destroy()
		return nil, fmt.Errorf("probe address: %v", e)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	dev := device.NewDevice(link, NewWarpBind(bind, cfg.Reserved, cfg.awgOptions()), device.NewLogger(device.LogLevelSilent, ""))
	network := &warpProbeNet{stack: s, wg: dev}
	if err := dev.IpcSet(uapi); err != nil {
		network.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		network.Close()
		return nil, err
	}
	return network, nil
}
