package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Scanner peers may use either IP family. The inner verification and
// region lookups have a single IPv4 address.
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
	link := &packetLink{queue: channel.New(32, 1280, ""), events: make(chan tun.Event)}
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
