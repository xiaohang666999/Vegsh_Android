package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// The CONNECT-IP stream owns this network. A scan, a temporary request and
// a live first hop all use the same packet path and tunnel-only DNS.
type masqueNetwork struct {
	*packetLink
	stack  *stack.Stack
	ctx    context.Context
	cancel context.CancelFunc
	gate   sync.Mutex
	users  sync.WaitGroup
}

func newMasqueNetwork(cfg MasqueConfig) (*masqueNetwork, error) {
	v4 := strings.TrimSpace(cfg.AddressV4)
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	addr4, err := netip.ParseAddr(v4)
	if err != nil || !addr4.Is4() {
		return nil, errors.New("MASQUE 内网 IPv4 地址无效")
	}
	addrs := []netip.Addr{addr4}
	if v6 := strings.TrimSpace(cfg.AddressV6); v6 != "" {
		addr6, err := netip.ParseAddr(v6)
		if err != nil || !addr6.Is6() || addr6.Is4In6() {
			return nil, errors.New("MASQUE 内网 IPv6 地址无效")
		}
		addrs = append(addrs, addr6)
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	link := &packetLink{queue: channel.New(256, masqueDefaultMTU, ""), events: make(chan tun.Event), ipv6: len(addrs) > 1}
	ctx, cancel := context.WithCancel(context.Background())
	n := &masqueNetwork{packetLink: link, stack: st, ctx: ctx, cancel: cancel}
	fail := func(e tcpip.Error) (*masqueNetwork, error) {
		n.destroy()
		return nil, fmt.Errorf("MASQUE 网络栈初始化失败：%v", e)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fail(err)
	}
	if err := st.CreateNIC(1, link.queue); err != nil {
		return fail(err)
	}
	for _, ip := range addrs {
		proto, subnet := header.IPv4ProtocolNumber, header.IPv4EmptySubnet
		if ip.Is6() {
			proto, subnet = header.IPv6ProtocolNumber, header.IPv6EmptySubnet
		}
		addr := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}
		if err := st.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
			return fail(err)
		}
		st.AddRoute(tcpip.Route{Destination: subnet, NIC: 1})
	}
	return n, nil
}

func (n *masqueNetwork) enter() bool {
	n.gate.Lock()
	defer n.gate.Unlock()
	if n.ctx.Err() != nil {
		return false
	}
	n.users.Add(1)
	return true
}

func (n *masqueNetwork) Close() error {
	n.gate.Lock()
	defer n.gate.Unlock()
	if n.ctx.Err() != nil {
		return nil
	}
	n.cancel()
	return n.packetLink.Close()
}

func (n *masqueNetwork) destroy() {
	_ = n.Close()
	n.users.Wait()
	n.stack.Destroy()
}

func (n *masqueNetwork) Write(bufs [][]byte, offset int) (int, error) {
	if !n.enter() {
		return 0, net.ErrClosed
	}
	defer n.users.Done()
	return n.packetLink.Write(bufs, offset)
}

func masqueSocketAddress(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	ip := ap.Addr().Unmap()
	protocol := ipv4.ProtocolNumber
	if ip.Is6() {
		protocol = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: ap.Port()}, protocol
}

func (n *masqueNetwork) DialUDPAddrPort(local, remote netip.AddrPort) (*gonet.UDPConn, error) {
	if !remote.IsValid() || remote.Port() == 0 {
		return nil, net.InvalidAddrError(remote.String())
	}
	if !n.enter() {
		return nil, net.ErrClosed
	}
	defer n.users.Done()
	dst, proto := masqueSocketAddress(remote)
	var src *tcpip.FullAddress
	if local.IsValid() {
		a, _ := masqueSocketAddress(local)
		src = &a
	}
	return gonet.DialUDP(n.stack, src, &dst, proto)
}

func (n *masqueNetwork) DialContext(parent context.Context, network, address string) (net.Conn, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if !n.enter() {
		return nil, net.ErrClosed
	}
	defer n.users.Done()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	detach := context.AfterFunc(n.ctx, cancel)
	defer detach()
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		dnsCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		ips, err := makeNetstackDNSResolver(n).LookupNetIP(dnsCtx, "ip", host)
		stop()
		if err != nil {
			return nil, err
		}
		var chosen netip.Addr
		for _, ip := range ips {
			if ip.Unmap().Is4() {
				chosen = ip.Unmap()
				break
			}
			if n.ipv6 && ip.Is6() {
				chosen = ip
			}
		}
		if !chosen.IsValid() {
			return nil, net.InvalidAddrError(address)
		}
		ap, err = netip.ParseAddrPort(net.JoinHostPort(chosen.String(), port))
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ap.Port() == 0 || (ap.Addr().Unmap().Is6() && !n.ipv6) {
		return nil, net.InvalidAddrError(address)
	}
	dst, proto := masqueSocketAddress(ap)
	switch network {
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(n.stack, nil, &dst, proto)
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, n.stack, dst, proto)
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

type masqueAttachment struct {
	file   *os.File
	mux    *TunnelMux
	owner  *VpnEngine
	filter *tunFilter // nil unless ad blocking is on
}

// Exactly one reader consumes CONNECT-IP traffic. Attaching the Android TUN
// changes the destination of ordinary packets, not the verified connection.
func (s *masqueSession) startBridge(cfg MasqueConfig) error {
	n, err := newMasqueNetwork(cfg)
	if err != nil {
		return err
	}
	s.network = n
	s.workers.Go(func() {
		defer n.Close()
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for n.ctx.Err() == nil {
			if _, err := n.Read(bufs, sizes, 0); err != nil {
				return
			}
			pkt := bufs[0][:sizes[0]]
			direct := s.direct.Load()
			if direct != nil {
				direct.mux.RecordUplinkPacket(pkt)
			}
			reply, err := s.ipConn.WritePacket(pkt)
			if err != nil {
				return
			}
			if direct != nil {
				direct.owner.txBytes.Add(int64(len(pkt)))
			}
			if len(reply) > 0 {
				_, _ = n.Write([][]byte{reply}, 0)
			}
		}
	})
	s.workers.Go(func() {
		defer n.Close()
		buf := make([]byte, 65535)
		for n.ctx.Err() == nil {
			size, err := s.ipConn.ReadPacket(buf, true)
			if err != nil {
				return
			}
			if size == 0 {
				continue
			}
			pkt := buf[:size]
			if direct := s.direct.Load(); direct != nil {
				if !direct.mux.TryDeliverDownlink(pkt) {
					direct.filter.Downlink(pkt)
					if _, err := direct.file.Write(pkt); err != nil {
						return
					}
				}
				direct.owner.rxBytes.Add(int64(size))
			} else if _, err := n.Write([][]byte{pkt}, 0); err != nil {
				return
			}
		}
	})
	return nil
}

func (s *masqueSession) attachAndroid(e *VpnEngine, file *os.File) *TunnelMux {
	mux := newTunnelMux(s.network, s.network)
	mtu, _ := s.network.MTU()
	filter := newTunFilter(mtu, func(pkt []byte) { _, _ = file.Write(pkt) })
	s.direct.Store(&masqueAttachment{file: file, mux: mux, owner: e, filter: filter})
	s.workers.Go(func() {
		defer s.network.Close()
		defer filter.Close()
		buf := make([]byte, 65535)
		for s.network.ctx.Err() == nil {
			size, err := file.Read(buf)
			if err != nil {
				return
			}
			if size == 0 {
				continue
			}
			if reply, drop := filter.Uplink(buf[:size]); drop {
				if len(reply) > 0 {
					if _, err = file.Write(reply); err != nil {
						return
					}
				}
				continue
			}
			reply, err := s.ipConn.WritePacket(buf[:size])
			if err != nil {
				return
			}
			e.txBytes.Add(int64(size))
			if len(reply) > 0 {
				if _, err = file.Write(reply); err != nil {
					return
				}
			}
		}
	})
	return mux
}
