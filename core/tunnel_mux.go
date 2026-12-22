package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type muxFlowKey struct {
	proto      uint8
	remoteIP   [16]byte
	remotePort uint16
	localPort  uint16
}

// extractMuxFlowKey extracts the 4-tuple (proto, remoteIP, remotePort, localPort)
// for IPv4/IPv6 TCP & UDP packets so internal netstack traffic (LAN proxy &
// active-tunnel health checks) can safely share the active VPN tunnel
// alongside Android's system TUN with zero port/key collisions.
func extractMuxFlowKey(pkt []byte, uplink bool) (muxFlowKey, bool) {
	if len(pkt) < 20 {
		return muxFlowKey{}, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+4 {
			return muxFlowKey{}, false
		}
		proto := pkt[9]
		if proto != 6 && proto != 17 {
			return muxFlowKey{}, false
		}
		srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		var k muxFlowKey
		k.proto = proto
		if uplink {
			copy(k.remoteIP[12:], pkt[16:20])
			k.remotePort = dstPort
			k.localPort = srcPort
		} else {
			copy(k.remoteIP[12:], pkt[12:16])
			k.remotePort = srcPort
			k.localPort = dstPort
		}
		return k, true

	case 6:
		if len(pkt) < 44 {
			return muxFlowKey{}, false
		}
		proto := pkt[6]
		if proto != 6 && proto != 17 {
			return muxFlowKey{}, false
		}
		srcPort := binary.BigEndian.Uint16(pkt[40:42])
		dstPort := binary.BigEndian.Uint16(pkt[42:44])
		var k muxFlowKey
		k.proto = proto
		if uplink {
			copy(k.remoteIP[:], pkt[24:40])
			k.remotePort = dstPort
			k.localPort = srcPort
		} else {
			copy(k.remoteIP[:], pkt[8:24])
			k.remotePort = srcPort
			k.localPort = dstPort
		}
		return k, true

	default:
		return muxFlowKey{}, false
	}
}

// TunnelMux multiplexes an internal gVisor netstack onto the active VPN tunnel
// (WireGuard, AWG, MASQUE, OpenVPN, or Proton) so both LAN proxy clients and
// live active-tunnel health checks route directly through the active VPN.
type TunnelMux struct {
	netTun   tun.Device
	tnet     tunnelNetwork
	resolver *net.Resolver

	flows       sync.Map // muxFlowKey -> int64 (last active Unix sec)
	downlinkCh  chan []byte
	closed      atomic.Bool
	closeOnce   sync.Once
	closeSignal chan struct{}
}

func NewTunnelMux(ipv4Str, ipv6Str string, mtu int) (*TunnelMux, error) {
	if mtu <= 0 || mtu > 1420 {
		mtu = 1280
	}
	v4 := strings.TrimSpace(ipv4Str)
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	a4, err := netip.ParseAddr(v4)
	if err != nil {
		a4 = netip.MustParseAddr("172.16.0.2")
	}
	localAddrs := []netip.Addr{a4}
	if v6 := strings.TrimSpace(ipv6Str); v6 != "" {
		if a6, err := netip.ParseAddr(v6); err == nil {
			localAddrs = append(localAddrs, a6)
		}
	}
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
	}

	netTun, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("create tunnel mux netstack: %w", err)
	}

	return newTunnelMux(netTun, tnet), nil
}

func newTunnelMux(netTun tun.Device, tnet tunnelNetwork) *TunnelMux {
	m := &TunnelMux{
		netTun:      netTun,
		tnet:        tnet,
		resolver:    makeNetstackDNSResolver(tnet),
		downlinkCh:  make(chan []byte, 256),
		closeSignal: make(chan struct{}),
	}

	// Dedicated downlink injector avoids gVisor lock re-entrancy / deadlock
	go func() {
		for {
			select {
			case <-m.closeSignal:
				return
			case pkt := <-m.downlinkCh:
				if m.closed.Load() {
					return
				}
				_, _ = m.netTun.Write([][]byte{pkt}, 0)
			}
		}
	}()

	// Periodic stale flow table sweeper (TTL 180s)
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.closeSignal:
				return
			case <-ticker.C:
				cutoff := time.Now().Unix() - 180
				m.flows.Range(func(k, v any) bool {
					if ts, ok := v.(int64); ok && ts < cutoff {
						m.flows.Delete(k)
					}
					return true
				})
			}
		}
	}()

	return m
}

func (m *TunnelMux) RecordUplinkPacket(pkt []byte) {
	if k, ok := extractMuxFlowKey(pkt, true); ok {
		m.flows.Store(k, time.Now().Unix())
	}
}

// TryDeliverDownlink returns true if the packet belongs to an internal netstack
// flow (LAN proxy / active health ping) and queues it for delivery into netstack.
func (m *TunnelMux) TryDeliverDownlink(pkt []byte) bool {
	if m == nil || m.closed.Load() {
		return false
	}
	k, ok := extractMuxFlowKey(pkt, false)
	if !ok {
		return false
	}
	if _, exists := m.flows.Load(k); !exists {
		return false
	}
	m.flows.Store(k, time.Now().Unix())
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case m.downlinkCh <- cp:
	default:
		// Drop only if internal queue is completely saturated
	}
	return true
}

// StartPacketUplinkBridge reads packets emitted by the internal netstack and
// forwards them through sendUplink (used by MASQUE and OpenVPN bridges).
func (m *TunnelMux) StartPacketUplinkBridge(sendUplink func(pkt []byte) error) {
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for !m.closed.Load() {
			n, err := m.netTun.Read(bufs, sizes, 0)
			if err != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[0][:sz])
			m.RecordUplinkPacket(pkt)
			if werr := sendUplink(pkt); werr != nil && m.closed.Load() {
				return
			}
		}
	}()
}

// DialContext dials a TCP/UDP address through the active VPN tunnel, resolving
// domain names via 1.1.1.1 inside the tunnel to prevent DNS leaks.
func (m *TunnelMux) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if m == nil || m.closed.Load() {
		return nil, errors.New("VPN 隧道未就绪")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return m.tnet.DialContext(ctx, network, address)
	}
	if net.ParseIP(host) == nil {
		rCtx, rCancel := context.WithTimeout(ctx, 6*time.Second)
		ips, rerr := m.resolver.LookupHost(rCtx, host)
		rCancel()
		if rerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("DNS 解析失败 (%s): %v", host, rerr)
		}
		chosen := ips[0]
		for _, ipStr := range ips {
			if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
				chosen = p.To4().String()
				break
			}
		}
		address = net.JoinHostPort(chosen, port)
	}
	return m.tnet.DialContext(ctx, network, address)
}

func (m *TunnelMux) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.closeSignal)
		if m.netTun != nil {
			_ = m.netTun.Close()
		}
	})
}

// muxTunDevice wraps a real Android tun.Device (used by wireguard-go for
// WireGuard, AWG, and Proton Hop-2) so TunnelMux shares the same WireGuard device.
type muxTunDevice struct {
	real      tun.Device
	mux       *TunnelMux
	filter    *tunFilter // regional routing and ad blocking
	uplinkCh  chan []byte
	closeOnce sync.Once
	closedCh  chan struct{}
}

func WrapTunWithMux(real tun.Device, mux *TunnelMux) tun.Device {
	d := &muxTunDevice{
		real:     real,
		mux:      mux,
		uplinkCh: make(chan []byte, 256),
		closedCh: make(chan struct{}),
	}
	mtu, _ := real.MTU() // 0 on error: the filter falls back to 1280
	d.filter = newTunFilter(mtu, d.writeLocal)

	// Reader 1: Android system TUN -> WireGuard device
	go func() {
		batch := real.BatchSize()
		if batch < 1 {
			batch = 1
		}
		bufs := make([][]byte, batch)
		sizes := make([]int, batch)
		const hdrOffset = 16
		for i := range bufs {
			bufs[i] = make([]byte, 65535)
		}
		for {
			n, err := real.Read(bufs, sizes, hdrOffset)
			if err != nil {
				d.Close()
				return
			}
			for i := 0; i < n; i++ {
				sz := sizes[i]
				if sz <= 0 {
					continue
				}
				pkt := make([]byte, sz)
				copy(pkt, bufs[i][hdrOffset:hdrOffset+sz])
				if reply, drop := d.filter.Uplink(pkt); drop {
					d.writeLocal(reply)
					continue
				}
				select {
				case d.uplinkCh <- pkt:
				case <-d.closedCh:
					return
				}
			}
		}
	}()

	// Reader 2: Internal netstack (LAN proxy & active health check) -> WireGuard device
	go func() {
		if mux == nil {
			return
		}
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := mux.netTun.Read(bufs, sizes, 0)
			if err != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[0][:sz])
			mux.RecordUplinkPacket(pkt)
			select {
			case d.uplinkCh <- pkt:
			case <-d.closedCh:
				return
			}
		}
	}()

	return d
}

// writeLocal returns a locally generated packet to Android. The offset leaves
// room for the header some TUN implementations prepend.
func (d *muxTunDevice) writeLocal(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	const offset = 16
	buf := make([]byte, offset+len(pkt))
	copy(buf[offset:], pkt)
	_, _ = d.real.Write([][]byte{buf}, offset)
}

func (d *muxTunDevice) File() *os.File {
	return d.real.File()
}

func (d *muxTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	var first []byte
	select {
	case pkt := <-d.uplinkCh:
		first = pkt
	case <-d.closedCh:
		return 0, os.ErrClosed
	}

	count := 0
	put := func(pkt []byte) {
		if offset+len(pkt) > len(bufs[count]) {
			return
		}
		copy(bufs[count][offset:], pkt)
		sizes[count] = len(pkt)
		count++
	}
	put(first)

	// Drain additional ready packets into the same batch for high throughput
	for count < len(bufs) {
		select {
		case pkt := <-d.uplinkCh:
			put(pkt)
		default:
			return count, nil
		}
	}
	return count, nil
}

func (d *muxTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	forward := make([][]byte, 0, len(bufs))
	intercepted := 0
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		pkt := b[offset:]
		if d.mux.TryDeliverDownlink(pkt) {
			intercepted++
			continue
		}
		d.filter.Downlink(pkt)
		forward = append(forward, b)
	}
	if len(forward) == 0 {
		return intercepted, nil
	}
	n, err := d.real.Write(forward, offset)
	return n + intercepted, err
}

func (d *muxTunDevice) MTU() (int, error) {
	return d.real.MTU()
}

func (d *muxTunDevice) Name() (string, error) {
	return d.real.Name()
}

func (d *muxTunDevice) Events() <-chan tun.Event {
	return d.real.Events()
}

func (d *muxTunDevice) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.closedCh)
		d.filter.Close()
		d.mux.Close()
		err = d.real.Close()
	})
	return err
}

func (d *muxTunDevice) BatchSize() int {
	bs := d.real.BatchSize()
	if bs < 1 {
		return 1
	}
	return bs
}

// DialActiveTunnel dials through the currently running VPN tunnel's TunnelMux.
func (e *VpnEngine) DialActiveTunnel(ctx context.Context, network, address string) (net.Conn, error) {
	e.mu.Lock()
	running := e.running
	mux := e.activeMux
	e.mu.Unlock()
	if !running || mux == nil {
		return nil, errors.New("当前未连接 VPN")
	}
	if host, _, err := net.SplitHostPort(address); err == nil && adBlocksHost(host) {
		return nil, errAdBlocked
	}
	if conn, handled, err := geoDialTunnel(ctx, mux, network, address); handled {
		return conn, err
	}
	return mux.DialContext(ctx, network, address)
}

type ActivePingResponse struct {
	OK    bool   `json:"ok"`
	RttMs int64  `json:"rttMs"`
	Error string `json:"error,omitempty"`
}

// The active check borrows the connected mux. Changing the URL, disabling
// checks or retiring a tunnel cancels only this check, never the VPN itself.
type activeProbe struct{ cancel context.CancelFunc }

func (e *VpnEngine) cancelPingLocked() {
	if e.activePing != nil {
		e.activePing.cancel()
		e.activePing = nil
	}
}

func (e *VpnEngine) CancelActivePing() {
	e.mu.Lock()
	e.cancelPingLocked()
	e.mu.Unlock()
}

func (e *VpnEngine) PingActiveConnectivity(rawURL string, timeoutMs int) string {
	reply := func(ms int64, err error) string {
		result := ActivePingResponse{OK: err == nil, RttMs: ms}
		if err != nil {
			result.Error = err.Error()
		}
		b, _ := json.Marshal(result)
		return string(b)
	}
	target, err := parseConnectivityURL(rawURL)
	if err != nil {
		return reply(-1, err)
	}
	if timeoutMs <= 0 {
		timeoutMs = 4500
	}
	e.mu.Lock()
	mux := e.activeMux
	if !e.running || mux == nil || mux.closed.Load() {
		e.mu.Unlock()
		return reply(-1, errors.New("VPN 未连接"))
	}
	e.cancelPingLocked()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	p := &activeProbe{cancel: cancel}
	e.activePing = p
	e.mu.Unlock()
	defer func() {
		cancel()
		e.mu.Lock()
		if e.activePing == p {
			e.activePing = nil
		}
		e.mu.Unlock()
	}()
	// The status dot reports what apps see, so a DNS failure counts as a
	// failure and the default URL must answer exactly 204.
	ip, err := target.lookup(ctx, mux.resolver)
	if err != nil {
		return reply(-1, err)
	}
	return reply(target.probe(ctx, mux, ip, true))
}
