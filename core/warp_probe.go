package main

import (
	"context"
	"iter"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Only a short-lived scanner tunnel uses this bind. The normal Android bind
// batches 128 full-size datagrams for each of IPv4, IPv6 and the TUN. A probe
// has one fixed IP:port and needs only one packet per read. Use a real single-
// packet bind: overriding BatchSize on StdNetBind would break its batch reader.
type warpProbeBind struct {
	endpoint   conn.StdNetEndpoint
	socket     atomic.Pointer[net.UDPConn]
	waiting    atomic.Bool
	firstReply time.Duration
	abandon    context.CancelFunc
}

var _ conn.Bind = (*warpProbeBind)(nil)

func newWarpProbeBind(ctx context.Context, addr string, rttMS int64, quick bool, abandon context.CancelFunc) (*warpProbeBind, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target, err := netip.ParseAddrPort(addr)
	if err != nil || target.Port() == 0 {
		return nil, conn.ErrWrongEndpointType
	}
	b := &warpProbeBind{endpoint: conn.StdNetEndpoint{AddrPort: target}, abandon: abandon}
	// A silent peer cannot reach TLS. Bound only the wait for WireGuard to
	// authenticate it, then allow the full DNS and TLS verification budget.
	if quick {
		b.firstReply = min(1800*time.Millisecond, max(550*time.Millisecond, time.Duration(4*rttMS+150)*time.Millisecond))
	}
	return b, nil
}

func (b *warpProbeBind) BatchSize() int       { return 1 }
func (b *warpProbeBind) SetMark(uint32) error { return nil }
func (b *warpProbeBind) ParseEndpoint(addr string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap != b.endpoint.AddrPort {
		return nil, conn.ErrWrongEndpointType
	}
	return &b.endpoint, nil
}

func (b *warpProbeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	// Connecting to a literal address also filters datagrams from other peers.
	remote := net.UDPAddrFromAddrPort(b.endpoint.AddrPort)
	c, err := net.DialUDP("udp", &net.UDPAddr{Port: int(port)}, remote)
	if err != nil {
		return nil, 0, err
	}
	if !b.socket.CompareAndSwap(nil, c) {
		_ = c.Close()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.waiting.Store(b.firstReply > 0)
	if b.firstReply > 0 {
		_ = c.SetReadDeadline(time.Now().Add(b.firstReply))
	}
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := c.Read(bufs[0])
		if err != nil {
			// A timeout or unreachable endpoint ends just this candidate, not
			// the scan. Explicit shutdown swaps the socket out first.
			if b.socket.Load() == c {
				b.abandon()
			}
			return 0, net.ErrClosed
		}
		sizes[0], eps[0] = n, &b.endpoint
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *warpProbeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	c := b.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	if ep != &b.endpoint {
		return conn.ErrWrongEndpointType
	}
	for _, pkt := range bufs {
		// Only WireGuard itself can produce the first transport packet. An
		// invalid or stale inbound response must not extend the deadline.
		if len(pkt) >= 32 && pkt[0] == 4 && b.waiting.CompareAndSwap(true, false) {
			_ = c.SetReadDeadline(time.Time{})
		}
		if _, err := c.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (b *warpProbeBind) Close() error {
	if c := b.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}

const maxWarpVerifiers = 24

// Quick refresh samples the existing WARP port list across IPs rather than
// waiting for all 14 timeouts at each non-responsive address. Full scans
// keep every configured port and their normal timeout. Both modes remember
// a working port for this scan only, independently for each address family.
type warpPortPlan struct {
	ports     []int
	quick     bool
	timeout   time.Duration
	ordinal   [2]atomic.Uint32
	preferred [2]atomic.Int32 // one-based index, zero means unknown
}

func newWarpPortPlan(req *WarpScanRequest) *warpPortPlan {
	p := &warpPortPlan{quick: req.FastPorts, timeout: time.Duration(req.TimeoutMs) * time.Millisecond}
	seen := make(map[int]bool, len(req.Ports))
	for _, port := range req.Ports {
		if port > 0 && port <= 65535 && !seen[port] {
			p.ports = append(p.ports, port)
			seen[port] = true
		}
	}
	return p
}

// Yield each port index at most once per address. Re-read the preferred
// port between attempts so even an in-flight probe can benefit from a hit.
func (p *warpPortPlan) attempts(family int) iter.Seq2[int, time.Duration] {
	return func(yield func(int, time.Duration) bool) {
		n := len(p.ports)
		tries := n
		start := 0
		if p.quick && n > 1 {
			tries = min(3, n)
			// Half of the first wave uses the usual WARP port, half samples
			// alternatives, even if the usual port never replies on this network.
			i := int(p.ordinal[family].Add(1) - 1)
			if i%2 != 0 {
				start = 1 + (i/2)%(n-1)
			}
		}
		// Built-in lists fit on the stack. Long custom lists must not
		// wrap a bit mask and retest the same slot.
		var small [64]bool
		used := small[:]
		if n > len(used) {
			used = make([]bool, n)
		}
		for attempt := 0; attempt < tries; attempt++ {
			preferred := int(p.preferred[family].Load()) - 1
			slot := (start + attempt) % n
			if preferred >= 0 && !used[preferred] {
				slot = preferred
			} else if attempt > 0 && !used[0] {
				slot = 0
			}
			for used[slot] {
				slot = (slot + 1) % n
			}
			used[slot] = true
			timeout := p.timeout
			if p.quick && attempt+1 < tries {
				timeout = min(timeout, 550*time.Millisecond)
			}
			if !yield(slot, timeout) {
				return
			}
		}
	}
}

func (p *warpPortPlan) find(ctx context.Context, ip string, h *warpHandshake, reserved []byte) (warpCandidate, bool) {
	family := 0
	if strings.Contains(ip, ":") {
		family = 1
	}
	for slot, timeout := range p.attempts(family) {
		if ctx.Err() != nil {
			break
		}
		// A single successful round trip is the measured latency. Another
		// identical request used to block publication on an unrelated loss.
		rtt, ok := probeWarpEndpoint(ctx, ip, p.ports[slot], h, reserved, timeout)
		if ok {
			p.preferred[family].Store(int32(slot + 1))
			return warpCandidate{node: WarpNodeResult{IP: ip, Port: p.ports[slot], RttMs: rtt}, ready: time.Now().Add((25 - time.Duration(rtt)) * time.Millisecond)}, true
		}
		if rtt < 0 {
			break
		}
	}
	return warpCandidate{}, false
}
