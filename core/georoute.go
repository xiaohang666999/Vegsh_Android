package main

// Regional routing (按地区分流): traffic for the selected countries leaves on the
// phone's own network instead of the tunnel. A connection is matched by the name
// the app looked up when that lookup was visible, otherwise by its address.
// Everything that does not match stays in the tunnel.
//
// The app's own sockets are excluded from the VPN, so a plain dial here goes out
// on the physical network. Matched packets are terminated in a second netstack
// and relayed through ordinary sockets.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	geoMaxFileBytes = 32 << 20
	geoMaxTCP       = 1024
	geoMaxUDP       = 512
	geoMaxFlows     = 8192
	geoMaxLearned   = 16384
	geoMinLearnTTL  = 30 * time.Minute
	geoMaxLearnTTL  = 6 * time.Hour
	geoUDPIdle      = 90 * time.Second
	geoDialTimeout  = 12 * time.Second
	geoDNSTimeout   = 2500 * time.Millisecond
	geoNIC          = tcpip.NICID(1)
)

// ---- rules ----------------------------------------------------------------

type ipRange struct{ first, last netip.Addr }

type geoRules struct {
	ranges   []ipRange // sorted and merged; IPv4 sorts before IPv6
	full     map[string]struct{}
	suffix   map[string]struct{}
	keywords []string
	patterns []*regexp.Regexp
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(b)*8; bit++ {
		b[bit/8] |= 0x80 >> (bit % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// addCIDRs reads one address or prefix per line.
func (r *geoRules) addCIDRs(src io.Reader) error {
	scanner := bufio.NewScanner(src)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			addr, aerr := netip.ParseAddr(line)
			if aerr != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefix = prefix.Masked()
		// A default route would silently switch the whole tunnel off.
		if prefix.Bits() == 0 {
			continue
		}
		r.ranges = append(r.ranges, ipRange{prefix.Addr(), lastAddr(prefix)})
	}
	return scanner.Err()
}

func (r *geoRules) sortRanges() {
	slices.SortFunc(r.ranges, func(a, b ipRange) int { return a.first.Compare(b.first) })
	merged := r.ranges[:0]
	for _, next := range r.ranges {
		if n := len(merged); n > 0 && next.first.BitLen() == merged[n-1].last.BitLen() &&
			next.first.Compare(merged[n-1].last) <= 0 {
			if next.last.Compare(merged[n-1].last) > 0 {
				merged[n-1].last = next.last
			}
			continue
		}
		merged = append(merged, next)
	}
	r.ranges = slices.Clone(merged)
}

func (r *geoRules) matchIP(ip netip.Addr) bool {
	i, exact := slices.BinarySearchFunc(r.ranges, ip, func(e ipRange, t netip.Addr) int { return e.first.Compare(t) })
	if exact {
		return true
	}
	return i > 0 && ip.BitLen() == r.ranges[i-1].last.BitLen() && ip.Compare(r.ranges[i-1].last) <= 0
}

// matchDomain takes a lower-case name without the trailing dot.
func (r *geoRules) matchDomain(name string) bool {
	if _, ok := r.full[name]; ok {
		return true
	}
	for part := name; part != ""; {
		if _, ok := r.suffix[part]; ok {
			return true
		}
		_, part, _ = strings.Cut(part, ".")
	}
	for _, keyword := range r.keywords {
		if strings.Contains(name, keyword) {
			return true
		}
	}
	for _, pattern := range r.patterns {
		if pattern.MatchString(name) {
			return true
		}
	}
	return false
}

// protoField is one field of a protobuf message: a number or a byte string.
type protoField struct {
	num   int
	value uint64
	bytes []byte
}

var errGeoSite = errors.New("域名规则文件格式错误")

func readProtoField(b []byte) (f protoField, rest []byte, err error) {
	key, n := binary.Uvarint(b)
	if n <= 0 {
		return f, nil, errGeoSite
	}
	b, f.num = b[n:], int(key>>3)
	switch key & 7 {
	case 0:
		v, n := binary.Uvarint(b)
		if n <= 0 {
			return f, nil, errGeoSite
		}
		f.value, b = v, b[n:]
	case 1:
		if len(b) < 8 {
			return f, nil, errGeoSite
		}
		b = b[8:]
	case 2:
		size, n := binary.Uvarint(b)
		if n <= 0 || size > uint64(len(b)-n) {
			return f, nil, errGeoSite
		}
		f.bytes, b = b[n:n+int(size)], b[n+int(size):]
	case 5:
		if len(b) < 4 {
			return f, nil, errGeoSite
		}
		b = b[4:]
	default:
		return f, nil, errGeoSite
	}
	return f, b, nil
}

// addGeoSite loads the wanted categories of a v2fly dlc.dat file, a protobuf
// GeoSiteList: entry{1: category, 2: domain{1: type, 2: value}}.
func (r *geoRules) addGeoSite(data []byte, categories []string) error {
	wanted := map[string]bool{}
	for _, c := range categories {
		wanted[strings.ToUpper(c)] = true
	}
	found := 0
	for len(data) > 0 {
		entry, rest, err := readProtoField(data)
		if err != nil {
			return err
		}
		data = rest
		if entry.num != 1 {
			continue
		}
		var name string
		var domains [][]byte
		for body := entry.bytes; len(body) > 0; {
			f, rest, err := readProtoField(body)
			if err != nil {
				return err
			}
			body = rest
			switch f.num {
			case 1:
				name = strings.ToUpper(string(f.bytes))
			case 2:
				domains = append(domains, f.bytes)
			}
		}
		if !wanted[name] {
			continue
		}
		found++
		for _, domain := range domains {
			var kind uint64
			var value string
			for body := domain; len(body) > 0; {
				f, rest, err := readProtoField(body)
				if err != nil {
					return err
				}
				body = rest
				switch f.num {
				case 1:
					kind = f.value
				case 2:
					value = string(f.bytes)
				}
			}
			switch kind {
			case 0: // substring
				r.keywords = append(r.keywords, strings.ToLower(value))
			case 1: // regular expression
				if pattern, err := regexp.Compile(value); err == nil {
					r.patterns = append(r.patterns, pattern)
				}
			case 2: // the domain and everything below it
				r.suffix[strings.ToLower(value)] = struct{}{}
			case 3: // exactly this name
				r.full[strings.ToLower(value)] = struct{}{}
			}
		}
	}
	if found != len(wanted) {
		return errors.New("域名规则文件缺少所选地区的分类")
	}
	return nil
}

// geoRouteConfig is sent by the app. Without IP files the feature is off.
type geoRouteConfig struct {
	IPFiles    []string `json:"ipFiles"`
	GeoSite    string   `json:"geosite"`
	Categories []string `json:"categories"`
}

var (
	geoLive    atomic.Pointer[geoRules] // nil means "everything stays in the tunnel"
	geoLoadMu  sync.Mutex
	geoLoadKey string
)

func readGeoFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > geoMaxFileBytes {
		return nil, errors.New("规则文件过大")
	}
	return os.ReadFile(path)
}

func geoFileStamp(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return path
	}
	return fmt.Sprintf("%s|%d|%d", path, info.Size(), info.ModTime().UnixNano())
}

// LoadGeoRoute replaces the live rules. An empty config turns routing off;
// connections that are already direct stay direct until they end. On error the
// previous rules remain.
func LoadGeoRoute(config string) (ipRules, domainRules int, err error) {
	geoLoadMu.Lock()
	defer geoLoadMu.Unlock()

	var cfg geoRouteConfig
	if config != "" {
		if err := json.Unmarshal([]byte(config), &cfg); err != nil {
			return 0, 0, err
		}
	}
	count := func(r *geoRules) (int, int) {
		return len(r.ranges), len(r.full) + len(r.suffix) + len(r.keywords) + len(r.patterns)
	}
	if len(cfg.IPFiles) == 0 {
		geoLive.Store(nil)
		geoLearned.clear()
		geoLoadKey = ""
		return 0, 0, nil
	}
	key := strings.Join(cfg.Categories, ",")
	for _, path := range append([]string{cfg.GeoSite}, cfg.IPFiles...) {
		key += ";" + geoFileStamp(path)
	}
	if current := geoLive.Load(); current != nil && key == geoLoadKey {
		ipRules, domainRules = count(current)
		return ipRules, domainRules, nil
	}

	rules := &geoRules{full: map[string]struct{}{}, suffix: map[string]struct{}{}}
	for _, path := range cfg.IPFiles {
		data, err := readGeoFile(path)
		if err != nil {
			return 0, 0, err
		}
		if err := rules.addCIDRs(strings.NewReader(string(data))); err != nil {
			return 0, 0, err
		}
	}
	if len(rules.ranges) == 0 {
		return 0, 0, errors.New("地址规则为空")
	}
	rules.sortRanges()
	if cfg.GeoSite != "" && len(cfg.Categories) > 0 {
		data, err := readGeoFile(cfg.GeoSite)
		if err != nil {
			return 0, 0, err
		}
		if err := rules.addGeoSite(data, cfg.Categories); err != nil {
			return 0, 0, err
		}
	}
	geoLive.Store(rules)
	geoLearned.clear()
	geoLoadKey = key
	ipRules, domainRules = count(rules)
	return ipRules, domainRules, nil
}

// ---- physical network ------------------------------------------------------

type geoNetworkInfo struct {
	dns  []netip.AddrPort
	ipv6 bool
}

var geoNetwork atomic.Pointer[geoNetworkInfo]

// SetGeoNetwork describes the network below the VPN: its comma separated DNS
// servers and whether it can reach IPv6 destinations.
func SetGeoNetwork(servers string, hasIPv6 bool) {
	info := &geoNetworkInfo{ipv6: hasIPv6}
	for _, value := range strings.Split(servers, ",") {
		value = strings.TrimSpace(value)
		server, err := netip.ParseAddrPort(value)
		if err != nil {
			addr, aerr := netip.ParseAddr(value)
			if aerr != nil {
				continue
			}
			server = netip.AddrPortFrom(addr, 53)
		}
		if !slices.Contains(adBlockVirtualDNS[:], server.Addr()) && len(info.dns) < 4 {
			info.dns = append(info.dns, server)
		}
	}
	geoNetwork.Store(info)
}

// ---- addresses learned from DNS answers ------------------------------------

type learnedSet struct {
	mu    sync.Mutex
	until map[netip.Addr]time.Time
}

var geoLearned learnedSet

func (s *learnedSet) add(ip netip.Addr, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.until) >= geoMaxLearned {
		for addr, until := range s.until {
			if now.After(until) {
				delete(s.until, addr)
			}
		}
		if len(s.until) >= geoMaxLearned {
			clear(s.until)
		}
	}
	if s.until == nil {
		s.until = map[netip.Addr]time.Time{}
	}
	s.until[ip] = now.Add(min(max(ttl, geoMinLearnTTL), geoMaxLearnTTL))
}

func (s *learnedSet) has(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.until[ip]
	return ok && time.Now().Before(until)
}

func (s *learnedSet) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.until)
}

// geoDirectIP reports whether a new connection to ip should bypass the tunnel.
func geoDirectIP(ip netip.Addr) bool {
	rules := geoLive.Load()
	if rules == nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() {
		if network := geoNetwork.Load(); network == nil || !network.ipv6 {
			return false
		}
	}
	return rules.matchIP(ip) || geoLearned.has(ip)
}

// geoDial opens a socket on the physical network. Tests replace it.
var geoDial = func(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}

// ---- DNS -------------------------------------------------------------------

// dnsStatusReply answers a question without records. question is header plus
// question section.
func dnsStatusReply(question []byte, rcode byte) []byte {
	msg := append([]byte(nil), question...)
	msg[2] = 0x80 | msg[2]&0x01
	msg[3] = 0x80 | rcode
	clear(msg[6:12])
	return msg
}

func skipDNSName(msg []byte, i int) (int, bool) {
	for i < len(msg) {
		n := int(msg[i])
		switch {
		case n == 0:
			return i + 1, true
		case n&0xc0 == 0xc0:
			return i + 2, i+2 <= len(msg)
		case n > 63:
			return 0, false
		}
		i += n + 1
	}
	return 0, false
}

// learnDNSAnswers remembers the addresses of a matched name, so that the
// connections which follow are routed like the name.
func learnDNSAnswers(msg []byte) {
	if len(msg) < 12 {
		return
	}
	questions := int(binary.BigEndian.Uint16(msg[4:]))
	answers := int(binary.BigEndian.Uint16(msg[6:]))
	i := 12
	var ok bool
	for range questions {
		if i, ok = skipDNSName(msg, i); !ok {
			return
		}
		i += 4
	}
	for range answers {
		if i, ok = skipDNSName(msg, i); !ok || i+10 > len(msg) {
			return
		}
		kind := binary.BigEndian.Uint16(msg[i:])
		ttl := time.Duration(binary.BigEndian.Uint32(msg[i+4:])) * time.Second
		size := int(binary.BigEndian.Uint16(msg[i+8:]))
		i += 10
		if i+size > len(msg) {
			return
		}
		if (kind == 1 && size == 4) || (kind == 28 && size == 16) {
			if ip, ok := netip.AddrFromSlice(msg[i : i+size]); ok && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				geoLearned.add(ip, ttl)
			}
		}
		i += size
	}
}

// exchangeDNS asks the physical network's resolvers in order.
func exchangeDNS(servers []netip.AddrPort, query []byte) []byte {
	for _, server := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), geoDNSTimeout)
		conn, err := geoDial(ctx, "udp", server.String())
		cancel()
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(geoDNSTimeout))
		if _, err := conn.Write(query); err == nil {
			buf := make([]byte, 4096)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					break
				}
				if n >= 12 && buf[0] == query[0] && buf[1] == query[1] && buf[2]&0x80 != 0 {
					conn.Close()
					return buf[:n]
				}
			}
		}
		conn.Close()
	}
	return nil
}

// ---- per TUN attachment ----------------------------------------------------

type geoFlowKey struct {
	proto uint8
	sport uint16
	dst   netip.AddrPort
}

// geoFlow keeps a connection on the path it started on. A direct TCP flow is
// held open while its relay runs; other entries expire.
type geoFlow struct {
	direct  bool
	open    bool
	expires time.Time
}

// geoSplit belongs to one TUN attachment. All methods accept a nil receiver.
type geoSplit struct {
	writeTun func([]byte)
	mtu      int

	mu      sync.Mutex
	flows   map[geoFlowKey]*geoFlow
	tracked atomic.Int32 // len(flows), for the lock free idle path
	relay   *directStack // created for the first direct packet
	closed  bool

	lookups chan struct{}
}

func newGeoSplit(mtu int, writeTun func([]byte)) *geoSplit {
	if mtu < 1280 {
		mtu = 1280
	}
	return &geoSplit{
		writeTun: writeTun,
		mtu:      mtu,
		flows:    map[geoFlowKey]*geoFlow{},
		lookups:  make(chan struct{}, 64),
	}
}

// Uplink takes over a packet read from the TUN that must not enter the tunnel.
// The packet is copied before Uplink returns.
func (g *geoSplit) Uplink(pkt []byte) bool {
	if g == nil {
		return false
	}
	rules := geoLive.Load()
	if rules == nil && g.tracked.Load() == 0 {
		return false
	}
	p, ok := parseIPPacket(pkt)
	if !ok || (p.proto != protoTCP && p.proto != protoUDP) {
		return false
	}
	if p.later { // later IPv4 fragments have no ports and follow the address
		return p.proto == protoUDP && geoDirectIP(p.dst) && g.forward(pkt, p.v6)
	}
	sport, dport, ok := p.ports()
	if !ok {
		return false
	}
	if p.proto == protoUDP && dport == 53 && !p.fragment {
		if blocked, handled := g.resolve(rules, pkt, p); blocked {
			return false // the ad blocker answers it
		} else if handled {
			return true
		}
	}
	return g.route(p, sport, dport) && g.forward(pkt, p.v6)
}

// resolve answers a query for a matched name from the physical network, so that
// its CDN returns servers near the phone.
func (g *geoSplit) resolve(rules *geoRules, pkt []byte, p ipPacket) (blocked, handled bool) {
	if rules == nil || len(p.l4) < 8 {
		return false, false
	}
	length := int(binary.BigEndian.Uint16(p.l4[4:6]))
	if length < 8 || length > len(p.l4) {
		return false, false
	}
	name, qtype, end, ok := parseDNSQuestion(p.l4[8:length])
	if !ok {
		return false, false
	}
	if adRules.Load().blocked(name) {
		return true, false
	}
	network := geoNetwork.Load()
	if network == nil || len(network.dns) == 0 || !rules.matchDomain(name) {
		return false, false
	}
	copied := slices.Clone(pkt)
	req, ok := parseIPPacket(copied)
	if !ok {
		return false, false
	}
	query := req.l4[8:length]
	// Without IPv6 below the VPN an AAAA answer only delays the connection.
	if qtype == 28 && !network.ipv6 {
		g.writeTun(udpReply(req, dnsStatusReply(query[:end], 0)))
		return false, true
	}
	select {
	case g.lookups <- struct{}{}:
	default:
		return false, false // overloaded: let the tunnel resolve it
	}
	go func() {
		defer func() { <-g.lookups }()
		answer := exchangeDNS(network.dns, query)
		if answer == nil {
			answer = dnsStatusReply(query[:end], 2) // SERVFAIL
		} else {
			learnDNSAnswers(answer)
		}
		g.writeTun(udpReply(req, answer))
	}()
	return false, true
}

// route decides the path of a TCP or UDP packet.
func (g *geoSplit) route(p ipPacket, sport, dport uint16) bool {
	key := geoFlowKey{p.proto, sport, netip.AddrPortFrom(p.dst, dport)}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	flow := g.flows[key]

	if p.proto == protoTCP {
		syn := len(p.l4) >= 14 && p.l4[13]&0x12 == 0x02
		if !syn {
			// Connections that were never claimed stay in the tunnel.
			if flow == nil {
				return false
			}
			if !flow.open && flow.expires.Before(now.Add(time.Minute)) {
				flow.expires = now.Add(time.Minute)
			}
			return flow.direct
		}
		if !geoDirectIP(p.dst) {
			if flow != nil && !flow.open {
				g.drop(key)
			}
			return flow != nil && flow.open && flow.direct
		}
		if flow == nil {
			if !g.room(now) {
				return false
			}
			flow = &geoFlow{direct: true}
			g.add(key, flow)
		}
		if !flow.open {
			flow.expires = now.Add(2 * time.Minute)
		}
		return flow.direct
	}

	if flow == nil || now.After(flow.expires) {
		direct := geoDirectIP(p.dst)
		// Lookups need no memory: each one stands alone.
		if !direct && dport == 53 {
			return false
		}
		if flow == nil {
			if !g.room(now) {
				return false
			}
			flow = &geoFlow{}
			g.add(key, flow)
		}
		flow.direct = direct
	}
	flow.expires = now.Add(geoUDPIdle)
	return flow.direct
}

func (g *geoSplit) add(key geoFlowKey, flow *geoFlow) {
	g.flows[key] = flow
	g.tracked.Store(int32(len(g.flows)))
}

func (g *geoSplit) drop(key geoFlowKey) {
	delete(g.flows, key)
	g.tracked.Store(int32(len(g.flows)))
}

// room makes space in the flow table. Called with g.mu held.
func (g *geoSplit) room(now time.Time) bool {
	if len(g.flows) < geoMaxFlows {
		return true
	}
	for key, flow := range g.flows {
		if !flow.open && (now.After(flow.expires) || !flow.direct) {
			g.drop(key)
		}
	}
	return len(g.flows) < geoMaxFlows
}

func (g *geoSplit) setOpen(key geoFlowKey, open bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if flow := g.flows[key]; flow != nil {
		flow.open = open
		// Late FIN and ACK packets still belong to the relay.
		flow.expires = time.Now().Add(time.Minute)
	}
}

func (g *geoSplit) forward(pkt []byte, v6 bool) bool {
	g.mu.Lock()
	if g.relay == nil && !g.closed {
		relay, err := newDirectStack(g)
		if err == nil {
			g.relay = relay
		}
	}
	relay := g.relay
	g.mu.Unlock()
	if relay == nil {
		return false
	}
	relay.inject(pkt, v6)
	return true
}

func (g *geoSplit) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.closed = true
	relay := g.relay
	g.relay = nil
	g.mu.Unlock()
	if relay != nil {
		relay.close()
	}
}

// ---- direct netstack -------------------------------------------------------

// directStack terminates the matched TCP and UDP flows and relays them through
// sockets on the physical network.
type directStack struct {
	owner  *geoSplit
	stack  *stack.Stack
	link   *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	open   map[io.Closer]struct{}
	closed bool

	tcp, udp atomic.Int32
}

func newDirectStack(owner *geoSplit) (*directStack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(1024, uint32(owner.mtu), "")
	if err := s.CreateNIC(geoNIC, link); err != nil {
		s.Close()
		return nil, fmt.Errorf("create direct netstack: %s", err)
	}
	// Accept packets for any destination and answer from that address.
	if err := s.SetPromiscuousMode(geoNIC, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("direct netstack: %s", err)
	}
	if err := s.SetSpoofing(geoNIC, true); err != nil {
		s.Close()
		return nil, fmt.Errorf("direct netstack: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: geoNIC},
		{Destination: header.IPv6EmptySubnet, NIC: geoNIC},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	ctx, cancel := context.WithCancel(context.Background())
	d := &directStack{owner: owner, stack: s, link: link, ctx: ctx, cancel: cancel, open: map[io.Closer]struct{}{}}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, d.acceptTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, d.acceptUDP).HandlePacket)

	go func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			owner.writeTun(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	}()
	return d, nil
}

func (d *directStack) inject(pkt []byte, v6 bool) {
	protocol := ipv4.ProtocolNumber
	if v6 {
		protocol = ipv6.ProtocolNumber
	}
	buffered := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	d.link.InjectInbound(protocol, buffered)
	buffered.DecRef()
}

// track registers a connection so that close can end its relay.
func (d *directStack) track(c io.Closer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.open[c] = struct{}{}
	return true
}

func (d *directStack) untrack(c io.Closer) {
	d.mu.Lock()
	delete(d.open, c)
	d.mu.Unlock()
	_ = c.Close()
}

func flowTarget(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(ip, id.LocalPort), ok
}

// acceptTCP runs on its own goroutine. The app's handshake completes only after
// the real server accepted the connection.
func (d *directStack) acceptTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	target, ok := flowTarget(id)
	if !ok || d.tcp.Add(1) > geoMaxTCP {
		if ok {
			d.tcp.Add(-1)
		}
		r.Complete(true)
		return
	}
	defer d.tcp.Add(-1)
	key := geoFlowKey{protoTCP, id.RemotePort, target}
	d.owner.setOpen(key, true)
	defer d.owner.setOpen(key, false)

	ctx, cancel := context.WithTimeout(d.ctx, geoDialTimeout)
	upstream, err := geoDial(ctx, "tcp", target.String())
	cancel()
	if err != nil {
		r.Complete(true)
		return
	}
	if !d.track(upstream) {
		upstream.Close()
		r.Complete(true)
		return
	}
	defer d.untrack(upstream)

	var queue waiter.Queue
	endpoint, tcpErr := r.CreateEndpoint(&queue)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	app := gonet.NewTCPConn(&queue, endpoint)
	if !d.track(app) {
		app.Close()
		return
	}
	defer d.untrack(app)
	relayBidirectional(app, app, upstream)
}

// acceptUDP runs on the packet's goroutine and must not block.
func (d *directStack) acceptUDP(r *udp.ForwarderRequest) {
	target, ok := flowTarget(r.ID())
	if !ok || d.udp.Load() >= geoMaxUDP {
		return
	}
	var queue waiter.Queue
	endpoint, err := r.CreateEndpoint(&queue)
	if err != nil {
		return
	}
	app := gonet.NewUDPConn(&queue, endpoint)
	if !d.track(app) {
		app.Close()
		return
	}
	d.udp.Add(1)
	go d.relayUDP(app, target)
}

func (d *directStack) relayUDP(app net.Conn, target netip.AddrPort) {
	defer d.udp.Add(-1)
	defer d.untrack(app)
	ctx, cancel := context.WithTimeout(d.ctx, geoDialTimeout)
	upstream, err := geoDial(ctx, "udp", target.String())
	cancel()
	if err != nil || !d.track(upstream) {
		if err == nil {
			upstream.Close()
		}
		return
	}
	defer d.untrack(upstream)

	// The flow ends when neither direction has carried anything for a while.
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	pump := func(to, from net.Conn) {
		defer to.Close()
		defer from.Close()
		buf := make([]byte, 16<<10)
		for {
			_ = from.SetReadDeadline(time.Now().Add(geoUDPIdle))
			n, err := from.Read(buf)
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() &&
					time.Since(time.Unix(0, last.Load())) < geoUDPIdle {
					continue
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := to.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(upstream, app)
	}()
	pump(app, upstream)
	<-done
}

func (d *directStack) close() {
	d.mu.Lock()
	d.closed = true
	open := d.open
	d.open = map[io.Closer]struct{}{}
	d.mu.Unlock()
	d.cancel()
	for c := range open {
		_ = c.Close()
	}
	d.link.Close()
	d.stack.Close()
}

// ---- hooks -----------------------------------------------------------------

// tunFilter is what every TUN attachment consults: regional routing first, then
// the ad blocker. All methods accept a nil receiver.
type tunFilter struct {
	dns *dnsFilter // nil unless Android was given the virtual resolvers
	geo *geoSplit
}

func newTunFilter(mtu int, writeTun func([]byte)) *tunFilter {
	return &tunFilter{dns: newDNSFilter(), geo: newGeoSplit(mtu, writeTun)}
}

// Uplink has the contract of dnsFilter.Uplink.
func (f *tunFilter) Uplink(pkt []byte) (reply []byte, drop bool) {
	if f == nil {
		return nil, false
	}
	if f.geo.Uplink(pkt) {
		return nil, true
	}
	return f.dns.Uplink(pkt)
}

func (f *tunFilter) Downlink(pkt []byte) {
	if f != nil {
		f.dns.Downlink(pkt)
	}
}

func (f *tunFilter) Close() {
	if f != nil {
		f.geo.Close()
	}
}

// geoDialTunnel gives LAN proxy clients the routing that apps on the phone get.
// handled is false when the caller should dial through the tunnel itself.
func geoDialTunnel(ctx context.Context, mux *TunnelMux, network, address string) (conn net.Conn, handled bool, err error) {
	rules := geoLive.Load()
	if rules == nil {
		return nil, false, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, false, nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !geoDirectIP(ip) {
			return nil, false, nil
		}
		conn, err = geoDial(ctx, network, address)
		return conn, true, err
	}
	if rules.matchDomain(strings.ToLower(strings.TrimSuffix(host, "."))) {
		conn, err = geoDial(ctx, network, address)
		return conn, true, err
	}
	// An unlisted name is judged by the address the tunnel resolves it to.
	lookup, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ips, err := mux.resolver.LookupHost(lookup, host)
	if err != nil {
		return nil, false, nil
	}
	for _, value := range ips {
		if ip, err := netip.ParseAddr(value); err == nil && ip.Unmap().Is4() && geoDirectIP(ip) {
			conn, err = geoDial(ctx, network, net.JoinHostPort(value, port))
			return conn, true, err
		}
	}
	return nil, false, nil
}
