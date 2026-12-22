package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

func protoBytes(num int, value []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(num<<3|2))
	b = binary.AppendUvarint(b, uint64(len(value)))
	return append(b, value...)
}

func protoVarint(num int, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, uint64(num<<3)), value)
}

// testGeoSite builds a dlc.dat with a "CN" category and an unrelated one.
func testGeoSite() []byte {
	domain := func(kind uint64, value string) []byte {
		return protoBytes(2, append(protoVarint(1, kind), protoBytes(2, []byte(value))...))
	}
	category := func(name string, domains ...[]byte) []byte {
		body := protoBytes(1, []byte(name))
		for _, d := range domains {
			body = append(body, d...)
		}
		return protoBytes(1, body)
	}
	data := category("CATEGORY-PT", domain(2, "tracker.example"))
	return append(data, category("CN",
		domain(2, "cn"), domain(2, "example.com"), domain(3, "exact.example.org"),
		domain(0, "keyword"), domain(1, `^re[0-9]+\.example\.net$`))...)
}

// loadTestRoute turns routing on for 203.0.113.0/24 and 2001:db8::/32.
func loadTestRoute(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	ips := filepath.Join(dir, "ip.txt")
	site := filepath.Join(dir, "dlc.dat")
	if err := os.WriteFile(ips, []byte("# test\n203.0.113.0/24\n2001:db8::/32\n192.168.0.0/16\n0.0.0.0/0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(site, testGeoSite(), 0o600); err != nil {
		t.Fatal(err)
	}
	config := `{"ipFiles":["` + ips + `"],"geosite":"` + site + `","categories":["cn"]}`
	ipRules, domainRules, err := LoadGeoRoute(config)
	if err != nil || ipRules != 3 || domainRules != 5 {
		t.Fatalf("load: %d %d %v", ipRules, domainRules, err)
	}
	t.Cleanup(func() {
		_, _, _ = LoadGeoRoute("")
		geoNetwork.Store(nil)
	})
}

func TestGeoRulesMatching(t *testing.T) {
	loadTestRoute(t)
	rules := geoLive.Load()
	for name, want := range map[string]bool{
		"cn": true, "www.gov.cn": true, "example.com": true, "a.b.example.com": true,
		"notexample.com": false, "exact.example.org": true, "sub.exact.example.org": false,
		"has-keyword.io": true, "re12.example.net": true, "re.example.net": false,
		"tracker.example": false, "cn.example.net": false,
	} {
		if rules.matchDomain(name) != want {
			t.Errorf("matchDomain(%q) = %v", name, !want)
		}
	}
	SetGeoNetwork("192.0.2.1", false)
	for address, want := range map[string]bool{
		"203.0.113.0": true, "203.0.113.255": true, "203.0.112.255": false, "203.0.114.0": false,
		"192.168.1.1": false, // private addresses never leave the tunnel
		"8.8.8.8":     false, // the default route in the file was ignored
		"2001:db8::1": false, // no IPv6 below the VPN
	} {
		if got := geoDirectIP(netip.MustParseAddr(address)); got != want {
			t.Errorf("geoDirectIP(%s) = %v", address, got)
		}
	}
	SetGeoNetwork("192.0.2.1,fe80::1%wlan0,198.18.0.53,bad", true)
	if n := len(geoNetwork.Load().dns); n != 2 {
		t.Fatalf("resolvers: %d", n)
	}
	if !geoDirectIP(netip.MustParseAddr("2001:db8::1")) || geoDirectIP(netip.MustParseAddr("2001:db9::1")) {
		t.Error("IPv6 rules")
	}
	if _, _, err := LoadGeoRoute(""); err != nil || geoLive.Load() != nil || geoDirectIP(netip.MustParseAddr("203.0.113.1")) {
		t.Error("routing should be off")
	}
}

func TestGeoRangesMerge(t *testing.T) {
	r := &geoRules{}
	if err := r.addCIDRs(strings.NewReader("10.0.1.0/24\n10.0.0.0/16\n10.1.0.0/16\n::/1\n1.2.3.4\nnonsense\n")); err != nil {
		t.Fatal(err)
	}
	r.sortRanges()
	if len(r.ranges) != 4 {
		t.Fatalf("ranges: %v", r.ranges)
	}
	for address, want := range map[string]bool{"10.0.200.1": true, "10.1.255.255": true, "10.2.0.0": false, "1.2.3.4": true, "1.2.3.5": false, "::2": true, "fe80::1": false, "255.0.0.1": false} {
		if r.matchIP(netip.MustParseAddr(address)) != want {
			t.Errorf("matchIP(%s) = %v", address, !want)
		}
	}
}

func TestGeoLoadKeepsRulesOnError(t *testing.T) {
	loadTestRoute(t)
	before := geoLive.Load()
	for _, config := range []string{`{`, `{"ipFiles":["/missing"]}`} {
		if _, _, err := LoadGeoRoute(config); err == nil {
			t.Errorf("%s: expected an error", config)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.dat")
	_ = os.WriteFile(bad, []byte{0x0a, 0xff}, 0o600)
	ips := filepath.Join(t.TempDir(), "ip.txt")
	_ = os.WriteFile(ips, []byte("203.0.113.0/24\n"), 0o600)
	if _, _, err := LoadGeoRoute(`{"ipFiles":["` + ips + `"],"geosite":"` + bad + `","categories":["cn"]}`); err == nil {
		t.Error("truncated geosite accepted")
	}
	if geoLive.Load() != before {
		t.Error("rules were replaced after an error")
	}
}

// geoHarness plays Android: a netstack whose packets go through a geoSplit.
type geoHarness struct {
	net    *netstack.Net
	split  *geoSplit
	passed chan []byte // packets left for the tunnel
}

func newGeoHarness(t *testing.T) *geoHarness {
	t.Helper()
	device, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	h := &geoHarness{net: tnet, passed: make(chan []byte, 64)}
	h.split = newGeoSplit(1280, func(pkt []byte) { _, _ = device.Write([][]byte{slices.Clone(pkt)}, 0) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		bufs, sizes := [][]byte{make([]byte, 65535)}, []int{0}
		for {
			if _, err := device.Read(bufs, sizes, 0); err != nil {
				return
			}
			if pkt := bufs[0][:sizes[0]]; !h.split.Uplink(pkt) {
				select {
				case h.passed <- slices.Clone(pkt):
				default:
				}
			}
		}
	}()
	t.Cleanup(func() {
		h.split.Close()
		_ = device.Close()
		<-done
	})
	return h
}

// redirectGeoDial sends every direct connection to a local test server.
func redirectGeoDial(t *testing.T, tcpAddr, udpAddr string) chan string {
	t.Helper()
	dialed := make(chan string, 16)
	original := geoDial
	geoDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		target := tcpAddr
		if network == "udp" {
			target = udpAddr
		}
		if strings.HasPrefix(address, "127.0.0.1:") {
			target = address
		} else {
			dialed <- network + " " + address
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, target)
	}
	t.Cleanup(func() { geoDial = original })
	return dialed
}

func echoServers(t *testing.T) (tcpAddr, udpAddr string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		packets.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = packets.WriteTo(buf[:n], from)
		}
	}()
	return listener.Addr().String(), packets.LocalAddr().String()
}

func echo(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = conn.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(payload) {
		t.Fatalf("echo: %d bytes, %v", len(payload), err)
	}
}

func TestGeoDirectTCPAndUDP(t *testing.T) {
	loadTestRoute(t)
	dialed := redirectGeoDial(t, "", "")
	tcpAddr, udpAddr := echoServers(t)
	redirected := redirectGeoDial(t, tcpAddr, udpAddr)
	_ = dialed
	h := newGeoHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := h.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("203.0.113.10:443"))
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, []byte(strings.Repeat("direct tcp ", 30000))) // many segments both ways
	if got := <-redirected; got != "tcp 203.0.113.10:443" {
		t.Fatalf("dialed %s", got)
	}

	datagrams, err := h.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.10:4000"))
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	for _, message := range []string{"first", "second", strings.Repeat("x", 1200)} {
		echo(t, datagrams, []byte(message))
	}
	if got := <-redirected; got != "udp 203.0.113.10:4000" {
		t.Fatalf("dialed %s", got)
	}
	if len(h.passed) != 0 {
		t.Fatal("matched packets reached the tunnel")
	}

	// Turning routing off does not cut connections that are already direct.
	_, _, _ = LoadGeoRoute("")
	echo(t, conn, []byte("still direct"))
	echo(t, datagrams, []byte("still direct"))
	conn.Close()

	// New connections and unmatched addresses stay in the tunnel.
	for _, target := range []string{"203.0.113.11:80", "198.51.100.1:80"} {
		short, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
		if c, err := h.net.DialContextTCPAddrPort(short, netip.MustParseAddrPort(target)); err == nil {
			c.Close()
			t.Fatalf("%s should not connect", target)
		}
		stop()
		select {
		case pkt := <-h.passed:
			if p, ok := parseIPPacket(pkt); !ok || p.proto != protoTCP {
				t.Fatal("unexpected packet in the tunnel")
			}
		case <-time.After(time.Second):
			t.Fatalf("%s did not reach the tunnel", target)
		}
		for len(h.passed) > 0 {
			<-h.passed
		}
	}
}

func TestGeoRefusedConnection(t *testing.T) {
	loadTestRoute(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := listener.Addr().String()
	listener.Close()
	redirectGeoDial(t, closed, closed)
	h := newGeoHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := h.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("203.0.113.10:81")); err == nil {
		c.Close()
		t.Fatal("expected a reset")
	}
}

func geoQuery(id uint16, name string, qtype uint16) []byte {
	msg := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(append(msg, byte(len(label))), label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	return binary.BigEndian.AppendUint16(msg, 1)
}

// physicalDNS answers every A query with the same address.
func physicalDNS(t *testing.T, answer netip.Addr) string {
	t.Helper()
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { packets.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _, end, ok := parseDNSQuestion(buf[:n])
			if !ok {
				continue
			}
			reply := dnsStatusReply(buf[:end], 0)
			reply[7] = 1
			reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			ip := answer.As4()
			_, _ = packets.WriteTo(append(reply, ip[:]...), from)
		}
	}()
	return packets.LocalAddr().String()
}

func TestGeoDomainRouting(t *testing.T) {
	loadTestRoute(t)
	tcpAddr, udpAddr := echoServers(t)
	dialed := redirectGeoDial(t, tcpAddr, udpAddr)
	learned := netip.MustParseAddr("198.51.100.77") // outside the address list
	SetGeoNetwork(physicalDNS(t, learned), false)
	h := newGeoHarness(t)

	resolver, err := h.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("198.18.0.53:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	ask := func(query []byte) []byte {
		t.Helper()
		_ = resolver.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := resolver.Write(query); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := resolver.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}
	if geoDirectIP(learned) {
		t.Fatal("not learned yet")
	}
	reply := ask(geoQuery(7, "www.example.com", 1))
	if reply[1] != 7 || reply[3]&0x0f != 0 || reply[7] != 1 || !slices.Equal(reply[len(reply)-4:], []byte{198, 51, 100, 77}) {
		t.Fatalf("answer: %x", reply)
	}
	if !geoDirectIP(learned) {
		t.Fatal("answer address was not learned")
	}
	// No IPv6 below the VPN: an empty answer, at once.
	if reply := ask(geoQuery(8, "www.example.com", 28)); reply[1] != 8 || reply[7] != 0 || reply[3]&0x0f != 0 {
		t.Fatalf("AAAA: %x", reply)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := h.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(learned, 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo(t, conn, []byte("learned address"))
	if got := <-dialed; got != "tcp 198.51.100.77:80" {
		t.Fatalf("dialed %s", got)
	}

	// An unlisted name goes to the tunnel.
	if len(h.passed) != 0 {
		t.Fatal("unexpected tunnel packet")
	}
	if _, err := resolver.Write(geoQuery(9, "www.example.org", 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-h.passed:
		if p, ok := parseIPPacket(pkt); !ok || p.dst != adBlockVirtualDNS[0] {
			t.Fatal("unexpected packet")
		}
	case <-time.After(time.Second):
		t.Fatal("unlisted query did not reach the tunnel")
	}
}

// The ad blocker wins over regional routing, also for a matched name.
func TestGeoLeavesBlockedNamesToAdBlock(t *testing.T) {
	loadTestRoute(t)
	rules, err := parseAdRules(strings.NewReader("ads.example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	adRules.Store(rules)
	SetAdBlockDNS("1.1.1.1")
	t.Cleanup(func() {
		adRules.Store(nil)
		SetAdBlockDNS("")
	})
	SetGeoNetwork("127.0.0.1:9", false)
	filter := newTunFilter(1280, func([]byte) { t.Error("regional routing answered a blocked name") })
	defer filter.Close()
	query := geoQuery(3, "ads.example.com", 1)
	udp := binary.BigEndian.AppendUint16(nil, 40000)
	udp = binary.BigEndian.AppendUint16(udp, 53)
	udp = binary.BigEndian.AppendUint16(udp, uint16(8+len(query)))
	udp = append(append(udp, 0, 0), query...)
	pkt := make([]byte, 20+len(udp))
	pkt[0], pkt[8], pkt[9] = 0x45, 64, protoUDP
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	copy(pkt[12:], []byte{10, 0, 0, 2})
	copy(pkt[16:], []byte{198, 18, 0, 53})
	copy(pkt[20:], udp)
	reply, drop := filter.Uplink(pkt)
	if !drop || len(reply) == 0 || !slices.Equal(reply[len(reply)-4:], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected a sinkhole answer, got drop=%v %x", drop, reply)
	}
}

func TestGeoLanProxyDial(t *testing.T) {
	loadTestRoute(t)
	tcpAddr, udpAddr := echoServers(t)
	dialed := redirectGeoDial(t, tcpAddr, udpAddr)
	mux, err := NewTunnelMux("10.0.0.2", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	for address, direct := range map[string]bool{"203.0.113.5:80": true, "www.example.com:443": true, "198.51.100.1:80": false} {
		conn, handled, err := geoDialTunnel(context.Background(), mux, "tcp", address)
		if handled != direct || (direct && err != nil) {
			t.Fatalf("%s: handled=%v err=%v", address, handled, err)
		}
		if direct {
			echo(t, conn, []byte("proxy"))
			conn.Close()
			if got := <-dialed; got != "tcp "+address {
				t.Fatalf("dialed %s", got)
			}
		}
	}
}
