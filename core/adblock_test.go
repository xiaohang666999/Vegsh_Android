package main

import (
	"context"
	"encoding/binary"
	"errors"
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

func withAdBlock(t *testing.T, rules, upstreams string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAdBlockRules(path); err != nil {
		t.Fatal(err)
	}
	SetAdBlockDNS(upstreams)
	t.Cleanup(func() {
		_, _ = LoadAdBlockRules("")
		SetAdBlockDNS("")
	})
}

func TestAdRulesMatching(t *testing.T) {
	set, err := parseAdRules(strings.NewReader(`#TITLE=sample
! adblock comment
ads.example.com
Tracker.Example.NET.
0.0.0.0 hosts.example.org # trailing comment
192.0.2.1 not-a-hosts-sink.example.org
1.2.3.4
com
bad_/chars.com
ads.example.com
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.hashes) != 3 {
		t.Fatalf("rules = %d, want 3", len(set.hashes))
	}
	for name, want := range map[string]bool{
		"ads.example.com":              true,
		"a.b.ads.example.com":          true,
		"tracker.example.net":          true,
		"hosts.example.org":            true,
		"example.com":                  false,
		"badads.example.com":           false,
		"not-a-hosts-sink.example.org": false,
		"com":                          false,
		"cp.cloudflare.com":            false,
		"ads.example.com.evil.invalid": false,
		"ads.example.com.":             true,
		"":                             false,
	} {
		if got := set.blocked(name); got != want {
			t.Errorf("blocked(%q) = %v", name, got)
		}
	}
}

func TestAdBlockRuleFileLifecycle(t *testing.T) {
	if _, err := LoadAdBlockRules(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.txt")
	_ = os.WriteFile(empty, []byte("# nothing\n"), 0o600)
	if _, err := LoadAdBlockRules(empty); err == nil {
		t.Fatal("empty rules accepted")
	}
	withAdBlock(t, "ads.example.com\n", "1.1.1.1,8.8.8.8")
	if !adBlocksHost("ADS.example.com") || adBlocksHost("192.0.2.1") {
		t.Fatal("host matching")
	}
	if n, err := LoadAdBlockRules(""); n != 0 || err != nil || adBlocksHost("ads.example.com") {
		t.Fatal("unloading did not stop blocking")
	}
}

func TestSetAdBlockDNS(t *testing.T) {
	defer SetAdBlockDNS("")
	SetAdBlockDNS(" 10.2.0.1 , bogus, 2606:4700::1111, 1.1.1.1, 9.9.9.9")
	f := newDNSFilter()
	want := []netip.Addr{netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("1.1.1.1")}
	if f == nil || !slices.Equal(f.upstream, want) {
		t.Fatalf("upstreams = %v", f)
	}
	SetAdBlockDNS("")
	if newDNSFilter() != nil {
		t.Fatal("filter still active")
	}
	// A nil filter must be transparent.
	var off *dnsFilter
	if reply, drop := off.Uplink([]byte{0x45}); reply != nil || drop {
		t.Fatal("nil filter touched a packet")
	}
	off.Downlink([]byte{0x45})
}

func dnsQuery(name string, qtype uint16) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	return binary.BigEndian.AppendUint16(msg, 1)
}

func TestParseDNSQuestionRejectsMalformed(t *testing.T) {
	good := dnsQuery("A.Example.COM", 1)
	name, qtype, end, ok := parseDNSQuestion(good)
	if !ok || name != "a.example.com" || qtype != 1 || end != len(good) {
		t.Fatal(name, qtype, end, ok)
	}
	for i := range good {
		if _, _, _, ok := parseDNSQuestion(good[:i]); ok {
			t.Fatalf("truncated query of %d bytes accepted", i)
		}
	}
	response := append([]byte(nil), good...)
	response[2] |= 0x80
	pointer := append([]byte(nil), good...)
	pointer[12] = 0xc0
	for _, bad := range [][]byte{response, pointer} {
		if _, _, _, ok := parseDNSQuestion(bad); ok {
			t.Fatal("malformed query accepted")
		}
	}
}

// fakeResolver answers every A question with 93.184.216.34 and echoes TCP.
func fakeResolver(t *testing.T, stack *netstack.Net, address string) chan string {
	t.Helper()
	seen := make(chan string, 64)
	udp, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 53))
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(address), 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			name, qtype, end, ok := parseDNSQuestion(buf[:n])
			if !ok {
				continue
			}
			seen <- name
			answer := dnsSinkholeAnswer(buf[:end], qtype)
			if qtype == 1 {
				copy(answer[len(answer)-4:], []byte{93, 184, 216, 34})
			}
			_, _ = udp.WriteTo(answer, from)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				n, err := c.Read(buf)
				if err == nil {
					_, _ = c.Write(buf[:n])
				}
			}()
		}
	}()
	return seen
}

// The test plays the VPN core: it moves packets between the filtered TUN of an
// "Android" netstack and a netstack holding the real resolvers. Both stacks
// validate IP, UDP and TCP checksums.
func TestAdBlockFiltersTunnelTraffic(t *testing.T) {
	withAdBlock(t, "ads.example.com\n", "1.1.1.1,8.8.8.8")

	phoneTun, phone, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("fd00::2")},
		[]netip.Addr{adBlockVirtualDNS[0]}, 1400)
	if err != nil {
		t.Fatal(err)
	}
	remoteTun, remote, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")},
		nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	seen := fakeResolver(t, remote, "1.1.1.1")
	seenSecond := fakeResolver(t, remote, "8.8.8.8")
	seenOther := fakeResolver(t, remote, "9.9.9.9")

	filtered := WrapTunWithMux(phoneTun, nil)
	t.Cleanup(func() { _ = filtered.Close(); _ = remoteTun.Close() })
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		for {
			if n, err := filtered.Read(bufs, sizes, 0); err != nil || n == 0 {
				return
			}
			_, _ = remoteTun.Write([][]byte{append([]byte(nil), bufs[0][:sizes[0]]...)}, 0)
		}
	}()
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		for {
			if _, err := remoteTun.Read(bufs, sizes, 0); err != nil {
				return
			}
			buf := make([]byte, 16+sizes[0])
			copy(buf[16:], bufs[0][:sizes[0]])
			_, _ = filtered.Write([][]byte{buf}, 16)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lookup := func(server, name string) []string {
		t.Helper()
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return phone.DialContext(ctx, network, server)
		}}
		ips, err := resolver.LookupHost(ctx, name+".")
		if err != nil {
			t.Fatalf("lookup %s via %s: %v", name, server, err)
		}
		slices.Sort(ips)
		return ips
	}
	count := func(ch chan string) (n int) {
		for {
			select {
			case <-ch:
				n++
			case <-time.After(100 * time.Millisecond):
				return n
			}
		}
	}

	// Blocked through either virtual resolver, and through a hardcoded one.
	// IPv6 replies are covered by TestAdBlockIPv6Reply.
	for _, server := range []string{"198.18.0.53:53", "198.18.0.54:53", "9.9.9.9:53"} {
		if ips := lookup(server, "banner.ads.example.com"); !slices.Equal(ips, []string{"0.0.0.0", "::"}) {
			t.Fatalf("%s: blocked name resolved to %v", server, ips)
		}
	}
	if a, b, c := count(seen), count(seenSecond), count(seenOther); a+b+c != 0 {
		t.Fatalf("blocked queries reached a resolver: %d %d %d", a, b, c)
	}
	if adBlocked.Load() == 0 {
		t.Fatal("blocked queries not counted")
	}

	// Allowed names are redirected to the matching resolver and back.
	if ips := lookup("198.18.0.53:53", "allowed.example.org"); !slices.Contains(ips, "93.184.216.34") {
		t.Fatalf("allowed name resolved to %v", ips)
	}
	if count(seen) == 0 || count(seenSecond) != 0 {
		t.Fatal("first virtual resolver must map to the first upstream")
	}
	if ips := lookup("198.18.0.54:53", "allowed.example.org"); !slices.Contains(ips, "93.184.216.34") {
		t.Fatalf("allowed name resolved to %v", ips)
	}
	if count(seenSecond) == 0 || count(seen) != 0 {
		t.Fatal("second virtual resolver must map to the second upstream")
	}
	// Other resolvers are left alone.
	if ips := lookup("9.9.9.9:53", "allowed.example.org"); !slices.Contains(ips, "93.184.216.34") {
		t.Fatalf("allowed name resolved to %v", ips)
	}
	if count(seenOther) == 0 {
		t.Fatal("direct resolver was not reached")
	}

	// TCP fallback on port 53 works through the redirect.
	conn, err := phone.DialContext(ctx, "tcp", "198.18.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := conn.Read(reply); err != nil || string(reply) != "hello" {
		t.Fatal("TCP redirect:", string(reply), err)
	}

	// DNS-over-TLS probes are refused at once, not left to time out.
	start := time.Now()
	probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer probeCancel()
	if c, err := phone.DialContext(probeCtx, "tcp", "198.18.0.53:853"); err == nil {
		c.Close()
		t.Fatal("DoT probe was accepted")
	} else if errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatal("DoT probe was not reset:", err)
	}
}

func TestAdBlockIPv6Reply(t *testing.T) {
	withAdBlock(t, "ads.example.com\n", "1.1.1.1")
	query := dnsQuery("ads.example.com", 28)
	src, dst := netip.MustParseAddr("fd00::2").As16(), netip.MustParseAddr("2606:4700:4700::1111").As16()
	pkt := make([]byte, 48+len(query))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:], uint16(8+len(query)))
	pkt[6], pkt[7] = protoUDP, 64
	copy(pkt[8:], src[:])
	copy(pkt[24:], dst[:])
	binary.BigEndian.PutUint16(pkt[40:], 40000)
	binary.BigEndian.PutUint16(pkt[42:], 53)
	binary.BigEndian.PutUint16(pkt[44:], uint16(8+len(query)))
	copy(pkt[48:], query)

	reply, drop := newDNSFilter().Uplink(pkt)
	if !drop || len(reply) == 0 {
		t.Fatal("blocked IPv6 query passed")
	}
	p, ok := parseIPPacket(reply)
	if !ok || !p.v6 || p.src != netip.AddrFrom16(dst) || p.dst != netip.AddrFrom16(src) {
		t.Fatal("reply addresses", p)
	}
	if sport, dport, _ := p.ports(); sport != 53 || dport != 40000 {
		t.Fatal("reply ports", sport, dport)
	}
	// A correct checksum makes the sum over pseudo header and segment vanish.
	if transportChecksum(reply, protoUDP, p.l4) != 0 {
		t.Fatal("bad IPv6 UDP checksum")
	}
}

func TestConnectivityDefaultsRequire204(t *testing.T) {
	target, err := parseConnectivityURL("")
	if err != nil {
		t.Fatal(err)
	}
	if !target.stock || target.secure || target.host != "cp.cloudflare.com" || target.port != "80" {
		t.Fatalf("default target = %+v", target)
	}
	for status, want := range map[string]bool{
		"HTTP/1.1 204 No Content\r\n":  true,
		"HTTP/1.1 200 OK\r\n":          false,
		"HTTP/1.1 302 Found\r\n":       false,
		"HTTP/1.1 503 Unavailable\r\n": false,
	} {
		client, server := net.Pipe()
		go func() {
			buf := make([]byte, 1024)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte(status))
			server.Close()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := target.check(ctx, client, time.Now(), true)
		cancel()
		if (err == nil) != want {
			t.Errorf("%q: err = %v", status, err)
		}
	}
	// The strict lookup must not hide a DNS failure behind the fallback address.
	broken := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no dns")
	}}
	if ip, err := target.lookup(context.Background(), broken); err == nil {
		t.Fatal("strict lookup returned", ip)
	}
	if ip, err := target.resolve(context.Background(), broken); err != nil || ip != defaultConnectivityFallbackIP {
		t.Fatal("verification fallback", ip, err)
	}
}
