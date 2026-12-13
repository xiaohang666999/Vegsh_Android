package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestWarpProbeBindUsesOneSocketAndStops(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				if host == "::1" {
					t.Skip("no IPv6 loopback")
				}
				t.Fatal(err)
			}
			defer peer.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			b, err := newWarpProbeBind(ctx, peer.LocalAddr().String(), 42, true, cancel)
			if err != nil {
				t.Fatal(err)
			}
			fns, port, err := b.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if len(fns) != 1 || b.BatchSize() != 1 || port == 0 {
				t.Fatal("oversized probe bind")
			}
			ep, err := b.ParseEndpoint(peer.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Send([][]byte{[]byte("out")}, ep); err != nil {
				t.Fatal(err)
			}
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			var pkt [64]byte
			n, src, err := peer.ReadFromUDP(pkt[:])
			if err != nil || string(pkt[:n]) != "out" {
				t.Fatalf("UDP send: %v", err)
			}
			if _, err = peer.WriteToUDP([]byte("in"), src); err != nil {
				t.Fatal(err)
			}
			sizes := make([]int, 1)
			eps := make([]conn.Endpoint, 1)
			read := func() (int, error) { return fns[0]([][]byte{pkt[:]}, sizes, eps) }
			if n, err = read(); n != 1 || err != nil || eps[0] != ep || string(pkt[:sizes[0]]) != "in" {
				t.Fatalf("UDP read: %v", err)
			}
			if !b.waiting.Load() {
				t.Fatal("unauthenticated packet extended the deadline")
			}
			done := make(chan error, 1)
			go func() { _, e := read(); done <- e }()
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("UDP reader survived Close")
			}
			if ctx.Err() != nil || !errors.Is(b.Send([][]byte{[]byte("late")}, ep), net.ErrClosed) {
				t.Fatal("incorrect shutdown")
			}
		})
	}
}

// The only real socket is on loopback. DNS, HTTPS and the region service
// below all exist inside the server's in-memory WireGuard network.
type scanLoopPeer struct{ socket atomic.Pointer[net.UDPConn] }

func (s *scanLoopPeer) BatchSize() int       { return 1 }
func (s *scanLoopPeer) SetMark(uint32) error { return nil }
func (s *scanLoopPeer) ParseEndpoint(string) (conn.Endpoint, error) {
	return nil, conn.ErrWrongEndpointType
}
func (s *scanLoopPeer) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	s.socket.Store(c)
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: from}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}
func (s *scanLoopPeer) Close() error {
	if c := s.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}
func (s *scanLoopPeer) Send(bufs [][]byte, ep conn.Endpoint) error {
	c := s.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	ap := ep.(*conn.StdNetEndpoint).AddrPort
	if !ap.Addr().IsLoopback() {
		return conn.ErrWrongEndpointType
	}
	for _, b := range bufs {
		if _, err := c.WriteToUDPAddrPort(b, ap); err != nil {
			return err
		}
	}
	return nil
}

// Serve one A record without using the machine's DNS or internet connection.
func serveScanDNS(c net.PacketConn, ip netip.Addr) {
	var packet [1500]byte
	for {
		n, from, err := c.ReadFrom(packet[:])
		if err != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(packet[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
		question := q.Questions[0]
		if question.Type == dnsmessage.TypeA && question.Name.String() == "probe.example.com." {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: ip.As4()}}}
		}
		if b, err := m.Pack(); err == nil {
			_, _ = c.WriteTo(b, from)
		}
	}
}

func localScanNetwork(t *testing.T, google, trace http.Handler) WarpScanRequest {
	t.Helper()
	dnsIP, httpsIP := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("192.0.2.12")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{dnsIP, httpsIP}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var priv, pub [2][32]byte
	for i := range priv {
		_, _ = rand.Read(priv[i][:])
		curve25519.ScalarBaseMult(&pub[i], &priv[i])
	}
	bind := &scanLoopPeer{}
	reserved := []byte{4, 7, 2}
	dev := device.NewDevice(tun, NewReservedBind(bind, reserved), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	cfg := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=172.16.0.2/32\n", priv[0], pub[1])
	if err = dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err = dev.Up(); err != nil {
		t.Fatal(err)
	}
	dns, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(dnsIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	go serveScanDNS(dns, httpsIP)
	t.Cleanup(func() { _ = dns.Close() })
	serve := func(ip netip.Addr, port uint16, handler http.Handler) {
		listener, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(ip, port))
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(handler)
		_ = srv.Listener.Close()
		srv.Listener = listener
		if port == 443 {
			srv.StartTLS()
			// Use the httptest certificate's *.example.com SAN. Give this test
			// process its local root; do not disable verification in the app.
			root := filepath.Join(t.TempDir(), "local-root.pem")
			der := srv.Certificate().Raw
			if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SSL_CERT_FILE", root)
		} else {
			srv.Start()
		}
		t.Cleanup(srv.Close)
	}
	serve(httpsIP, 443, google)
	serve(dnsIP, 80, trace)
	return WarpScanRequest{
		ConnectivityURL: "https://probe.example.com/probe?check=1",
		PrivateKey:      base64.StdEncoding.EncodeToString(priv[1][:]), PeerPublicKey: base64.StdEncoding.EncodeToString(pub[0][:]),
		Reserved: reserved, AddressV4: "172.16.0.2", CIDRs: []string{"127.0.0.0/30"}, Ports: []int{bind.socket.Load().LocalAddr().(*net.UDPAddr).Port},
		Concurrency: 2, VerifyConcurrency: 1, TimeoutMs: 500, VerifyTimeoutMs: 3800, VerifyGoogle: true, ProbeColo: true, FastPorts: true,
	}
}

func TestWarpVerifiedBeforeLabel(t *testing.T) {
	for _, mode := range []string{"normal", "cancel", "reject", "cancelPending"} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan struct{})
			gotTrace := make(chan struct{})
			allow := make(chan struct{})
			finish := make(chan struct{})
			releaseGoogle := sync.OnceFunc(func() { close(allow) })
			releaseTrace := sync.OnceFunc(func() { close(finish) })
			req := localScanNetwork(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.Host != "probe.example.com" || r.URL.Path != "/probe" || r.URL.RawQuery != "check=1" || r.TLS.ServerName != "probe.example.com" {
					t.Error("unexpected connectivity check")
				}
				close(entered)
				select {
				case <-allow:
				case <-r.Context().Done():
					return
				}
				if mode == "reject" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(gotTrace)
				select {
				case <-finish:
				case <-r.Context().Done():
					return
				}
				_, _ = io.WriteString(w, "colo=SIN\n")
			}))
			defer releaseTrace()
			defer releaseGoogle()
			data, _ := json.Marshal(req)
			done := make(chan string, 1)
			go func() { done <- RunWarpScan(string(data)) }()
			defer CancelWarpScan(0)
			read := func(s string) WarpScanProgress {
				t.Helper()
				var p WarpScanProgress
				if err := json.Unmarshal([]byte(s), &p); err != nil {
					t.Fatal(err)
				}
				return p
			}
			select {
			case <-entered:
			case result := <-done:
				t.Fatalf("verification did not reach HTTPS: %s", result)
			case <-time.After(5 * time.Second):
				t.Fatal("no encrypted HTTPS request")
			}
			// A label must not block TLS, and completing TCP alone is not a
			// valid Google result. Both requests must share the same device.
			select {
			case <-gotTrace:
			case result := <-done:
				t.Fatalf("missing region check: %s", result)
			case <-time.After(time.Second):
				t.Fatal("region lookup is serialized behind HTTPS")
			}
			if p := read(GetWarpScanProgressJSON()); !p.Scanning || p.Found != 0 || len(p.Nodes) != 0 {
				t.Fatalf("published without Google result: %+v", p)
			}
			if mode == "cancelPending" {
				CancelWarpScan(0)
			} else {
				releaseGoogle()
			}
			var rev int64
			if mode != "reject" && mode != "cancelPending" {
				deadline := time.Now().Add(350 * time.Millisecond)
				for scanFoundCount.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				p := read(warpScanProgressSince(0))
				if !p.Scanning || p.Found != 1 || len(p.Nodes) != 1 || p.Nodes[0].GoogleRttMs < 1 || p.Nodes[0].Region != "" {
					t.Fatalf("unavailable until region finished: %+v", p)
				}
				rev = p.Revision
				if unchanged := read(warpScanProgressSince(rev)); len(unchanged.Nodes) != 0 || unchanged.Found != 1 {
					t.Fatal("unchanged node retransmitted")
				}
				if mode == "cancel" {
					CancelWarpScan(0)
				} else {
					releaseTrace()
				}
			}
			var p WarpScanProgress
			select {
			case result := <-done:
				p = read(result)
			case <-time.After(time.Second):
				t.Fatal("scan not drained")
			}
			if p.Scanning || scanActive.Load() {
				t.Fatal("scan still running")
			}
			switch mode {
			case "cancelPending":
				if p.Found != 0 || len(p.Nodes) != 0 || p.GoogleFailed != 0 {
					t.Fatalf("canceled during TLS and region request: %+v", p)
				}
			case "reject":
				if p.Found != 0 || p.GoogleFailed != 1 || len(p.Nodes) != 0 {
					t.Fatalf("failed verification accepted: %+v", p)
				}
			case "normal":
				update := read(warpScanProgressSince(rev))
				if len(p.Nodes) != 1 || len(update.Nodes) != 1 || p.Nodes[0].Colo != "SIN" || update.Nodes[0].Region != "新加坡" || update.Revision <= rev {
					t.Fatalf("label lost: %+v / %+v", p, update)
				}
			case "cancel":
				if p.Found != 1 || p.Nodes[0].Colo != "" {
					t.Fatalf("handoff race: %+v", p)
				}
			}
		})
	}
}

func TestWarpSamplingPreservesCoverageAndLimit(t *testing.T) {
	check := func(req WarpScanRequest, want, v6 int) {
		t.Helper()
		ips := req.addresses()
		if len(ips) != want {
			t.Fatalf("scope=%s max=%d: got %d, want %d", req.Scope, req.MaxIPs, len(ips), want)
		}
		seen := make(map[netip.Addr]bool)
		for _, text := range ips {
			ip, err := netip.ParseAddr(text)
			if err != nil || seen[ip] {
				t.Fatalf("duplicate or invalid IP: %s", text)
			}
			seen[ip] = true
			if ip.Is6() {
				v6--
			}
		}
		if v6 != 0 {
			t.Fatal("wrong IPv4/IPv6 split")
		}
	}
	check(WarpScanRequest{CIDRs: warpDefaultCIDRs}, 14*254, 0)
	check(WarpScanRequest{CIDRs: []string{"127.0.0.0/30", "127.0.0.0/30", "127.0.0.0/29"}}, 6, 0)
	check(WarpScanRequest{Scope: "ipv6", MaxIPs: 140}, 140, 140)
	for _, limit := range []int{1, 2, 4, 40, 210} {
		want6 := 0
		if limit > 1 {
			want6 = max(1, limit/3)
		}
		check(WarpScanRequest{CIDRs: warpDefaultCIDRs, Scope: "dual", MaxIPs: limit}, limit, want6)
	}
	first := sampleFreshIPsPerCIDR(warpDefaultCIDRs, len(warpDefaultCIDRs))
	for i, cidr := range warpDefaultCIDRs {
		if !netip.MustParsePrefix(cidr).Contains(netip.MustParseAddr(first[i])) {
			t.Fatalf("subnet %s missing", cidr)
		}
	}
}

func TestWarpPortPlanBoundsAndFamilyIsolation(t *testing.T) {
	p := newWarpPortPlan(&WarpScanRequest{FastPorts: true, Ports: warpFastPorts, TimeoutMs: 1200})
	for family := 0; family <= 1; family++ {
		seen := map[int]bool{}
		for range 2 * len(warpFastPorts) {
			used := map[int]bool{}
			for slot, d := range p.attempts(family) {
				if used[slot] {
					t.Fatalf("repeated slot %d", slot)
				}
				used[slot] = true
				seen[slot] = true
				if (len(used) < 3 && d != 550*time.Millisecond) || (len(used) == 3 && d != 1200*time.Millisecond) {
					t.Fatalf("unexpected timeout %s", d)
				}
			}
			if len(used) != 3 || !used[0] {
				t.Fatal("quick scan missed the common port or exceeded its budget")
			}
		}
		if len(seen) != len(warpFastPorts) {
			t.Fatal("did not distribute coverage across IPs")
		}
	}
	p.preferred[0].Store(4)
	p.preferred[1].Store(6)
	for family, first := range []int{3, 5} {
		at := 0
		for slot := range p.attempts(family) {
			if at == 0 {
				if slot != first {
					t.Fatal("family hint lost")
				}
				p.preferred[family].Store(10)
			} else if at == 1 && slot != 9 {
				t.Fatal("in-flight retry ignored a successful port")
			}
			at++
		}
	}
	// A full request is never cut off by the quick budget or a 64-bit mask.
	long := []int{0, -2, 65536, 1}
	for i := 1; i <= 80; i++ {
		long = append(long, i)
	}
	for _, ports := range [][]int{warpDefaultPorts, long} {
		p := newWarpPortPlan(&WarpScanRequest{Ports: ports, TimeoutMs: 1050})
		p.preferred[0].Store(int32(len(p.ports)))
		seen := map[int]bool{}
		for slot, d := range p.attempts(0) {
			port := p.ports[slot]
			if seen[port] || port <= 0 || port > 65535 || d != 1050*time.Millisecond {
				t.Fatal("changed full scan coverage or timeout")
			}
			seen[port] = true
		}
		want := len(ports)
		if len(ports) > 64 {
			want = 80
		}
		if len(seen) != want {
			t.Fatalf("full scan %d/%d", len(seen), want)
		}
	}
}

func TestWarpFirstReplyDoesNotRequireSecondRoundTrip(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	var packets atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [256]byte
		for {
			n, remote, err := peer.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if n != 148 || packets.Add(1) != 1 {
				continue
			}
			var reply [92]byte
			reply[0] = 2
			copy(reply[8:12], buf[4:8])
			_, _ = peer.WriteToUDPAddrPort(reply[:], remote)
		}
	}()
	port := peer.LocalAddr().(*net.UDPAddr).Port
	data, _ := json.Marshal(WarpScanRequest{CIDRs: []string{"127.0.0.0/30"}, Ports: []int{port, port}, TimeoutMs: 1500, FastPorts: true})
	var p WarpScanProgress
	start := time.Now()
	err = json.Unmarshal([]byte(RunWarpScan(string(data))), &p)
	_ = peer.Close()
	<-done
	if err != nil || p.Found != 1 || len(p.Nodes) != 1 || packets.Load() != 1 || time.Since(start) > time.Second {
		t.Fatalf("one valid response should suffice: packets=%d progress=%+v err=%v", packets.Load(), p, err)
	}
}

func TestWarpLabelOnlyUsesBoundedProbe(t *testing.T) {
	req := localScanNetwork(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("Google disabled but still queried") }), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "colo=SIN\n") }))
	req.VerifyGoogle = false
	data, _ := json.Marshal(req)
	var progress WarpScanProgress
	if err := json.Unmarshal([]byte(RunWarpScan(string(data))), &progress); err != nil {
		t.Fatal(err)
	}
	if progress.Found != 1 || len(progress.Nodes) != 1 || progress.Nodes[0].Colo != "SIN" || progress.Nodes[0].GoogleRttMs != 0 {
		t.Fatalf("unexpected label-only result: %+v", progress)
	}
}
