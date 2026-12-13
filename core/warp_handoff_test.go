package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// A silent loopback peer keeps a real scan blocked at the moment the user
// chooses a node. No WARP account, outside network, or device is required.
func TestWarpScanStopsBeforeConnection(t *testing.T) {
	for _, stage := range []string{"handshake", "verification", "region"} {
		t.Run(stage, func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			var key [32]byte
			_, _ = rand.Read(key[:])
			req := WarpScanRequest{
				PrivateKey:    base64.StdEncoding.EncodeToString(key[:]),
				PeerPublicKey: warpDefaultPeerPublicKey,
				CIDRs:         []string{"127.0.0.0/30"}, Ports: []int{peer.LocalAddr().(*net.UDPAddr).Port},
				Concurrency: 2, TimeoutMs: 1200, VerifyGoogle: stage == "verification",
				VerifyConcurrency: 1, VerifyTimeoutMs: 3800, ProbeColo: stage == "region",
			}
			data, _ := json.Marshal(req)
			done := make(chan string, 1)
			go func() { done <- RunWarpScan(string(data)) }()
			defer CancelWarpScan(0)
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			// One datagram measures RTT. Stages two and three
			// then open temporary WireGuard devices; leave that read pending.
			for i := 0; ; i++ {
				var in [256]byte
				n, from, err := peer.ReadFromUDP(in[:])
				if err != nil || n != 148 {
					t.Fatalf("datagram %d: n=%d err=%v", i+1, n, err)
				}
				if stage == "handshake" || i == 1 {
					break
				}
				var response [92]byte
				response[0] = 2
				copy(response[8:12], in[4:8])
				if _, err := peer.WriteToUDP(response[:], from); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			CancelWarpScan(0)
			var result WarpScanProgress
			select {
			case raw := <-done:
				if err := json.Unmarshal([]byte(raw), &result); err != nil {
					t.Fatal(err)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("cancel left the native scanner running")
			}
			elapsed := time.Since(start)
			t.Logf("stop to native return: %s", elapsed)
			if result.Scanning || scanActive.Load() || elapsed > 500*time.Millisecond {
				t.Errorf("scan not drained promptly: elapsed=%v running=%t", elapsed, scanActive.Load())
			}
			if stage == "verification" && len(result.Nodes) != 0 {
				t.Error("canceled verification published a candidate")
			}
		})
	}
}

func TestOnlyMatchingScanIdCanCancel(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	scanMu.Lock()
	old := scanCanceledThrough
	scanMu.Unlock()
	defer func() {
		scanMu.Lock()
		scanCanceledThrough = old
		scanMu.Unlock()
	}()
	id := old + 1<<35
	req := WarpScanRequest{
		ScanID: id, CIDRs: []string{"127.0.0.0/30"},
		Ports: []int{peer.LocalAddr().(*net.UDPAddr).Port}, Concurrency: 2, TimeoutMs: 1200,
	}
	data, _ := json.Marshal(req)
	// Cancellation while Android is still serializing JSON must be sticky.
	CancelWarpScan(id)
	if got := RunWarpScan(string(data)); !strings.Contains(got, `"nodes":[]`) {
		t.Fatalf("unexpected response: %s", got)
	}
	var pkt [256]byte
	_ = peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	if _, _, err := peer.ReadFromUDP(pkt[:]); err == nil {
		t.Fatal("canceled scan still sent a handshake")
	}

	req.ScanID++
	data, _ = json.Marshal(req)
	done := make(chan struct{})
	go func() { RunWarpScan(string(data)); close(done) }()
	defer CancelWarpScan(req.ScanID)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := peer.ReadFromUDP(pkt[:]); err != nil {
		t.Fatalf("new scan did not run: %v", err)
	}
	CancelWarpScan(id)
	select {
	case <-done:
		t.Fatal("late stop killed the next scan")
	case <-time.After(30 * time.Millisecond):
	}
	CancelWarpScan(req.ScanID)
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("matching ID did not interrupt the read")
	}
}

func TestWarpRefreshBorrowsOnlyTheLiveFirstHop(t *testing.T) {
	direct, err := NewTunnelMux("192.0.2.10", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	first, err := NewTunnelMux("192.0.2.11", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	for _, tc := range []struct {
		mode string
		wg   tunnelNetwork
		want tunnelNetwork
	}{
		{"wireguard", nil, direct.tnet}, {"masque", nil, direct.tnet},
		{"chain_warp_proton", first.tnet, first.tnet}, {"chain_warp_vpngate", first.tnet, first.tnet},
	} {
		e := &VpnEngine{mode: tc.mode, running: true, wgNet: tc.wg, activeMux: direct, endpoint: "cached-endpoint"}
		// A stale UI request (preferActive=false) must share WARP too.
		for _, require := range []bool{false, true} {
			r, err := e.warpForRequest(t.Context(), nil, require, nil, nil)
			if err != nil || r.net != tc.want || r.temporary != nil || r.endpoint != e.endpoint {
				t.Fatalf("%s did not use live WARP: %v", tc.mode, err)
			}
			r.close()
			if first.closed.Load() || direct.closed.Load() || len(e.warpHelpers) != 0 {
				t.Fatal("borrowed device was closed or duplicated")
			}
		}
	}
	cfg := &WireGuardConfig{PrivateKey: warpDefaultPeerPublicKey, Endpoint: "127.0.0.1:17777"}
	for _, e := range []*VpnEngine{
		{connecting: true},
		{running: true, mode: "wireguard"},
		{running: true, mode: "chain_warp_proton", activeMux: direct},
	} {
		if r, err := e.warpForRequest(t.Context(), nil, false, cfg, nil); err == nil {
			r.close()
			t.Fatal("request fell back to a second WireGuard device")
		}
	}
	var idle VpnEngine
	if r, err := idle.warpForRequest(t.Context(), nil, true, cfg, nil); err == nil {
		r.close()
		t.Fatal("lost active route silently opened a temporary device")
	}
}

func TestStartingVpnRetiresAnEarlierListRefresh(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	var key [32]byte
	_, _ = rand.Read(key[:])
	cfg := &WireGuardConfig{PrivateKey: base64.StdEncoding.EncodeToString(key[:]), Endpoint: peer.LocalAddr().String()}
	var e VpnEngine
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	route, err := e.warpForRequest(ctx, cancel, false, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer route.close()
	if route.temporary == nil || len(e.warpHelpers) != 1 {
		t.Fatal("temporary device not registered")
	}
	var in [256]byte
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := peer.ReadFromUDP(in[:]); err != nil {
		t.Fatal(err)
	}
	// The service does this before probing the primary endpoint.
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil || len(e.warpHelpers) != 0 {
		t.Fatal("old refresh survived the handoff")
	}
	// IpcGet keeps the configured port even when the sockets are down.
	bind := route.temporary.Bind()
	ep, err := bind.ParseEndpoint(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := bind.Send([][]byte{[]byte("test")}, ep); err == nil {
		t.Fatal("old device still sends UDP packets")
	}
}

// A single receive failure on an open socket must not be reported as closure:
// wireguard-go exits its reader permanently on net.ErrClosed.
func TestProtonUDPReaderSurvivesBriefFailure(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.50")
	tun, warp, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1360)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	target := netip.AddrPortFrom(ip, 22001)
	peer, err := warp.ListenUDPAddrPort(target)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	bind := newNetstackUDPBind(warp, target)
	readers, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	bufs := [][]byte{make([]byte, 256)}
	sizes := make([]int, 1)
	eps := make([]conn.Endpoint, 1)
	recv := func() (int, error) { return readers[0](bufs, sizes, eps) }
	_ = bind.udpConn.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := recv(); err == nil || errors.Is(err, net.ErrClosed) {
		t.Fatalf("transient error became a terminal read: %v", err)
	} else if e, ok := err.(net.Error); !ok || !e.Temporary() || !e.Timeout() {
		t.Fatalf("receive error is not retryable: %v", err)
	}
	_ = bind.udpConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.WriteTo([]byte("payload"), bind.udpConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if n, err := recv(); err != nil || n != 1 || string(bufs[0][:sizes[0]]) != "payload" {
		t.Fatalf("no data after retry: %d %v", n, err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := recv(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("reader did not terminate on explicit close: %v", err)
	}
}

// Simulate both sides of a direct WARP tunnel. The Android-side test TUN
// and the app's request mux must see their own replies throughout a refresh.
func TestActiveWarpRefreshDoesNotInterruptUserTraffic(t *testing.T) {
	ips := [2]netip.Addr{netip.MustParseAddr("192.0.2.60"), netip.MustParseAddr("192.0.2.61")}
	var priv, pub [2][32]byte
	for i := range priv {
		_, _ = rand.Read(priv[i][:])
		curve25519.ScalarBaseMult(&pub[i], &priv[i])
	}
	binds := bindtest.NewChannelBinds()
	var stack [2]*netstack.Net
	mux, err := NewTunnelMux(ips[0].String(), "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	for i, ip := range ips {
		tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1280)
		if err != nil {
			t.Fatal(err)
		}
		stack[i] = tnet
		if i == 0 {
			tun = WrapTunWithMux(tun, mux)
		}
		dev := device.NewDevice(tun, binds[i], device.NewLogger(device.LogLevelSilent, ""))
		defer dev.Close()
		cfg := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n", priv[i], pub[1-i], i+1, ips[1-i])
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	e := &VpnEngine{mode: "wireguard", running: true, activeMux: mux}
	target := netip.AddrPortFrom(ips[1], 54000)
	peer, err := stack[1].ListenUDPAddrPort(target)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	user, err := stack[0].DialUDPAddrPort(netip.AddrPortFrom(ips[0], 30001), target)
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	deadline := time.Now().Add(4 * time.Second)
	_ = peer.SetDeadline(deadline)
	_ = user.SetDeadline(deadline)
	echo := func() {
		t.Helper()
		var pkt [64]byte
		n, from, err := peer.ReadFrom(pkt[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = peer.WriteTo(pkt[:n], from); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(c net.Conn, msg string) {
		t.Helper()
		var data [64]byte
		n, err := c.Read(data[:])
		if err != nil || string(data[:n]) != msg {
			t.Fatalf("%s: wrong flow or stopped receiving: %v", msg, err)
		}
	}
	for i := range 12 {
		ordinary, refresh := fmt.Sprintf("user-%d", i), fmt.Sprintf("refresh-%d", i)
		if _, err := user.Write([]byte(ordinary)); err != nil {
			t.Fatal(err)
		}
		route, err := e.warpForRequest(t.Context(), nil, true, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		aux, err := route.net.DialUDPAddrPort(netip.AddrPortFrom(ips[0], uint16(31000+i)), target)
		if err != nil {
			t.Fatal(err)
		}
		_ = aux.SetDeadline(deadline)
		if _, err := aux.Write([]byte(refresh)); err != nil {
			t.Fatal(err)
		}
		echo()
		echo()
		expect(aux, refresh)
		_ = aux.Close()
		route.close()
		expect(user, ordinary)
	}
}
