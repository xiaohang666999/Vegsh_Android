package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func trialNames(got []protonTrial) []string {
	names := make([]string, len(got))
	for i, trial := range got {
		names[i] = trial.node.Name
	}
	return names
}

func TestAutoProtonRanksRegionsBeforeLoadAndBeforeRetryCap(t *testing.T) {
	var nodes []ProtonServerNode
	for i := 1; i <= 7; i++ {
		nodes = append(nodes, ProtonServerNode{Name: fmt.Sprintf("US-%d", i), ExitCountry: "US", EntryIP: fmt.Sprintf("192.0.2.%d", i), Load: i})
	}
	nodes = append(nodes,
		ProtonServerNode{Name: "JP-a", EntryIP: "192.0.2.8", ExitCountry: " jp ", Load: 65, Score: 0.01},
		ProtonServerNode{Name: "JP-b", EntryIP: "192.0.2.9", ExitCountry: "JP", Load: 21, Score: 90},
		ProtonServerNode{Name: "NL-1", EntryIP: "192.0.2.10", ExitCountry: "NL", Load: 9},
	)
	original := slices.Clone(nodes)
	var mu sync.Mutex
	sampled := map[string]int{}
	probe := func(ctx context.Context, n ProtonServerNode) int64 {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > protonSampleTimeout {
			t.Error("missing per-sample timeout")
		}
		mu.Lock()
		sampled[n.ExitCountry]++
		mu.Unlock()
		switch n.Name {
		case "JP-a":
			return 24 // fastest sample, NOT the least-loaded server
		case "JP-b":
			return 60
		case "NL-1":
			return 55
		default:
			return 180
		}
	}
	got := rankProtonTrials(t.Context(), ChainProtonRequest{ExitCountry: " "}, nodes, probe)
	if !slices.Equal(trialNames(got[:5]), []string{"JP-b", "JP-a", "NL-1", "US-1", "US-2"}) {
		t.Fatalf("trial order: %v", trialNames(got))
	}
	if got[0].sourceIndex != 8 || got[0].regionRTTMs != 24 || got[1].regionRTTMs != 24 || sampled["US"] != 2 || sampled["JP"] != 2 || sampled["NL"] != 1 {
		t.Fatalf("winner=%+v samples=%v", got[0], sampled)
	}
	if !slices.Equal(nodes, original) {
		t.Fatal("mutated the full cache received from Android or the API")
	}
}

func TestAutoProtonRemeasuresAcrossConnectionsAndFallsBackOnTimeout(t *testing.T) {
	nodes := []ProtonServerNode{
		{Name: "DE-1", ExitCountry: "DE", Load: 7, Score: 0.4, EntryIP: "192.0.2.1"},
		{Name: "JP-1", ExitCountry: "JP", Load: 52, EntryIP: "192.0.2.2"},
		{Name: "US-1", ExitCountry: "US", Load: 7, Score: 0.1, EntryIP: "192.0.2.3"},
	}
	for _, tc := range []struct {
		rtt  map[string]int64
		want []string
	}{
		{map[string]int64{"DE": -1, "JP": 50, "US": 85}, []string{"JP-1", "US-1", "DE-1"}},
		{map[string]int64{"DE": 17, "JP": 76}, []string{"DE-1", "JP-1", "US-1"}},
		{map[string]int64{"DE": 29, "JP": 29, "US": 29}, []string{"US-1", "DE-1", "JP-1"}},
		{nil, []string{"US-1", "DE-1", "JP-1"}},
	} {
		got := rankProtonTrials(t.Context(), ChainProtonRequest{}, nodes, func(_ context.Context, n ProtonServerNode) int64 {
			return tc.rtt[n.ExitCountry]
		})
		if !slices.Equal(trialNames(got), tc.want) {
			t.Errorf("samples=%v: got %v, want %v", tc.rtt, trialNames(got), tc.want)
		}
	}
}

func TestProtonDoesNotProbeOrOverrideManualNodeOrRegion(t *testing.T) {
	nodes := []ProtonServerNode{
		{Name: "JP-heavy", ExitCountry: "JP", Load: 80, EntryIP: "192.0.2.1"},
		{Name: "JP-light", ExitCountry: "JP", Load: 11, EntryIP: "192.0.2.2"},
		{Name: "DE", ExitCountry: "DE", Load: 1, EntryIP: "192.0.2.3"},
	}
	probe := func(context.Context, ProtonServerNode) int64 {
		t.Error("unexpected regional probe")
		return 1
	}
	var req ChainProtonRequest
	if err := json.Unmarshal([]byte(`{"serverPinned":true,"exitCountry":""}`), &req); err != nil {
		t.Fatal(err)
	}
	if got := rankProtonTrials(t.Context(), req, nodes, probe); got[0].node.Name != "JP-heavy" {
		t.Error("manual selection from All was overridden")
	}
	req = ChainProtonRequest{ExitCountry: " jp "}
	local := protonServersInRegion(nodes, req.ExitCountry)
	for _, r := range []ChainProtonRequest{req, {}} {
		got := rankProtonTrials(t.Context(), r, local, probe)
		if !slices.Equal(trialNames(got), []string{"JP-light", "JP-heavy"}) || got[0].regionRTTMs != 0 {
			t.Errorf("wrong single-region results: %v", got)
		}
	}
}

func TestProtonRegionalProbeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var trials []protonTrial
	for i := 0; i < 50; i++ {
		trials = append(trials, protonTrial{node: ProtonServerNode{ExitCountry: fmt.Sprint(i), EntryIP: fmt.Sprintf("192.0.2.%d", i+1)}})
	}
	started := make(chan struct{}, len(trials))
	done := make(chan map[string]int64, 1)
	go func() {
		done <- measureProtonRegions(ctx, trials, func(one context.Context, _ ProtonServerNode) int64 {
			started <- struct{}{}
			<-one.Done()
			return 1 // a response after cancellation is not a measurement
		})
	}()
	for range protonRegionWorkers {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	cancel()
	select {
	case got := <-done:
		if len(got) != 0 || len(started) != 0 {
			t.Fatal("late measurements or work after cancellation")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancellation did not stop in-flight measurements")
	}
}

func TestProtonLoadCacheFreshness(t *testing.T) {
	const now = 1700000000
	for _, tt := range []struct {
		req  ChainProtonRequest
		want bool
	}{
		{ChainProtonRequest{}, true}, // legacy cache
		{ChainProtonRequest{ServersFetchedAt: now - 119}, false},
		{ChainProtonRequest{ServersFetchedAt: now - 120}, true},
		{ChainProtonRequest{ServersFetchedAt: now + 5}, true},
		{ChainProtonRequest{ExitCountry: "JP"}, false},
		{ChainProtonRequest{ServerPinned: true}, false},
	} {
		if tt.req.refreshLoads(now) != tt.want {
			t.Errorf("unexpected refresh decision for %+v", tt.req)
		}
	}
}

// A UDP responder exists ONLY inside the first-hop netstack. The device's
// default network cannot reach it. No external network or account is used.
func TestProtonRegionProbeStaysInsideNetstack(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.37")
	tun, warp, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	peer, err := warp.ListenUDPAddrPort(netip.AddrPortFrom(ip, protonDefaultWGPort))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_, _, b64, err := generateProtonKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(b64)
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, (*[32]byte)(raw))
	var gen device.CookieGenerator
	gen.Init(pub)
	node := ProtonServerNode{EntryIP: ip.String(), X25519PublicKey: warpDefaultPeerPublicKey}
	probe := newProtonRegionProbe(warp, b64)
	if probe == nil || newProtonRegionProbe(nil, b64) != nil {
		t.Fatal("the first hop is mandatory")
	}
	for _, mode := range []string{"valid", "wrong-index", "bad-mac", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := make(chan int64, 1)
			go func() { result <- probe(ctx, node) }()
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			var packet [256]byte
			n, from, err := peer.ReadFrom(packet[:])
			if err != nil || n != device.MessageInitiationSize || binary.LittleEndian.Uint32(packet[:4]) != device.MessageInitiationType {
				t.Fatalf("expected a Proton handshake through netstack, n=%d, err=%v", n, err)
			}
			if mode == "cancel" {
				cancel()
			} else {
				var answer [device.MessageResponseSize]byte
				binary.LittleEndian.PutUint32(answer[:4], device.MessageResponseType)
				copy(answer[8:12], packet[4:8])
				if mode == "wrong-index" {
					answer[8] ^= 1
				}
				gen.AddMacs(answer[:])
				if mode == "bad-mac" {
					answer[60] ^= 1
				}
				if _, err := peer.WriteTo(answer[:], from); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case ms := <-result:
				if (ms > 0) != (mode == "valid") {
					t.Fatalf("%s: unexpected measurement %d", mode, ms)
				}
			case <-time.After(700 * time.Millisecond):
				t.Fatal("probe did not finish promptly")
			}
		})
	}
}

// Exercise a real encrypted first hop and a real second-hop handshake entirely
// in memory. Channel binds never open a socket on the host network.
func TestProtonProbeThroughEncryptedFirstHop(t *testing.T) {
	var priv, pub [4][32]byte // first-hop pair, Proton client, Proton server
	for i := range priv {
		rand.Read(priv[i][:])
		curve25519.ScalarBaseMult(&pub[i], &priv[i])
	}
	logger := device.NewLogger(device.LogLevelSilent, "")
	addresses := [2]netip.Addr{netip.MustParseAddr("192.0.2.51"), netip.MustParseAddr("192.0.2.52")}
	binds := bindtest.NewChannelBinds()
	var hops [2]*netstack.Net
	for i, addr := range addresses {
		tun, stack, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1360)
		if err != nil {
			t.Fatal(err)
		}
		hops[i] = stack
		dev := device.NewDevice(tun, binds[i], logger)
		defer dev.Close()
		cfg := fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n", priv[i], pub[1-i], i+1, addresses[1-i])
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
	}
	server := device.NewDevice(tuntest.NewChannelTUN().TUN(), bindtest.NewChannelBinds()[0], logger)
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\n", priv[3], pub[2])); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	peer, err := hops[1].ListenUDPAddrPort(netip.AddrPortFrom(addresses[1], 53123))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	node := ProtonServerNode{EntryIP: addresses[1].String(), Port: 53123, X25519PublicKey: base64.StdEncoding.EncodeToString(pub[3][:])}
	probe := newProtonRegionProbe(hops[0], base64.StdEncoding.EncodeToString(priv[2][:]))
	result := make(chan int64, 1)
	go func() { result <- probe(ctx, node) }()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	packet := make([]byte, device.MessageInitiationSize)
	n, from, err := peer.ReadFrom(packet)
	if err != nil || n != len(packet) {
		t.Fatalf("first hop: n=%d, err=%v", n, err)
	}
	var msg device.MessageInitiation
	if _, err := binary.Decode(packet, binary.LittleEndian, &msg); err != nil {
		t.Fatal(err)
	}
	client := server.ConsumeMessageInitiation(&msg)
	if client == nil {
		t.Fatal("WireGuard rejected the regional probe")
	}
	resp, err := server.CreateMessageResponse(client)
	if err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, device.MessageResponseSize)
	if _, err := binary.Encode(reply, binary.LittleEndian, resp); err != nil {
		t.Fatal(err)
	}
	var gen device.CookieGenerator
	gen.Init(pub[2])
	gen.AddMacs(reply)
	if _, err := peer.WriteTo(reply, from); err != nil {
		t.Fatal(err)
	}
	if ms := <-result; ms <= 0 {
		t.Fatal("no RTT from WireGuard peer via encrypted first hop")
	}
}
