package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func base64Key(t *testing.T, hexKey string) string {
	t.Helper()
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// silentNode accepts datagrams and never answers, like a blocked WARP address.
func silentNode(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}

// warpNode starts a peer that answers handshakes. Behind it, 1.1.1.1:443 is
// open only if web is set.
func warpNode(t *testing.T, private, clientPublic string, web bool) string {
	t.Helper()
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	peer := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(peer.Close)
	allowed := "10.9.9.9/32" // packets of the client are dropped
	if web {
		allowed = "172.16.0.2/32"
		l, err := tnet.ListenTCP(&net.TCPAddr{Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
	}
	if err := peer.IpcSet("private_key=" + private + "\nlisten_port=0\npublic_key=" + clientPublic + "\nallowed_ip=" + allowed + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := peer.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	return "127.0.0.1:" + regexp.MustCompile(`listen_port=(\d+)`).FindStringSubmatch(state)[1]
}

func TestWarpHopSwitchesToNextNode(t *testing.T) {
	private, public := testKeyPair(24)
	peerPrivate, peerPublic := testKeyPair(32)
	silent := silentNode(t)
	noTraffic := warpNode(t, peerPrivate, public, false)
	good := warpNode(t, peerPrivate, public, true)
	unused := silentNode(t)

	e := &VpnEngine{attemptID: 7}
	dev, tnet, endpoint, err := e.dialWarpHop(context.Background(), 7, WireGuardConfig{
		PrivateKey:    base64Key(t, private),
		PeerPublicKey: base64Key(t, peerPublic),
		Endpoint:      silent,
		Alternatives:  []string{noTraffic, good, unused},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if endpoint != good || e.endpoint != good || e.pendingDev != dev {
		t.Fatalf("endpoint %q, engine %q, want %q", endpoint, e.endpoint, good)
	}
	if !strings.Contains(e.phase, "自动切换 [3/4] ("+good+")") {
		t.Fatalf("phase %q", e.phase)
	}
	c, err := tnet.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("the tunnel was closed: %v", err)
	}
	c.Close()
}

func TestWarpHopReportsAllFailedNodes(t *testing.T) {
	private, _ := testKeyPair(24)
	_, peerPublic := testKeyPair(32)
	e := &VpnEngine{attemptID: 1}
	_, _, _, err := e.dialWarpHop(context.Background(), 1, WireGuardConfig{
		PrivateKey:    base64Key(t, private),
		PeerPublicKey: base64Key(t, peerPublic),
		Endpoint:      silentNode(t),
		Alternatives:  []string{silentNode(t)},
	})
	if err == nil || errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "已尝试 2 个 WARP 节点") {
		t.Fatalf("error %v", err)
	}
	if e.pendingDev != nil {
		t.Fatal("a closed device is still pending")
	}
}

func TestWarpHopStopsWhenCanceled(t *testing.T) {
	private, _ := testKeyPair(24)
	_, peerPublic := testKeyPair(32)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	e := &VpnEngine{attemptID: 1}
	start := time.Now()
	_, _, _, err := e.dialWarpHop(ctx, 1, WireGuardConfig{
		PrivateKey:    base64Key(t, private),
		PeerPublicKey: base64Key(t, peerPublic),
		Endpoint:      silentNode(t),
		Alternatives:  []string{silentNode(t), silentNode(t)},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("cancelling took %v", took)
	}
}
