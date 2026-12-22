package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func testKeyPair(seed byte) (private, public string) {
	var priv, pub [32]byte
	priv[0], priv[31] = seed, 0x40
	curve25519.ScalarBaseMult(&pub, &priv)
	return hex.EncodeToString(priv[:]), hex.EncodeToString(pub[:])
}

// The connected data path: the engine's mux and TUN wrapper on a real WireGuard
// device. The name server and the web server exist only behind the peer, so the
// download succeeds only if every packet of it crosses the tunnel.
func TestDownloadThroughWireGuard(t *testing.T) {
	phonePrivate, phonePublic := testKeyPair(8)
	peerPrivate, peerPublic := testKeyPair(16)
	quiet := device.NewLogger(device.LogLevelSilent, "")

	server := netip.MustParseAddr("192.0.2.1")
	resolvers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	peerTun, peerNet, err := netstack.CreateNetTUN(append(resolvers, server), nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	peer := device.NewDevice(peerTun, conn.NewDefaultBind(), quiet)
	t.Cleanup(peer.Close)
	if err := peer.IpcSet("private_key=" + peerPrivate + "\nlisten_port=0\npublic_key=" + phonePublic + "\nallowed_ip=10.0.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := peer.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	port := regexp.MustCompile(`listen_port=(\d+)`).FindStringSubmatch(state)[1]

	for _, resolver := range resolvers {
		packets, err := peerNet.ListenUDPAddrPort(netip.AddrPortFrom(resolver, 53))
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
				_, qtype, end, ok := parseDNSQuestion(buf[:n])
				if !ok {
					continue
				}
				reply := dnsStatusReply(buf[:end], 0)
				if qtype == 1 {
					reply[7] = 1
					reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
					ip := server.As4()
					reply = append(reply, ip[:]...)
				}
				_, _ = packets.WriteTo(reply, from)
			}
		}()
	}

	// About the size of the domain list.
	file := bytes.Repeat([]byte("0123456789abcdef"), 160_000)
	listener, err := peerNet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	web := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(file)
	})}
	go web.Serve(listener)
	t.Cleanup(func() { web.Close() })

	// The side of the Android TUN that other apps read.
	phone := tuntest.NewChannelTUN()
	var toApps atomic.Int32
	go func() {
		for range phone.Inbound {
			toApps.Add(1)
		}
	}()
	mux, err := NewTunnelMux("10.0.0.2", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mux.Close)
	dev := device.NewDevice(WrapTunWithMux(phone.TUN(), mux), NewWarpBind(conn.NewDefaultBind(), nil, AwgOptions{}), quiet)
	t.Cleanup(dev.Close)
	if err := dev.IpcSet("private_key=" + phonePrivate + "\npublic_key=" + peerPublic + "\nendpoint=127.0.0.1:" + port + "\nallowed_ip=0.0.0.0/0\n"); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}

	engine := &VpnEngine{running: true, activeMux: mux}
	response, body := download(t, engine, "http://rules.example/dlc.dat", 16<<20)
	if response.Status != 200 || response.Error != "" || body != string(file) {
		t.Fatalf("download: %+v, %d of %d bytes", response, len(body), len(file))
	}
	if n := toApps.Load(); n != 0 {
		t.Fatalf("%d packets of the download reached the Android TUN", n)
	}
}
