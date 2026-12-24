package main

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.zx2c4.com/wireguard/conn"
)

// A QUIC server must accept the decoy as the first packet of a connection.
func TestQUICInitialIsGenuine(t *testing.T) {
	names := make(chan string, 1)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	listener, err := quic.Listen(socket, &tls.Config{
		NextProtos: []string{"h3"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Contains(hello.SupportedProtos, "h3") {
				t.Errorf("protocols = %v", hello.SupportedProtos)
			}
			names <- hello.ServerName
			return nil, net.ErrClosed
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	packet, _, err := buildQUICInitial("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != quicInitialSize {
		t.Fatalf("size = %d", len(packet))
	}
	client, err := net.Dial("udp4", socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(packet); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	select {
	case name := <-names:
		if name != "www.example.com" {
			t.Fatalf("server name = %q", name)
		}
	case <-ctx.Done():
		t.Fatal("the server did not read a ClientHello")
	}
}

func TestQUICPrefaceShape(t *testing.T) {
	seen := map[string]bool{}
	for range 8 {
		packets := buildQUICPreface()
		if len(packets) != 2 {
			t.Fatalf("packets = %d", len(packets))
		}
		initial, next := packets[0], packets[1]
		if initial[0]&0xf0 != 0xc0 || next[0]&0xf0 != 0xe0 {
			t.Fatalf("first bytes = %#x %#x", initial[0], next[0])
		}
		if string(initial[5:14]) != string(next[5:14]) {
			t.Fatal("the packets belong to different connections")
		}
		if seen[string(initial[6:14])] {
			t.Fatal("a connection ID was reused")
		}
		seen[string(initial[6:14])] = true
		if len(next) < 90 || len(next) > 140 || len(next) == 92 {
			t.Fatalf("size %d matches a WireGuard message", len(next))
		}
	}
}

type recordingBind struct {
	conn.Bind
	sent [][]byte
}

func (b *recordingBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, p := range bufs {
		b.sent = append(b.sent, append([]byte(nil), p...))
	}
	return nil
}

func TestQUICPrefacePrecedesOnlyHandshakes(t *testing.T) {
	inner := &recordingBind{}
	bind := NewWarpBind(inner, []byte{1, 2, 3}, AwgOptions{Enabled: true, QUIC: true})
	data := make([]byte, 96)
	data[0] = 4
	if err := bind.Send([][]byte{data}, nil); err != nil || len(inner.sent) != 1 {
		t.Fatalf("data: %v, %d packets", err, len(inner.sent))
	}
	inner.sent = nil
	initiation := make([]byte, 148)
	initiation[0] = 1
	if err := bind.Send([][]byte{initiation}, nil); err != nil || len(inner.sent) != 3 {
		t.Fatalf("handshake: %v, %d packets", err, len(inner.sent))
	}
	last := inner.sent[2]
	if len(inner.sent[0]) != quicInitialSize || last[0] != 1 || last[1] != 1 || last[3] != 3 {
		t.Fatal("the initiation must follow the QUIC preface unchanged")
	}
}
