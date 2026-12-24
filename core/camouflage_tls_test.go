package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelloSplitKeepsStreamAndHidesName(t *testing.T) {
	const name = "www.example.com"
	body := append(bytes.Repeat([]byte{7}, 90), name...)
	body = append(body, bytes.Repeat([]byte{9}, 60)...)
	hello := append([]byte{tlsRecordHandshake, 3, 1, 0, byte(len(body))}, body...)
	inner := &chunkConn{}
	conn := &helloSplitConn{Conn: inner, name: name}
	if n, err := conn.Write(hello); err != nil || n != len(hello) {
		t.Fatalf("write = %d, %v", n, err)
	}
	if len(inner.chunks) != 2 {
		t.Fatalf("chunks = %d", len(inner.chunks))
	}
	var joined []byte
	for _, chunk := range inner.chunks {
		if bytes.Contains(chunk, []byte(name)) {
			t.Fatal("one segment carries the whole name")
		}
		if chunk[0] != tlsRecordHandshake || int(chunk[3])<<8|int(chunk[4]) != len(chunk)-5 {
			t.Fatalf("bad record header %x", chunk[:5])
		}
		joined = append(joined, chunk[5:]...)
	}
	if !bytes.Equal(joined, body) {
		t.Fatal("the handshake message changed")
	}
	if _, err := conn.Write(hello); err != nil || !bytes.Equal(inner.chunks[2], hello) {
		t.Fatal("later writes must pass unchanged")
	}
}

type chunkConn struct {
	net.Conn
	chunks [][]byte
}

func (c *chunkConn) Write(p []byte) (int, error) {
	c.chunks = append(c.chunks, append([]byte(nil), p...))
	return len(p), nil
}

// Only every third machine behind the address holds the MASQUE certificate.
func TestMasqueH2ReachesAnotherEdge(t *testing.T) {
	newCert := func() (tls.Certificate, *ecdsa.PrivateKey) {
		key, _, _, err := generateMasqueECKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		der, err := generateMasqueSelfSignedCert(key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: der, PrivateKey: key}, key
	}
	masque, pin := newCert()
	other, _ := newCert()
	var accepted atomic.Int32
	var names atomic.Value
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		NextProtos: []string{"h2"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			names.Store(hello.ServerName)
			if accepted.Add(1)%3 == 0 {
				return &masque, nil
			}
			return &other, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
		}
	}()
	_, device := newCert()
	for _, stealth := range []bool{false, true} {
		conf, err := prepareMasqueTLSConfig(device, &pin.PublicKey, "www.example.com")
		if err != nil {
			t.Fatal(err)
		}
		conf.NextProtos = []string{"h2"}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn, err := dialMasqueTLS(ctx, conf, stealth, listener.Addr().String())
		cancel()
		if err != nil {
			t.Fatalf("stealth %v: %v", stealth, err)
		}
		_ = conn.Close()
		if names.Load() != "www.example.com" {
			t.Fatalf("server name = %v", names.Load())
		}
	}
	if accepted.Load() != 6 {
		t.Fatalf("connections = %d, want 6", accepted.Load())
	}

	// An address without any such machine fails after a bounded number of tries.
	_, stranger := newCert()
	conf, err := prepareMasqueTLSConfig(device, &stranger.PublicKey, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	conf.NextProtos = []string{"h2"}
	accepted.Store(0)
	if _, err := dialMasqueTLS(t.Context(), conf, true, listener.Addr().String()); !errors.Is(err, errMasqueCredentials) {
		t.Fatalf("err = %v", err)
	}
	if accepted.Load() != masqueH2Attempts {
		t.Fatalf("connections = %d, want %d", accepted.Load(), masqueH2Attempts)
	}
}
