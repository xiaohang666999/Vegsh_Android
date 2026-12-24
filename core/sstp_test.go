package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Vectors of RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestMSChapV2Vectors(t *testing.T) {
	var server, peer [16]byte
	copy(server[:], unhex(t, "5B5D7C7D7B3F2F3E3C2C602132262628"))
	copy(peer[:], unhex(t, "21402324255E262A28295F2B3A337C7E"))
	c := newMSChapV2(server, peer, "User", "clientPass")
	if want := unhex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"); !bytes.Equal(c.response[:], want) {
		t.Fatalf("response = %X", c.response)
	}
	if !c.verifies("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=ok") {
		t.Fatal("the authenticator response was refused")
	}
	if c.verifies("S=407A5589115FD0D6209F510FE9C04566932CDA57") || c.verifies("") {
		t.Fatal("a wrong authenticator response was accepted")
	}
	keys := c.sessionKeys()
	if want := unhex(t, "8B7CDC149B993A1BA118CB153F56DCCB"); !bytes.Equal(keys[16:], want) {
		t.Fatalf("receive key = %X", keys[16:])
	}
}

// sstpPeer is the server side of one call.
type sstpPeer struct {
	*sstpTunnel
	t        *testing.T
	auth     uint16
	assigned []byte
	nonce    [32]byte
	password string
}

func (s *sstpPeer) expect(protocol uint16, code byte) pppPacket {
	for {
		control, body, err := s.next()
		if err != nil {
			s.t.Errorf("waiting for %#x/%d: %v", protocol, code, err)
			return pppPacket{}
		}
		if control {
			continue
		}
		got, data, _ := splitPPP(body)
		if p, ok := parsePPPPacket(data); ok && got == protocol && p.code == code {
			p.data = append([]byte(nil), p.data...)
			return p
		}
	}
}

func (s *sstpPeer) serve() error {
	for first := true; ; first = false {
		line, err := s.in.ReadString('\n')
		if err != nil || (first && line != "SSTP_DUPLEX_POST "+sstpPath+" HTTP/1.1\r\n") {
			return fmt.Errorf("request line %q: %v", line, err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(s.conn, "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Test\r\n\r\n"); err != nil {
		return err
	}
	_, body, err := s.next()
	if err != nil {
		return err
	}
	kind, attributes, err := parseSSTPControl(body)
	if err != nil || kind != sstpConnectRequest || !bytes.Equal(attributes[sstpAttrProtocol], []byte{0, 1}) {
		return fmt.Errorf("connect request %d %v %v", kind, attributes, err)
	}
	_, _ = rand.Read(s.nonce[:])
	if err := s.sendControl(sstpConnectAck, sstpAttribute(sstpAttrBindingRequest, append([]byte{0, 0, 0, 3}, s.nonce[:]...))); err != nil {
		return err
	}

	client := s.expect(pppLCP, pppConfigureRequest)
	_ = s.sendPPP(pppLCP, pppConfigureAck, client.id, client.data)
	// The unknown method must be refused, and field compression rejected.
	_ = s.sendPPP(pppLCP, pppConfigureRequest, 1, encodePPPOptions([]pppOption{{3, []byte{0xc2, 0x27}}}))
	s.expect(pppLCP, pppConfigureNak)
	_ = s.sendPPP(pppLCP, pppConfigureRequest, 2, encodePPPOptions([]pppOption{{7, nil}}))
	s.expect(pppLCP, pppConfigureReject)
	method := binary.BigEndian.AppendUint16(nil, s.auth)
	if s.auth == pppCHAP {
		method = append(method, 0x81)
	}
	_ = s.sendPPP(pppLCP, pppConfigureRequest, 3, encodePPPOptions([]pppOption{{1, []byte{5, 220}}, {3, method}}))
	s.expect(pppLCP, pppConfigureAck)

	var inner [32]byte
	if s.auth == pppPAP {
		p := s.expect(pppPAP, 1)
		if want := "\x03vpn" + string(rune(len(s.password))) + s.password; string(p.data) != want {
			_ = s.sendPPP(pppPAP, 3, p.id, []byte{0})
			return nil
		}
		_ = s.sendPPP(pppPAP, 2, p.id, []byte{0})
	} else {
		var challenge, peer [16]byte
		_, _ = rand.Read(challenge[:])
		_ = s.sendPPP(pppCHAP, 1, 9, append(append([]byte{16}, challenge[:]...), "server"...))
		p := s.expect(pppCHAP, 2)
		copy(peer[:], p.data[1:])
		want := newMSChapV2(challenge, peer, "vpn", s.password)
		if !bytes.Equal(p.data[25:49], want.response[:]) || string(p.data[50:]) != "vpn" {
			_ = s.sendPPP(pppCHAP, 4, 9, []byte("E=691"))
			return nil
		}
		inner = want.sessionKeys()
		_ = s.sendPPP(pppCHAP, 3, 9, []byte("S="+want.authenticator()+" M=welcome"))
	}

	_, body, err = s.next()
	if err != nil {
		return err
	}
	kind, attributes, err = parseSSTPControl(body)
	if err != nil || kind != sstpConnected {
		return fmt.Errorf("connected message %d %v", kind, err)
	}
	if err := s.checkBinding(body, attributes[sstpAttrBinding], inner); err != nil {
		return err
	}

	_ = s.sendPPP(0x8057, pppConfigureRequest, 1, nil)
	_ = s.sendPPP(pppIPCP, pppConfigureRequest, 1, encodePPPOptions([]pppOption{{3, []byte{10, 0, 0, 1}}}))
	p := s.expect(pppIPCP, pppConfigureRequest)
	_ = s.sendPPP(pppIPCP, pppConfigureNak, p.id, encodePPPOptions([]pppOption{{3, s.assigned}}))
	p = s.expect(pppIPCP, pppConfigureRequest)
	if !bytes.Equal(p.data, encodePPPOptions([]pppOption{{3, s.assigned}})) {
		return fmt.Errorf("address request %x", p.data)
	}
	_ = s.sendPPP(pppIPCP, pppConfigureAck, p.id, p.data)

	// Keepalives must be answered while packets are echoed.
	_ = s.sendControl(sstpEchoRequest)
	_ = s.sendPPP(pppLCP, pppEchoRequest, 7, []byte{0, 0, 0, 0, 'h', 'i'})
	var pong, reply bool
	for {
		control, body, err := s.next()
		if err != nil {
			return err
		}
		if control {
			switch binary.BigEndian.Uint16(body) {
			case sstpEchoResponse:
				pong = true
			case sstpDisconnect:
				if !pong || !reply {
					return fmt.Errorf("answers: %v %v", pong, reply)
				}
				return nil
			}
			continue
		}
		protocol, data, _ := splitPPP(body)
		if protocol == pppLCP && data[0] == pppEchoReply && string(data[8:]) == "hi" {
			reply = true
		}
		if protocol == pppIPv4 {
			_, _ = s.Write(append([]byte(nil), data...))
		}
	}
}

func (s *sstpPeer) checkBinding(message, value []byte, inner [32]byte) error {
	if len(value) != 100 || value[3] != sstpHashSHA256 || !bytes.Equal(value[4:36], s.nonce[:]) || !bytes.Equal(value[36:68], s.certHash[:]) {
		return errors.New("wrong crypto binding")
	}
	whole := append([]byte{sstpVersion, 1, 0, 112}, message...)
	clear(whole[len(whole)-32:])
	key := hmac.New(sha256.New, inner[:])
	key.Write([]byte("SSTP inner method derived CMK\x20\x00\x01"))
	mac := hmac.New(sha256.New, key.Sum(nil))
	mac.Write(whole)
	if !hmac.Equal(mac.Sum(nil), value[68:]) {
		return errors.New("wrong compound MAC")
	}
	return nil
}

func sstpTestServer(t *testing.T, auth uint16, password string) (address string, result chan error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"*.example.net"}, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	previous := sstpRoots
	sstpRoots = x509.NewCertPool()
	sstpRoots.AddCert(leaf)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" {
				t.Errorf("the handshake names %q", hello.ServerName)
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close(); sstpRoots = previous })
	result = make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		peer := &sstpPeer{t: t, auth: auth, assigned: []byte{10, 1, 2, 3}, password: password,
			sstpTunnel: &sstpTunnel{conn: c, in: bufio.NewReaderSize(c, sstpMaxPacket+1), certHash: sha256.Sum256(der)}}
		result <- peer.serve()
	}()
	return listener.Addr().String(), result
}

func TestSSTPTunnel(t *testing.T) {
	for name, auth := range map[string]uint16{"PAP": pppPAP, "MS-CHAPv2": pppCHAP} {
		t.Run(name, func(t *testing.T) {
			address, result := sstpTestServer(t, auth, "vpn")
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			tunnel, err := startSSTP(ctx, &net.Dialer{}, address, "node.example.net", "vpn", "vpn")
			if err != nil {
				t.Fatal(err)
			}
			if got := extractIPString(tunnel.LocalAddr()); got != "10.1.2.3" {
				t.Fatalf("address = %q", got)
			}
			buf := make([]byte, 65535)
			for _, size := range []int{20, 1400} {
				packet := bytes.Repeat([]byte{0x45}, size)
				if n, err := tunnel.Write(packet); err != nil || n != size {
					t.Fatalf("write = %d, %v", n, err)
				}
				n, err := tunnel.Read(buf)
				if err != nil || !bytes.Equal(buf[:n], packet) {
					t.Fatalf("read = %d, %v", n, err)
				}
			}
			_ = tunnel.Close()
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if _, err := tunnel.Read(buf); !errors.Is(err, errSSTPClosed) {
				t.Fatalf("read after close = %v", err)
			}
		})
	}
}

func TestSSTPRefusesWrongServerAndPassword(t *testing.T) {
	address, _ := sstpTestServer(t, pppPAP, "vpn")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if _, err := startSSTP(ctx, &net.Dialer{}, address, "node.example.org", "vpn", "vpn"); err == nil {
		t.Fatal("a certificate for another host was accepted")
	}
	for _, auth := range []uint16{pppPAP, pppCHAP} {
		address, _ = sstpTestServer(t, auth, "other")
		if _, err := startSSTP(ctx, &net.Dialer{}, address, "node.example.net", "vpn", "vpn"); err == nil || !strings.Contains(err.Error(), "拒绝认证") {
			t.Fatalf("wrong password: %v", err)
		}
	}
}

func TestSSTPNeedsTCPNode(t *testing.T) {
	config := "remote 192.0.2.1 1194\nproto udp\n<ca>\nx\n</ca>\n<cert>\nx\n</cert>\n<key>\nx\n</key>\n"
	e := &VpnEngine{mode: "idle"}
	if _, err := e.PrepareDirectVpnGate(config, "node.example.net"); err == nil || !strings.Contains(err.Error(), "TCP") {
		t.Fatalf("err = %v", err)
	}
}
