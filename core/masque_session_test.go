package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// CONNECT is a stream, not a single response. The caller releases its dial
// deadline as soon as the tunnel is ready, but still owns the live session.
func TestMasqueH2SessionSurvivesDialCleanup(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testMasqueH2Session(t, false) })
	t.Run("stealth", func(t *testing.T) { testMasqueH2Session(t, true) })
}

func testMasqueH2Session(t *testing.T, stealth bool) {
	ended := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect {
			http.Error(w, "expected H2 CONNECT", 400)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		var capsule [22]byte
		if _, err := io.ReadFull(r.Body, capsule[:]); err != nil {
			return
		}
		_, _ = w.Write(capsule[:])
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(ended)
		case <-time.After(4 * time.Second):
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	s, err := dialMasqueHTTP2(ctx, cfg, stealth, server.URL, server.Listener.Addr().String())
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	select {
	case <-ended:
		t.Fatal("releasing the dial context tore down the live HTTP/2 stream")
	case <-time.After(100 * time.Millisecond):
	}
	data := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2}
	result := make(chan error, 1)
	go func() {
		if _, err := s.ipConn.WritePacket(data); err != nil {
			result <- err
			return
		}
		var got [32]byte
		n, err := s.ipConn.ReadPacket(got[:], true)
		if err == nil && !bytes.Equal(got[:n], data) {
			err = errors.New("wrong packet")
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("CONNECT-IP after dial cleanup: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT-IP stalled after dial cleanup")
	}
	s.Close()
	select {
	case <-ended:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("stream not stopped on session close")
	}
}

func TestMasqueTargetsKeepTransportAndPort(t *testing.T) {
	cfg := MasqueConfig{Endpoint: "[2001:db8::4]:8443", Transport: masqueH3}
	pinned, err := cfg.targets()
	if err != nil || len(pinned) != 1 || pinned[0].Endpoint != cfg.Endpoint {
		t.Fatalf("unexpected pin: %+v, %v", pinned, err)
	}
	cfg.Alternatives = []MasqueTarget{{"[2001:db8::4]:443", masqueH2}, {"[2001:db8::4]:443", masqueH3}, {"[2001:db8::4]:443", masqueH2}}
	got, err := cfg.targets()
	if err != nil || len(got) != 3 || got[1] != cfg.Alternatives[0] || got[2] != cfg.Alternatives[1] {
		t.Fatalf("unexpected alternatives: %+v, %v", got, err)
	}
	cfg.Transport = "WG"
	if _, err := cfg.targets(); err == nil {
		t.Fatal("non-MASQUE transport accepted")
	}
}

func TestMasqueRegistrationAddresses(t *testing.T) {
	for input, want := range map[string]string{"[2606:4700:103::]:0": "2606:4700:103::", "[2001:db8::1]:443": "2001:db8::1", "2001:db8::3/128": "2001:db8::3", "192.0.2.4:443": "", "not-an-ip": ""} {
		if got, _ := masqueIP(input, true); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
	if ip, port := masqueIP("192.0.2.2:8443", false); ip != "192.0.2.2" || port != 8443 {
		t.Fatalf("invalid IPv4 endpoint: %s:%d", ip, port)
	}
}
