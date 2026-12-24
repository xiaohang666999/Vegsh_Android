package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// mapDialer sends every address to its stand-in on the loopback interface.
type mapDialer map[string]string

func (m mapDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	target, ok := m[address]
	if !ok {
		return nil, errors.New("unexpected address " + address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

// dnsServer answers A queries with ip. An empty ip means "no such name", and
// the first drop queries get no answer.
func dnsServer(t *testing.T, ip string, drop int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			if drop > 0 {
				drop--
				continue
			}
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			if ip == "" {
				m.RCode = dnsmessage.RCodeNameError
			} else if m.Questions[0].Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1},
					Body:   &dnsmessage.AResource{A: [4]byte(net.ParseIP(ip).To4())},
				}}
			}
			if packed, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(packed, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestTunnelResolverSurvivesLoss(t *testing.T) {
	const never = 1 << 20
	for name, test := range map[string]struct {
		first, second string
		limit         time.Duration
	}{
		"healthy":             {dnsServer(t, "192.0.2.1", 0), dnsServer(t, "192.0.2.9", 0), dnsRetryDelay},
		"first server silent": {dnsServer(t, "", never), dnsServer(t, "192.0.2.1", 0), 2 * dnsRetryDelay},
		"both lose a round":   {dnsServer(t, "192.0.2.1", 2), dnsServer(t, "", never), 3 * dnsRetryDelay},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newTunnelResolver(mapDialer{"1.1.1.1:53": test.first, "8.8.8.8:53": test.second}, "1.1.1.1", "8.8.8.8")
			ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			ips, err := r.LookupHost(ctx, "example.com")
			if err != nil || len(ips) != 1 || ips[0] != "192.0.2.1" || time.Since(start) > test.limit {
				t.Fatalf("%v %v after %v", ips, err, time.Since(start))
			}
		})
	}
}

func TestTunnelResolverFailures(t *testing.T) {
	missing := newTunnelResolver(mapDialer{"1.1.1.1:53": dnsServer(t, "", 0)}, "1.1.1.1", "8.8.8.8")
	start := time.Now()
	if ips, err := missing.LookupHost(t.Context(), "missing.example"); err == nil || time.Since(start) > dnsRetryDelay {
		t.Fatal("missing name", ips, err, time.Since(start))
	}
	// Every query fails at once: no answer, and no waiting for the timer.
	start = time.Now()
	if ips, err := newTunnelResolver(mapDialer{}, "1.1.1.1", "8.8.8.8").LookupHost(t.Context(), "example.com"); err == nil || time.Since(start) > dnsRetryDelay {
		t.Fatal("dead tunnel", ips, err, time.Since(start))
	}
}

func TestStatusDotAnswers(t *testing.T) {
	const custom = "http://example.com/"
	for _, test := range []struct {
		url, status string
		want        bool
	}{
		{"", "204 No Content", true},
		{"", "200 OK", false},
		{"", "302 Found", false},
		{custom, "200 OK", true},
		{custom, "204 No Content", true},
		{custom, "301 Moved", true},
		{custom, "403 Forbidden", false},
		{custom, "502 Bad Gateway", false},
	} {
		target, err := parseConnectivityURL(test.url)
		if err != nil {
			t.Fatal(err)
		}
		server, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := server.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Read(make([]byte, 1024))
			_, _ = c.Write([]byte("HTTP/1.1 " + test.status + "\r\n\r\n"))
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		ms, err := target.reachable(ctx, mapDialer{"192.0.2.1:80": server.Addr().String()}, "192.0.2.1")
		cancel()
		_ = server.Close()
		if (err == nil) != test.want || (ms > 0) != test.want {
			t.Errorf("%q %s: %d, %v", test.url, test.status, ms, err)
		}
		if err != nil && !strings.Contains(err.Error(), test.status[:3]) {
			t.Errorf("%s: %v", test.status, err)
		}
	}
}
