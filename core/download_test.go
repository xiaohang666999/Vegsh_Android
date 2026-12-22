package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// fakeTunnel stands in for the connected tunnel: DNS goes to one local server
// and everything else to another, and every requested address is recorded.
type fakeTunnel struct {
	web, dns string
	mu       sync.Mutex
	dialed   []string
}

func (f *fakeTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, network+" "+address)
	f.mu.Unlock()
	var dialer net.Dialer
	if strings.HasSuffix(address, ":53") {
		return dialer.DialContext(ctx, "udp", f.dns)
	}
	return dialer.DialContext(ctx, network, f.web)
}

func (f *fakeTunnel) DialUDPAddrPort(netip.AddrPort, netip.AddrPort) (*gonet.UDPConn, error) {
	return nil, errors.New("unused")
}

func connectedEngine(t *testing.T, tunnel *fakeTunnel) *VpnEngine {
	t.Helper()
	device, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	mux := newTunnelMux(device, tunnel)
	t.Cleanup(mux.Close)
	return &VpnEngine{running: true, activeMux: mux}
}

func download(t *testing.T, e *VpnEngine, url string, maxBytes int64) (tunnelDownloadResponse, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	var response tunnelDownloadResponse
	if err := json.Unmarshal([]byte(e.DownloadViaTunnel(url, path, maxBytes, 10_000)), &response); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(path)
	return response, string(body)
}

func TestDownloadViaTunnel(t *testing.T) {
	// The address the name resolves to is on the direct list, and still tunneled.
	loadTestRoute(t)
	direct := redirectGeoDial(t, "127.0.0.1:1", "127.0.0.1:1")
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			http.Redirect(w, r, "/rules.txt", http.StatusFound)
		case "/rules.txt":
			_, _ = w.Write([]byte("1.0.1.0/24\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer web.Close()
	tunnel := &fakeTunnel{web: web.Listener.Addr().String(), dns: physicalDNS(t, netip.MustParseAddr("203.0.113.9"))}
	engine := connectedEngine(t, tunnel)

	response, body := download(t, engine, "http://rules.example/latest", 1024)
	if response.Status != 200 || response.Error != "" || body != "1.0.1.0/24\n" {
		t.Fatalf("download: %+v %q", response, body)
	}
	if !slices.Contains(tunnel.dialed, "udp 1.1.1.1:53") || !slices.Contains(tunnel.dialed, "tcp 203.0.113.9:80") {
		t.Fatalf("name or connection left the tunnel: %v", tunnel.dialed)
	}
	if len(direct) != 0 {
		t.Fatalf("dialed directly: %s", <-direct)
	}

	if response, body = download(t, engine, "http://rules.example/missing", 1024); response.Status != 404 || response.Error == "" || body != "" {
		t.Fatalf("missing: %+v %q", response, body)
	}
	if response, _ = download(t, engine, "http://rules.example/rules.txt", 4); response.Error == "" {
		t.Fatal("oversized file accepted")
	}
	if response, _ = download(t, engine, "file:///etc/hosts", 1024); response.Error == "" {
		t.Fatal("non web address accepted")
	}
}

func TestDownloadViaTunnelChecksCertificates(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer web.Close()
	downloadRoots = x509.NewCertPool() // trusts nothing
	t.Cleanup(func() { downloadRoots = nil })
	engine := connectedEngine(t, &fakeTunnel{web: web.Listener.Addr().String()})
	response, _ := download(t, engine, "https://203.0.113.9/rules.txt", 1024)
	if !strings.Contains(response.Error, "certificate") {
		t.Fatalf("untrusted certificate: %+v", response)
	}
}

func TestDownloadViaTunnelNeedsAConnection(t *testing.T) {
	response, _ := download(t, &VpnEngine{}, "https://example.com/rules.txt", 1024)
	if !response.NoTunnel || response.Status != 0 {
		t.Fatalf("without a tunnel: %+v", response)
	}
}
