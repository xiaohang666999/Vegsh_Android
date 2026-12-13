package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ooni/minivpn/pkg/config"
	"github.com/ooni/minivpn/pkg/tunnel"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const masqueOpenVPNMTU = 1160

// Probe on a temporary IP stack attached to the established OpenVPN tunnel.
func probeOpenVPNConnectivity(
	ctx context.Context,
	ovpnTun *tunnel.TUN,
	assignedIP string,
	target *connectivityTarget,
	ip string,
	viaMasque bool,
) (int64, error) {
	localAddr, err := netip.ParseAddr(strings.TrimSpace(assignedIP))
	if err != nil || !localAddr.Is4() {
		localAddr = netip.MustParseAddr("10.211.1.2")
	}

	mtu := 1400
	if viaMasque {
		mtu = masqueOpenVPNMTU
	}
	netTun, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if err != nil {
		return -1, fmt.Errorf("create probe netstack: %w", err)
	}

	var stopping atomic.Bool

	// Goroutine 1: netstack -> ovpnTun (uplink IPv4 packets)
	uplinkDone := make(chan struct{})
	go func() {
		defer close(uplinkDone)
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for !stopping.Load() {
			n, rerr := netTun.Read(bufs, sizes, 0)
			if rerr != nil || n <= 0 {
				return
			}
			sz := sizes[0]
			if sz <= 0 || (bufs[0][0]>>4) != 4 {
				continue
			}
			// Must copy slice because minivpn's TUN.Write passes slice ownership on a channel
			pktCopy := make([]byte, sz)
			copy(pktCopy, bufs[0][:sz])
			_ = ovpnTun.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, werr := ovpnTun.Write(pktCopy); werr != nil && stopping.Load() {
				return
			}
		}
	}()

	// Goroutine 2: ovpnTun -> netstack (downlink IPv4 packets)
	downlinkDone := make(chan struct{})
	go func() {
		defer close(downlinkDone)
		buf := make([]byte, 65535)
		for !stopping.Load() {
			_ = ovpnTun.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, rerr := ovpnTun.Read(buf)
			if rerr != nil {
				if stopping.Load() || errors.Is(rerr, net.ErrClosed) {
					return
				}
				continue
			}
			if n <= 0 || (buf[0]>>4) != 4 {
				continue
			}
			_, _ = netTun.Write([][]byte{buf[:n]}, 0)
		}
	}()

	// Clean detach guarantees ZERO leaked goroutines and restores ovpnTun deadlines
	detach := func() {
		stopping.Store(true)
		_ = netTun.Close()
		_ = ovpnTun.SetReadDeadline(time.Now().Add(-time.Second))
		_ = ovpnTun.SetWriteDeadline(time.Now().Add(-time.Second))
		<-uplinkDone
		<-downlinkDone
		_ = ovpnTun.SetReadDeadline(time.Time{})
		_ = ovpnTun.SetWriteDeadline(time.Time{})
	}
	defer detach()

	return target.probe(ctx, tnet, ip, true)
}

// =========================================================================
// Parallel 20-worker VPNGate connectivity/latency tester
// =========================================================================

type VpnGateTestTarget struct {
	Key         string `json:"key"` // "ip:remotePort"
	HostName    string `json:"hostName"`
	IP          string `json:"ip"`
	RemotePort  int    `json:"remotePort"`
	OvpnDecoded string `json:"ovpnDecoded"`
}

type VpnGateTestRequest struct {
	MasqueConfig       *MasqueConfig       `json:"masqueConfig,omitempty"`
	ConnectivityURL    string              `json:"connectivityUrl"`
	UseWarp            bool                `json:"useWarp"`
	PreferActiveTunnel bool                `json:"preferActiveTunnel"`
	WarpConfig         WireGuardConfig     `json:"warpConfig"`
	Nodes              []VpnGateTestTarget `json:"nodes"`
	Concurrency        int                 `json:"concurrency"` // default 20
	TimeoutMs          int                 `json:"timeoutMs"`   // default 10000
}

type VpnGate204Result struct {
	Key   string `json:"key"`
	RttMs int64  `json:"rttMs"` // >0 = passed the configured URL, -1 = failed/timeout
	Error string `json:"error,omitempty"`
}

type VpnGateTestProgress struct {
	AuthRejected bool               `json:"authRejected,omitempty"`
	Testing      bool               `json:"testing"`
	Tested       int                `json:"tested"`
	Total        int                `json:"total"`
	Passed       int                `json:"passed"`
	Phase        string             `json:"phase"`
	RouteDesc    string             `json:"routeDesc,omitempty"`
	Error        string             `json:"error,omitempty"`
	Results      []VpnGate204Result `json:"results"`
}

var (
	vgTestMu     sync.Mutex
	vgTestCancel context.CancelFunc
	vgTestState  = VpnGateTestProgress{Results: []VpnGate204Result{}}
)

func CancelVpnGateTest() {
	vgTestMu.Lock()
	if vgTestCancel != nil {
		vgTestCancel()
		vgTestCancel = nil
	}
	vgTestState.Testing = false
	vgTestMu.Unlock()
}

func GetVpnGateTestProgressJSON() string {
	vgTestMu.Lock()
	snap := vgTestState
	snap.Results = append([]VpnGate204Result(nil), vgTestState.Results...)
	vgTestMu.Unlock()
	b, _ := json.Marshal(snap)
	return string(b)
}

func RunVpnGate204Tests(reqJSON string) string {
	var req VpnGateTestRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(VpnGateTestProgress{Error: "invalid request: " + err.Error()})
		return string(b)
	}

	check, err := parseConnectivityURL(req.ConnectivityURL)
	if err != nil {
		b, _ := json.Marshal(VpnGateTestProgress{Error: err.Error()})
		return string(b)
	}
	CancelVpnGateTest()

	if len(req.Nodes) == 0 {
		b, _ := json.Marshal(VpnGateTestProgress{Error: "没有可测试的 VPNGate 节点"})
		return string(b)
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 20
	}
	if req.Concurrency > 30 {
		req.Concurrency = 30
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 10000
	}

	ctx, cancel := context.WithCancel(context.Background())

	vgTestMu.Lock()
	vgTestCancel = cancel
	vgTestState = VpnGateTestProgress{
		Testing: true,
		Tested:  0,
		Total:   len(req.Nodes),
		Passed:  0,
		Phase:   "正在准备 WARP 测速通道…",
		Results: make([]VpnGate204Result, 0, len(req.Nodes)),
	}
	vgTestMu.Unlock()

	defer func() {
		cancel()
		vgTestMu.Lock()
		vgTestState.Testing = false
		if vgTestState.Error == "" {
			vgTestState.Phase = fmt.Sprintf("测试完成：%d/%d 通过连通性测试", vgTestState.Passed, vgTestState.Total)
		}
		vgTestMu.Unlock()
	}()

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	var resolver *net.Resolver
	routeDesc := "直连网络"
	viaMasque := false
	if req.UseWarp || req.PreferActiveTunnel || req.MasqueConfig != nil {
		route, err := globalEngine.warpForRequest(ctx, cancel, req.PreferActiveTunnel, &req.WarpConfig, req.MasqueConfig)
		if err != nil {
			vgTestMu.Lock()
			vgTestState.Error = err.Error()
			vgTestState.AuthRejected = errors.Is(err, errMasqueCredentials)
			vgTestMu.Unlock()
			return GetVpnGateTestProgressJSON()
		}
		defer route.close()
		viaMasque = route.info != nil
		if route.temporary != nil {
			pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
			pc, perr := route.net.DialContext(pCtx, "tcp", "1.1.1.1:80")
			pCancel()
			if perr != nil {
				vgTestMu.Lock()
				vgTestState.Error = fmt.Sprintf("WARP 测速通道 (%s) 无法连通，请先扫描可用 WARP 节点", route.endpoint)
				vgTestMu.Unlock()
				return GetVpnGateTestProgressJSON()
			}
			_ = pc.Close()
		}
		dialFn, resolver = route.net.DialContext, makeNetstackDNSResolver(route.net)
		routeDesc = route.label()
	}

	if dialFn == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		dialFn = d.DialContext
		resolver = net.DefaultResolver
	}

	ip, err := check.resolve(ctx, resolver)
	if err != nil {
		vgTestMu.Lock()
		vgTestState.Error = err.Error()
		vgTestMu.Unlock()
		return GetVpnGateTestProgressJSON()
	}
	workers := min(req.Concurrency, len(req.Nodes))

	vgTestMu.Lock()
	vgTestState.RouteDesc = routeDesc
	vgTestState.Phase = fmt.Sprintf("正在测试连通性（%d 并发，0/%d）…", workers, len(req.Nodes))
	vgTestMu.Unlock()

	jobs := make(chan VpnGateTestTarget, len(req.Nodes))
	for _, n := range req.Nodes {
		jobs <- n
	}
	close(jobs)

	perNodeTimeout := time.Duration(req.TimeoutMs) * time.Millisecond
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				rtt, errMsg := testSingleVpnGate204(ctx, dialFn, target.OvpnDecoded, check, ip, perNodeTimeout, viaMasque)
				vgTestMu.Lock()
				vgTestState.Tested++
				if rtt > 0 {
					vgTestState.Passed++
				}
				vgTestState.Results = append(vgTestState.Results, VpnGate204Result{
					Key:   target.Key,
					RttMs: rtt,
					Error: errMsg,
				})
				vgTestState.Phase = fmt.Sprintf(
					"连通性测试：%d/%d（已通过 %d 个）",
					vgTestState.Tested, vgTestState.Total, vgTestState.Passed,
				)
				vgTestMu.Unlock()
			}
		}()
	}
	wg.Wait()

	return GetVpnGateTestProgressJSON()
}

type simpleFuncDialer struct {
	connectTimeout time.Duration
	dialFn         func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *simpleFuncDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	cCtx := ctx
	var cancel context.CancelFunc
	if d.connectTimeout > 0 {
		cCtx, cancel = context.WithTimeout(ctx, d.connectTimeout)
		defer cancel()
	}
	return d.dialFn(cCtx, network, addr)
}

func testSingleVpnGate204(
	parentCtx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	ovpnRaw string,
	target *connectivityTarget, ip string,
	totalTimeout time.Duration,
	viaMasque bool,
) (int64, string) {
	opts, err := ParseOpenVPNConfig(ovpnRaw)
	if err != nil {
		return -1, "配置无效"
	}

	nodeCtx, cancel := context.WithTimeout(parentCtx, totalTimeout)
	defer cancel()

	// Phase 1: OpenVPN handshake (cap at 60% of budget, e.g., 6s)
	hsTimeout := (totalTimeout * 6) / 10
	if hsTimeout < 4*time.Second {
		hsTimeout = 4 * time.Second
	}
	hsCtx, hsCancel := context.WithTimeout(nodeCtx, hsTimeout)
	dialer := &simpleFuncDialer{
		connectTimeout: 4 * time.Second,
		dialFn:         dialFn,
	}
	ovpnCfg := config.NewConfig(config.WithOpenVPNOptions(opts))
	ovpnTun, err := tunnel.Start(hsCtx, dialer, ovpnCfg)
	hsCancel()
	if err != nil {
		return -1, err.Error()
	}
	defer func() { go ovpnTun.Close() }()

	assignedIP := extractIPString(ovpnTun.LocalAddr())
	if assignedIP == "" {
		assignedIP = "10.211.1.2"
	}

	// Phase 2: Check the configured URL inside the OpenVPN TUN
	pingCtx, pingCancel := context.WithTimeout(nodeCtx, 4500*time.Millisecond)
	rttMs, err := probeOpenVPNConnectivity(pingCtx, ovpnTun, assignedIP, target, ip, viaMasque)
	pingCancel()
	if err != nil {
		return -1, err.Error()
	}
	return rttMs, ""
}

// =========================================================================
// Single WARP node connectivity probe (for auto-failover connect)
// =========================================================================

type WarpGoogleProbeRequest struct {
	ConnectivityURL string          `json:"connectivityUrl"`
	WarpConfig      WireGuardConfig `json:"warpConfig"`
	TimeoutMs       int             `json:"timeoutMs"`
}

type WarpGoogleProbeResponse struct {
	OK    bool   `json:"ok"`
	RttMs int64  `json:"rttMs"`
	Error string `json:"error,omitempty"`
}

var warpProbeMu sync.Mutex
var warpProbeCancel context.CancelFunc
var warpProbeGeneration uint64

func beginWarpProbe(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	warpProbeMu.Lock()
	if warpProbeCancel != nil {
		warpProbeCancel()
	}
	warpProbeGeneration++
	id := warpProbeGeneration
	warpProbeCancel = cancel
	warpProbeMu.Unlock()
	return ctx, func() {
		cancel()
		warpProbeMu.Lock()
		if id == warpProbeGeneration {
			warpProbeCancel = nil
		}
		warpProbeMu.Unlock()
	}
}

func CancelWarpGoogleProbe() {
	warpProbeMu.Lock()
	cancel := warpProbeCancel
	warpProbeCancel = nil
	warpProbeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ProbeWarpGoogle204 brings up a temporary userspace WARP netstack for one endpoint,
// checks the configured URL inside the tunnel,
// and synchronously tears down the temporary WireGuard device before returning so
// the caller can immediately attach the real TUN (or fail over to the next node).
func ProbeWarpGoogle204(reqJSON string) string {
	var req WarpGoogleProbeRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "invalid probe request: " + err.Error()})
		return string(b)
	}
	target, err := parseConnectivityURL(req.ConnectivityURL)
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{RttMs: -1, Error: err.Error()})
		return string(b)
	}
	if req.WarpConfig.PrivateKey == "" || req.WarpConfig.Endpoint == "" {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "missing WARP config"})
		return string(b)
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 5000
	}

	ctx, cancel := beginWarpProbe(time.Duration(req.TimeoutMs) * time.Millisecond)
	defer cancel()

	cfg := req.WarpConfig
	if cfg.MTU <= 0 || cfg.MTU > 1280 {
		cfg.MTU = 1280
	}

	dev, tnet, err := startTempWarpNetstack(ctx, cfg)
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{OK: false, RttMs: -1, Error: "WARP 握手初始化失败: " + err.Error()})
		return string(b)
	}
	// Close synchronously before returning so real StartWireGuard never collides on the same key
	defer dev.Close()

	rttMs, err := target.probeInTunnel(ctx, tnet, false)
	if err != nil {
		b, _ := json.Marshal(WarpGoogleProbeResponse{RttMs: -1, Error: err.Error()})
		return string(b)
	}
	b, _ := json.Marshal(WarpGoogleProbeResponse{OK: true, RttMs: rttMs})
	return string(b)
}
