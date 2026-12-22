package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	warpDefaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	wgConstruction           = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier             = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1              = "mac1----"
)

// High-success WARP UDP ports tried first (especially effective on mobile 4G/5G NATs)
var warpFastPorts = []int{
	2408, 500, 1701, 4500, 854, 894, 908, 928, 1002, 2371, 3138, 4233, 7156, 8854,
}

// Full Cloudflare WARP WireGuard UDP port list
var warpDefaultPorts = []int{
	2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890,
	891, 894, 903, 908, 928, 934, 939, 942, 943, 945,
	946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
	1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854,
	4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
	8319, 8742, 8854, 8886,
}

// Verified active Cloudflare WARP 8.x.x.x subnets (AS13335)
var warp8xCIDRs = []string{
	"8.6.112.0/24",
	"8.34.70.0/24",
	"8.34.146.0/24",
	"8.35.211.0/24",
	"8.39.125.0/24",
	"8.39.204.0/24",
	"8.39.214.0/24",
	"8.47.69.0/24",
}

// Classic Cloudflare WARP 162.159.x / 188.114.x subnets (100% verified active for consumer WARP;
// note: 162.159.193.0/24 is Zero Trust only and does not reply to consumer WARP handshakes)
var warpClassicCIDRs = []string{
	"162.159.192.0/24",
	"162.159.195.0/24",
	"188.114.96.0/24",
	"188.114.97.0/24",
	"188.114.98.0/24",
	"188.114.99.0/24",
}

// Default IPv4 scan includes ALL 14 globally verified active consumer WARP /24 subnets
// (8x 8.x.x.x subnets + 2x 162.159.x subnets + 4x 188.114.x subnets)
var warpDefaultCIDRs = append(append([]string{}, warp8xCIDRs...), warpClassicCIDRs...)

// Cloudflare IATA airport code -> friendly Chinese city/region name
var coloNames = map[string]string{
	"SIN": "新加坡",
	"HKG": "香港",
	"TPE": "台北",
	"KHH": "高雄",
	"NRT": "东京",
	"HND": "东京",
	"KIX": "大阪",
	"FUK": "福冈",
	"OKA": "冲绳",
	"ICN": "首尔",
	"LAX": "洛杉矶",
	"SJC": "圣何塞",
	"SFO": "旧金山",
	"SEA": "西雅图",
	"DFW": "达拉斯",
	"ORD": "芝加哥",
	"IAD": "阿什本",
	"EWR": "纽约",
	"JFK": "纽约",
	"MIA": "迈阿密",
	"ATL": "亚特兰大",
	"FRA": "法兰克福",
	"AMS": "阿姆斯特丹",
	"LHR": "伦敦",
	"CDG": "巴黎",
	"ZRH": "苏黎世",
	"SYD": "悉尼",
	"MEL": "墨尔本",
	"BKK": "曼谷",
	"KUL": "吉隆坡",
	"MNL": "马尼拉",
	"BOM": "孟买",
	"DEL": "德里",
	"YVR": "温哥华",
	"YYZ": "多伦多",
}

type WarpScanRequest struct {
	MasqueConfig      *MasqueConfig `json:"masqueConfig,omitempty"`
	ConnectivityURL   string        `json:"connectivityUrl"`
	ScanID            int64         `json:"scanId"`
	PrivateKey        string        `json:"privateKey"`
	PeerPublicKey     string        `json:"peerPublicKey"`
	AddressV4         string        `json:"addressV4"`
	Reserved          []byte        `json:"reserved"`
	CIDRs             []string      `json:"cidrs"`
	Scope             string        `json:"scope"` // "all" (default), "only_8x", "classic", "ipv6", "dual"
	Ports             []int         `json:"ports"`
	FastPorts         bool          `json:"fastPorts"`
	ProbeColo         bool          `json:"probeColo"`
	VerifyGoogle      bool          `json:"verifyGoogle"`
	VerifyConcurrency int           `json:"verifyConcurrency"`
	VerifyTimeoutMs   int           `json:"verifyTimeoutMs"`
	Concurrency       int           `json:"concurrency"`
	TimeoutMs         int           `json:"timeoutMs"`
	MaxIPs            int           `json:"maxIps"` // 0 = all IPs in CIDRs
}

type WarpNodeResult struct {
	Transport   string `json:"transport,omitempty"`
	updated     int64  // scan-local change number; never persisted
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	RttMs       int64  `json:"rttMs"`
	GoogleRttMs int64  `json:"googleRttMs,omitempty"`
	Colo        string `json:"colo,omitempty"`
	Region      string `json:"region,omitempty"`
}

type WarpScanProgress struct {
	Error          string           `json:"error,omitempty"`
	AuthRejected   bool             `json:"authRejected,omitempty"`
	Revision       int64            `json:"revision"`
	Scanning       bool             `json:"scanning"`
	Scanned        int64            `json:"scanned"`
	Total          int64            `json:"total"`
	Found          int64            `json:"found"`
	HandshakeFound int64            `json:"handshakeFound"`
	GoogleFailed   int64            `json:"googleFailed"`
	Phase          string           `json:"phase,omitempty"`
	Nodes          []WarpNodeResult `json:"nodes"`
}

var (
	scanMu              sync.Mutex
	scanCancel          context.CancelFunc
	scanCurrentID       int64
	scanCanceledThrough int64
	scanActive          atomic.Bool
	scanTotal           atomic.Int64
	scanDone            atomic.Int64
	scanFoundCount      atomic.Int64
	scanHandshakeCount  atomic.Int64
	scanGoogleFailCnt   atomic.Int64
	scanPhaseMu         sync.Mutex
	scanPhase           string
	scanFoundMu         sync.Mutex
	scanFoundList       []WarpNodeResult
	scanRevision        int64 // protected by scanFoundMu
)

func setScanPhase(p string) {
	scanPhaseMu.Lock()
	scanPhase = p
	scanPhaseMu.Unlock()
}

func getScanPhase() string {
	scanPhaseMu.Lock()
	defer scanPhaseMu.Unlock()
	return scanPhase
}

// Android assigns increasing IDs while holding the process-wide scan lock.
// Remember a stop arriving before its blocking JNI call has entered Go, and
// never let a late cancellation interrupt a newer scan. ID 0 is local-only.
func CancelWarpScan(id int64) {
	scanMu.Lock()
	defer scanMu.Unlock()
	scanCanceledThrough = max(scanCanceledThrough, id)
	if scanCancel != nil && (id == 0 || scanCurrentID == id) {
		scanCancel()
	}
}

// The backing slice is append-only during a scan. Region enrichment can
// safely update an index even while other workers publish or the UI polls.
func publishWarpNode(node WarpNodeResult) int {
	scanFoundMu.Lock()
	defer scanFoundMu.Unlock()
	idx := len(scanFoundList)
	scanRevision++
	node.updated = scanRevision
	scanFoundList = append(scanFoundList, node)
	scanFoundCount.Store(int64(idx + 1))
	return idx
}

func updateWarpRegion(idx int, colo, region string) {
	if colo == "" {
		return
	}
	scanFoundMu.Lock()
	defer scanFoundMu.Unlock()
	scanRevision++
	node := &scanFoundList[idx]
	node.Colo, node.Region, node.updated = colo, region, scanRevision
}

func warpNodeLess(a, b WarpNodeResult) bool {
	if a.RttMs != b.RttMs {
		return a.RttMs < b.RttMs
	}
	if a.IP != b.IP {
		return a.IP < b.IP
	}
	if a.Port != b.Port {
		return a.Port < b.Port
	}
	return a.Transport < b.Transport
}

func GetWarpScanProgressJSON() string { return warpScanProgressSince(-1) }

// The final response is always complete. Pollers request only new or enriched
// rows, not thousands of identical rows to sort, marshal and parse every tick.
func warpScanProgressSince(since int64) string {
	scanFoundMu.Lock()
	active := scanActive.Load()
	rev, count := scanRevision, len(scanFoundList)
	nodes := []WarpNodeResult{}
	if since <= 0 || since > rev {
		nodes = append(nodes, scanFoundList...)
	} else if since < rev {
		nodes = make([]WarpNodeResult, 0, min(int(rev-since), count))
		for _, n := range scanFoundList {
			if n.updated > since {
				nodes = append(nodes, n)
			}
		}
	}
	scanFoundMu.Unlock()
	if len(nodes) > 1 {
		sort.Slice(nodes, func(i, j int) bool { return warpNodeLess(nodes[i], nodes[j]) })
	}
	prog := WarpScanProgress{
		Revision:       rev,
		Scanning:       active,
		Scanned:        scanDone.Load(),
		Total:          scanTotal.Load(),
		Found:          int64(count),
		HandshakeFound: scanHandshakeCount.Load(),
		GoogleFailed:   scanGoogleFailCnt.Load(),
		Phase:          getScanPhase(),
		Nodes:          nodes,
	}
	b, _ := json.Marshal(prog)
	return string(b)
}

// buildWireGuardHandshakeInitiation constructs a real 148-byte Noise_IKpsk2
// WireGuard Handshake Initiation packet with valid TAI64N timestamp and MAC1.
func buildWireGuardHandshakeInitiation(localPriv, peerPub [32]byte, reserved []byte) ([]byte, uint32, error) {
	h, err := newWarpHandshake(localPriv, peerPub)
	if err != nil {
		return nil, 0, err
	}
	return h.packet(reserved)
}

// Only the static DH, local public key and initial transcript are constant
// for a scan. Never reuse a packet, ephemeral key, timestamp or sender ID.
type warpHandshake struct {
	localPub, peerPub, shared, initial, chain, mac [32]byte
}

func newWarpHandshake(localPriv, peerPub [32]byte) (*warpHandshake, error) {
	shared, err := curve25519.X25519(localPriv[:], peerPub[:])
	if err != nil {
		return nil, err
	}
	w := &warpHandshake{peerPub: peerPub, shared: [32]byte(shared), chain: blake2s.Sum256([]byte(wgConstruction))}
	curve25519.ScalarBaseMult(&w.localPub, &localPriv)
	h := blake2sSum(w.chain[:], []byte(wgIdentifier))
	w.initial = blake2sSum(h[:], peerPub[:])
	w.mac = blake2sSum([]byte(wgLabelMAC1), peerPub[:])
	return w, nil
}

func (w *warpHandshake) packet(reserved []byte) ([]byte, uint32, error) {
	var ephPriv, ephPub [32]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, 0, err
	}
	ephPriv[0] &= 248
	ephPriv[31] = (ephPriv[31] & 127) | 64
	curve25519.ScalarBaseMult(&ephPub, &ephPriv)

	chainKey := kdf1(w.chain, ephPub[:])
	h := blake2sSum(w.initial[:], ephPub[:])
	ss1, err := curve25519.X25519(ephPriv[:], w.peerPub[:])
	if err != nil {
		return nil, 0, err
	}
	var key [32]byte
	chainKey, key = kdf2(chainKey, ss1)

	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	var zeroNonce [12]byte
	encStatic := aead.Seal(nil, zeroNonce[:], w.localPub[:], h[:])
	h = blake2sSum(h[:], encStatic)

	chainKey, key = kdf2(chainKey, w.shared[:])

	var ts [12]byte
	now := time.Now().UTC()
	taiSecs := uint64(now.Unix()) + 4611686018427387914
	binary.BigEndian.PutUint64(ts[0:8], taiSecs)
	binary.BigEndian.PutUint32(ts[8:12], uint32(now.Nanosecond()))

	aead2, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	encTimestamp := aead2.Seal(nil, zeroNonce[:], ts[:], h[:])

	// Bytes [1..3] MUST be zero while computing MAC1; WARP reserved header is written AFTER MAC1.
	pkt := make([]byte, 148)
	pkt[0] = 1

	var senderIdxBytes [4]byte
	_, _ = rand.Read(senderIdxBytes[:])
	senderIdx := binary.LittleEndian.Uint32(senderIdxBytes[:])
	binary.LittleEndian.PutUint32(pkt[4:8], senderIdx)

	copy(pkt[8:40], ephPub[:])
	copy(pkt[40:88], encStatic)
	copy(pkt[88:116], encTimestamp)

	mac1Hash, err := blake2s.New128(w.mac[:])
	if err != nil {
		return nil, 0, err
	}
	mac1Hash.Write(pkt[0:116])
	copy(pkt[116:132], mac1Hash.Sum(nil))

	if len(reserved) == 3 {
		pkt[1] = reserved[0]
		pkt[2] = reserved[1]
		pkt[3] = reserved[2]
	}

	return pkt, senderIdx, nil
}

func blake2sSum(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacBlake2s(key, data []byte) [32]byte {
	var ipad, opad [64]byte
	var k [32]byte
	if len(key) > 64 {
		k = blake2s.Sum256(key)
		copy(ipad[:], k[:])
		copy(opad[:], k[:])
	} else {
		copy(ipad[:], key)
		copy(opad[:], key)
	}
	for i := 0; i < 64; i++ {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	h1, _ := blake2s.New256(nil)
	h1.Write(ipad[:])
	h1.Write(data)
	inner := h1.Sum(nil)

	h2, _ := blake2s.New256(nil)
	h2.Write(opad[:])
	h2.Write(inner)
	var out [32]byte
	copy(out[:], h2.Sum(nil))
	return out
}

func kdf1(key [32]byte, input []byte) [32]byte {
	prk := hmacBlake2s(key[:], input)
	return hmacBlake2s(prk[:], []byte{0x01})
}

func kdf2(key [32]byte, input []byte) ([32]byte, [32]byte) {
	prk := hmacBlake2s(key[:], input)
	t1 := hmacBlake2s(prk[:], []byte{0x01})
	buf := make([]byte, 33)
	copy(buf[:32], t1[:])
	buf[32] = 0x02
	t2 := hmacBlake2s(prk[:], buf)
	return t1, t2
}

// probeWarpEndpoint sends a genuine WireGuard Handshake Initiation packet over UDP
// (supporting both IPv4 and IPv6) and verifies a 92-byte Handshake Response (type 2)
// matching our sender index.
func probeWarpEndpoint(ctx context.Context, ip string, port int, handshakes *warpHandshake, reserved []byte, timeout time.Duration) (int64, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	network := "udp4"
	if strings.Contains(ip, ":") {
		network = "udp6"
	}
	dialer := net.Dialer{Timeout: timeout}
	c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		// Another port cannot create a missing network route (e.g. IPv6).
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			return -1, false
		}
		return 0, false
	}
	defer c.Close()
	pkt, senderIdx, err := handshakes.packet(reserved)
	if err != nil {
		return 0, false
	}

	// DialContext only covers dialing. Interrupt a pending read on handoff.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if ctx.Err() != nil {
		return 0, false
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := c.Write(pkt); err != nil {
		return 0, false
	}

	resp := make([]byte, 256)
	n, err := c.Read(resp)
	if err != nil || ctx.Err() != nil {
		return 0, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}

	if n == 92 && resp[0] == 2 {
		recvIdx := binary.LittleEndian.Uint32(resp[8:12])
		if recvIdx == senderIdx {
			return rtt, true
		}
	}
	if n == 64 && resp[0] == 3 {
		recvIdx := binary.LittleEndian.Uint32(resp[4:8])
		if recvIdx == senderIdx {
			return rtt, true
		}
	}
	return 0, false
}

// Do not re-initiate on the same peer inside the WireGuard 20ms window.
// Queued candidates usually need no delay at all.
type warpCandidate struct {
	node  WarpNodeResult
	ready time.Time
}

func (c warpCandidate) wait(ctx context.Context) bool {
	if left := time.Until(c.ready); left > 0 {
		timer := time.NewTimer(left)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return false
		}
	}
	return ctx.Err() == nil
}

func (req *WarpScanRequest) configFor(node WarpNodeResult) WireGuardConfig {
	return WireGuardConfig{PrivateKey: req.PrivateKey, PeerPublicKey: req.PeerPublicKey,
		Endpoint: net.JoinHostPort(node.IP, strconv.Itoa(node.Port)), AddressV4: req.AddressV4,
		Reserved: req.Reserved, MTU: 1280}
}

func (req *WarpScanRequest) probeEndpointColo(ctx context.Context, node WarpNodeResult) (string, string) {
	budget := 2500 * time.Millisecond
	if req.FastPorts {
		budget = min(budget, max(750*time.Millisecond, time.Duration(5*node.RttMs+250)*time.Millisecond))
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cfg := req.configFor(node)
	bind, err := newWarpProbeBind(probeCtx, cfg.Endpoint, node.RttMs, req.FastPorts, cancel)
	if err != nil {
		return "", ""
	}
	tnet, err := startWarpProbe(probeCtx, cfg, bind)
	if err != nil {
		return "", ""
	}
	defer tnet.Close()
	return lookupWarpColo(probeCtx, tnet, budget)
}

// Use a synchronous dial: an http.Transport can leave a detached dial running
// past cancellation while the probe's netstack is already being torn down.
func lookupWarpColo(parent context.Context, tnet probeDialer, timeout time.Duration) (string, string) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	c, err := tnet.DialContext(ctx, "tcp", "1.1.1.1:80")
	if err != nil {
		return "", ""
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	defer c.SetDeadline(time.Time{})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return "", ""
	}
	req.Close = true
	if err := req.Write(c); err != nil {
		return "", ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "colo=") {
			colo := strings.TrimSpace(strings.TrimPrefix(line, "colo="))
			region := coloNames[colo]
			if region == "" {
				region = colo
			}
			return colo, region
		}
	}
	return "", ""
}

// Interleave shuffled addresses from every subnet. Keep them as integers
// until selected: the normal 180-IP refresh does not need to create 3,556
// address strings and a separate map for every /24.
func sampleFreshIPsPerCIDR(cidrs []string, maxIPs int) []string {
	rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	blocks := make([][]uint32, 0, len(cidrs))
	total := 0
	for _, c := range cidrs {
		prefix, err := netip.ParsePrefix(c)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 16 || prefix.Bits() > 30 {
			continue
		}
		ip := prefix.Masked().Addr().As4()
		start := binary.BigEndian.Uint32(ip[:])
		entries := make([]uint32, (1<<(32-prefix.Bits()))-2)
		for i := range entries {
			entries[i] = start + uint32(i) + 1
		}
		rng.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
		blocks = append(blocks, entries)
		total += len(entries)
	}
	if maxIPs > 0 {
		total = min(total, maxIPs)
	}
	result := make([]string, 0, total)
	seen := make(map[uint32]struct{}, total)
	for i := 0; len(result) < total; i++ {
		more := false
		for _, block := range blocks {
			if i >= len(block) {
				continue
			}
			more = true
			v := block[i]
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			var bytes [4]byte
			binary.BigEndian.PutUint32(bytes[:], v)
			result = append(result, netip.AddrFrom4(bytes).String())
			if len(result) == total {
				break
			}
		}
		if !more {
			break
		}
	}
	return result
}

// sampleFreshIPv6Warp generates fresh randomized Cloudflare WARP IPv6 endpoints
// across 2606:4700:d0::/48 and 2606:4700:d1::/48 (following Cloudflare's real
// IPv4-embedded WARP v6 ingress pattern such as 2606:4700:d0::a29f:c001).
func sampleFreshIPv6Warp(count int) []string {
	if count <= 0 {
		count = 160
	}
	rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	prefixes := []string{"2606:4700:d0::", "2606:4700:d1::"}
	// Official embedded-v4 high 16-bit + 3rd octet blocks matching active WARP IPv4 ranges:
	// 162.159.192/195 -> a29f:c0/c3, 188.114.96..99 -> bc72:60..63
	embeddedBases := [][2]uint16{
		{0xa29f, 0xc000},
		{0xa29f, 0xc300},
		{0xbc72, 0x6000},
		{0xbc72, 0x6100},
		{0xbc72, 0x6200},
		{0xbc72, 0x6300},
	}

	seen := make(map[string]struct{}, count)
	out := make([]string, 0, count)

	// Always include the canonical engage.cloudflareclient.com AAAA seed first
	seeds := []string{
		"2606:4700:d0::a29f:c001",
		"2606:4700:d0::a29f:c301",
		"2606:4700:d1::a29f:c001",
		"2606:4700:d1::a29f:c301",
	}
	for _, s := range seeds {
		if len(out) < count {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	for attempts := 0; len(out) < count && attempts < count*6; attempts++ {
		pfx := prefixes[rng.Intn(len(prefixes))]
		var ip string
		if attempts%3 != 2 {
			// IPv4-embedded canonical pattern (highest live hit rate on China 4G/5G IPv6)
			base := embeddedBases[rng.Intn(len(embeddedBases))]
			host := uint16(1 + rng.Intn(254))
			ip = fmt.Sprintf("%s%x:%x", pfx, base[0], base[1]|host)
		} else {
			// General /48 random host inside 2606:4700:d0::/48 or d1::/48
			hi := uint16(rng.Intn(65536))
			lo := uint16(1 + rng.Intn(65534))
			ip = fmt.Sprintf("%s%x:%x", pfx, hi, lo)
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// Verify over this exact endpoint; the scan-local DNS hint is the only
// thing shared between probes. No live tunnel, cached results or direct HTTP.
func (req *WarpScanRequest) verifyEndpoint(ctx context.Context, cand warpCandidate, target *connectivityTarget, hint *atomic.Pointer[string]) bool {
	if !cand.wait(ctx) {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, time.Duration(req.VerifyTimeoutMs)*time.Millisecond)
	defer cancel()
	node := cand.node
	cfg := req.configFor(node)
	bind, err := newWarpProbeBind(probeCtx, cfg.Endpoint, node.RttMs, req.FastPorts, cancel)
	if err != nil {
		return false
	}
	tnet, err := startWarpProbe(probeCtx, cfg, bind)
	if err != nil {
		return false
	}
	// Never close the netstack while a DNS/TCP writer is still active.
	defer tnet.Close()
	var targetIP string
	if cached := hint.Load(); cached != nil {
		targetIP = *cached
	} else {
		targetIP, err = target.resolve(probeCtx, makeNetstackDNSResolver(tnet))
		if err != nil {
			return false
		}
		if !target.stock || targetIP != defaultConnectivityFallbackIP {
			hint.CompareAndSwap(nil, &targetIP)
		}
	}
	if probeCtx.Err() != nil {
		return false
	}
	start := time.Now()
	rawConn, err := tnet.DialContext(probeCtx, "tcp", net.JoinHostPort(targetIP, target.port))
	if err != nil {
		return false
	}

	// TCP through this specific tunnel is now up. Overlap the optional
	// label with TLS + HTTP instead of adding its RTT to every check. This
	// never opens another device, and even an early failure joins the read.
	var trace sync.WaitGroup
	var colo, region string
	if req.ProbeColo && probeCtx.Err() == nil {
		budget := 1200 * time.Millisecond
		if req.FastPorts {
			budget = min(budget, max(450*time.Millisecond, time.Duration(3*node.RttMs+120)*time.Millisecond))
		}
		trace.Go(func() { colo, region = lookupWarpColo(probeCtx, tnet, budget) })
	}
	node.GoogleRttMs, err = target.check(probeCtx, rawConn, start, false)
	if err != nil || probeCtx.Err() != nil {
		cancel()
		trace.Wait()
		return false
	}
	idx := publishWarpNode(node)
	trace.Wait()
	if ctx.Err() == nil {
		updateWarpRegion(idx, colo, region)
	}
	return true
}

func (req *WarpScanRequest) addresses() []string {
	switch req.Scope {
	case "ipv6":
		n := req.MaxIPs
		if n <= 0 {
			n = 240
		}
		return sampleFreshIPv6Warp(n)
	case "dual":
		// A zero IPv4 limit means a full scan, never pass it accidentally
		// when dividing a small quick-refresh budget between families.
		v4Max, v6Count := req.MaxIPs, 80
		if v4Max == 1 {
			return sampleFreshIPsPerCIDR(req.CIDRs, 1)
		}
		if v4Max > 1 {
			v6Count = max(1, v4Max/3)
			v4Max -= v6Count
		}
		v4 := sampleFreshIPsPerCIDR(req.CIDRs, v4Max)
		v6 := sampleFreshIPv6Warp(v6Count)
		ips := make([]string, 0, len(v4)+len(v6))
		for i := 0; i < max(len(v4), len(v6)); i++ {
			if i < len(v4) {
				ips = append(ips, v4[i])
			}
			if i < len(v6) {
				ips = append(ips, v6[i])
			}
		}
		return ips
	default:
		return sampleFreshIPsPerCIDR(req.CIDRs, req.MaxIPs)
	}
}

func beginWarpScan(id int64, total int, phase string) (context.Context, func()) {
	scanMu.Lock()
	defer scanMu.Unlock()
	if scanCancel != nil || (id != 0 && id <= scanCanceledThrough) {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	scanCancel, scanCurrentID = cancel, id
	scanTotal.Store(int64(total))
	scanDone.Store(0)
	scanFoundCount.Store(0)
	scanHandshakeCount.Store(0)
	scanGoogleFailCnt.Store(0)
	setScanPhase(phase)
	scanFoundMu.Lock()
	scanFoundList = nil
	scanRevision = 0
	scanActive.Store(true)
	scanFoundMu.Unlock()
	return ctx, func() {
		cancel()
		scanMu.Lock()
		scanActive.Store(false)
		scanCancel, scanCurrentID = nil, 0
		scanMu.Unlock()
	}
}

// RunWarpScan scans Cloudflare WARP IP ranges (supporting all 14 verified active IPv4
// /24 subnets including all 8 8.x.x.x blocks, plus IPv6 2606:4700:d0/d1::). For each
// unique IP, it stops immediately once ONE reachable port responds, guaranteeing at
// most ONE reachable port per unique IP. When VerifyGoogle is enabled, each discovered
// endpoint is concurrently verified against the selected HTTP(S) URL through
// a live WARP tunnel BEFORE being added to scanFoundList for real-time display.
func RunWarpScan(reqJSON string) string {
	var req WarpScanRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return `{"error":"invalid scan request"}`
	}

	var target *connectivityTarget
	if req.VerifyGoogle {
		var err error
		target, err = parseConnectivityURL(req.ConnectivityURL)
		if err != nil {
			b, _ := json.Marshal(map[string]string{"error": err.Error()})
			return string(b)
		}
	}
	if req.MasqueConfig != nil {
		return req.scanMasque(target)
	}
	if req.PeerPublicKey == "" {
		req.PeerPublicKey = warpDefaultPeerPublicKey
	}
	if len(req.CIDRs) == 0 {
		switch req.Scope {
		case "only_8x":
			req.CIDRs = warp8xCIDRs
		case "classic":
			req.CIDRs = warpClassicCIDRs
		case "ipv6":
			req.CIDRs = nil
		default:
			req.CIDRs = warpDefaultCIDRs
		}
	}
	if len(req.Ports) == 0 {
		if req.FastPorts {
			req.Ports = warpFastPorts
		} else {
			req.Ports = warpDefaultPorts
		}
	}
	// Keep mobile-friendly concurrency so 4G/5G carrier NATs don't drop UDP bursts
	if req.Concurrency <= 0 || req.Concurrency > 96 {
		req.Concurrency = 32
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 1150
	}
	// A verifier owns a WireGuard device and a TCP/IP stack. Keep a
	// separate, small bound even when all UDP candidates respond at once.
	if req.VerifyConcurrency <= 0 {
		req.VerifyConcurrency = 16
	}
	if req.VerifyConcurrency > maxWarpVerifiers {
		req.VerifyConcurrency = maxWarpVerifiers
	}
	if req.VerifyTimeoutMs <= 0 {
		req.VerifyTimeoutMs = 3800
	}

	var localPriv, peerPub [32]byte
	privRaw, err := base64.StdEncoding.DecodeString(req.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		_, _ = rand.Read(localPriv[:])
		localPriv[0] &= 248
		localPriv[31] = (localPriv[31] & 127) | 64
	} else {
		copy(localPriv[:], privRaw)
	}

	peerRaw, err := base64.StdEncoding.DecodeString(req.PeerPublicKey)
	if err != nil || len(peerRaw) != 32 {
		return `{"error":"invalid peer public key"}`
	}
	copy(peerPub[:], peerRaw)
	handshakes, err := newWarpHandshake(localPriv, peerPub)
	if err != nil {
		return `{"error":"invalid peer public key"}`
	}

	ips := req.addresses()

	ctx, finish := beginWarpScan(req.ScanID, len(ips), "probing")
	if ctx == nil {
		return `{"scanning":false,"nodes":[]}`
	}
	defer finish()

	verifyWorkers := min(req.VerifyConcurrency, len(ips))
	var verifyCh chan warpCandidate
	var verifyWg sync.WaitGroup
	if req.VerifyGoogle {
		// A short queue applies backpressure to discovery, especially while
		// a waiting connection is about to cancel the remaining work.
		verifyCh = make(chan warpCandidate, 2*verifyWorkers)
		var hint atomic.Pointer[string]
		for range verifyWorkers {
			verifyWg.Go(func() {
				for cand := range verifyCh {
					if ctx.Err() != nil {
						return
					}
					if !req.verifyEndpoint(ctx, cand, target, &hint) && ctx.Err() == nil {
						scanGoogleFailCnt.Add(1)
					}
				}
			})
		}
	}

	plan := newWarpPortPlan(&req)
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(req.Concurrency, len(ips)) {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(ips) {
					return
				}
				cand, ok := plan.find(ctx, ips[i], handshakes, req.Reserved)
				if ctx.Err() != nil {
					return
				}
				if ok {
					scanHandshakeCount.Add(1)
					if verifyCh != nil {
						select {
						case <-ctx.Done():
							return
						case verifyCh <- cand:
						}
					} else {
						publishWarpNode(cand.node)
					}
				}
				scanDone.Add(1)
			}
		})
	}
	wg.Wait()
	if verifyCh != nil {
		if ctx.Err() == nil {
			setScanPhase("verifying_google")
		}
		close(verifyCh)
		verifyWg.Wait()
	} else if req.ProbeColo && ctx.Err() == nil {
		setScanPhase("detecting_region")
		req.enrichWarpRegions(ctx)
	}

	scanActive.Store(false)
	setScanPhase("done")
	return GetWarpScanProgressJSON()
}

// HTTP check disabled: keep the existing fastest 24 plus up to 8 extra 8.x
// labels. Use fixed workers, not one waiting goroutine per result.
func (req *WarpScanRequest) enrichWarpRegions(ctx context.Context) {
	scanFoundMu.Lock()
	nodes := append([]WarpNodeResult(nil), scanFoundList...)
	scanFoundMu.Unlock()
	if len(nodes) == 0 {
		return
	}
	indices := make([]int, len(nodes))
	for i := range indices {
		indices[i] = i
	}
	sort.Slice(indices, func(i, j int) bool { return warpNodeLess(nodes[indices[i]], nodes[indices[j]]) })
	limit := min(24, len(indices))
	targets := indices[:limit]
	for _, idx := range indices[limit:] {
		if len(targets) >= limit+8 {
			break
		}
		if strings.HasPrefix(nodes[idx].IP, "8.") {
			targets = append(targets, idx)
		}
	}
	// Even a sole very fast endpoint should be ready for the device handshake.
	ready := time.Now().Add(25 * time.Millisecond)
	var next atomic.Int64
	var workers sync.WaitGroup
	for range min(req.VerifyConcurrency, 6, len(targets)) {
		workers.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(targets) {
					return
				}
				idx := targets[i]
				if !(warpCandidate{ready: ready}).wait(ctx) {
					return
				}
				colo, region := req.probeEndpointColo(ctx, nodes[idx])
				if ctx.Err() == nil {
					updateWarpRegion(idx, colo, region)
				}
			}
		})
	}
	workers.Wait()
}

// GenerateWireGuardKeyPairJSON generates a genuine X25519 WireGuard private & public key pair.
func GenerateWireGuardKeyPairJSON() string {
	var priv, pub [32]byte
	_, _ = rand.Read(priv[:])
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	curve25519.ScalarBaseMult(&pub, &priv)
	out := map[string]string{
		"privateKey": base64.StdEncoding.EncodeToString(priv[:]),
		"publicKey":  base64.StdEncoding.EncodeToString(pub[:]),
	}
	b, _ := json.Marshal(out)
	return string(b)
}
