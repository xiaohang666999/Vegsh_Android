package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// WarpVerifyRequest is one node of the connectivity pass that runs after a WARP
// node refresh. The node itself comes from that refresh; the account fields are
// needed to rebuild a tunnel dedicated to it.
type WarpVerifyRequest struct {
	VerifyID        int64          `json:"verifyId"`
	PrivateKey      string         `json:"privateKey"`
	PeerPublicKey   string         `json:"peerPublicKey"`
	AddressV4       string         `json:"addressV4"`
	Reserved        []byte         `json:"reserved"`
	AwgEnabled      bool           `json:"awgEnabled,omitempty"`
	AwgQuic         bool           `json:"awgQuic,omitempty"`
	FastPorts       bool           `json:"fastPorts"`
	TimeoutMs       int            `json:"timeoutMs"`
	ConnectivityURL string         `json:"connectivityUrl"`
	Node            WarpNodeResult `json:"node"`
}

// WarpVerifyResponse reports the connectivity of one node. RttMs holds the
// measured latency in milliseconds, or -1 when the node did not pass.
type WarpVerifyResponse struct {
	OK    bool  `json:"ok"`
	RttMs int64 `json:"rttMs"`
	// Canceled distinguishes a stopped pass from a node that failed the check.
	Canceled bool   `json:"canceled,omitempty"`
	Error    string `json:"error,omitempty"`
}

// =========================================================================
// Cancelable context shared by the sequential post-refresh probes
// =========================================================================

var warpVerifyMu sync.Mutex
var warpVerifyCancel context.CancelFunc
var warpVerifyCurrentID int64
var warpVerifyCanceledThrough int64

// beginWarpVerify admits one probe at a time and remembers stopped ids, so a
// canceled pass cannot start another node after the UI moved on.
func beginWarpVerify(id int64, timeout time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	warpVerifyMu.Lock()
	if id != 0 && id <= warpVerifyCanceledThrough {
		warpVerifyMu.Unlock()
		cancel()
		return nil, func() {}
	}
	if warpVerifyCancel != nil {
		warpVerifyCancel()
	}
	warpVerifyCurrentID = id
	warpVerifyCancel = cancel
	warpVerifyMu.Unlock()
	return ctx, func() {
		cancel()
		warpVerifyMu.Lock()
		if warpVerifyCurrentID == id {
			warpVerifyCancel = nil
		}
		warpVerifyMu.Unlock()
	}
}

// CancelWarpVerify stops the running probe. A zero id stops any pass; a known id
// also blocks that pass from issuing its next node.
func CancelWarpVerify(id int64) {
	warpVerifyMu.Lock()
	defer warpVerifyMu.Unlock()
	if id != 0 {
		warpVerifyCanceledThrough = max(warpVerifyCanceledThrough, id)
	}
	if warpVerifyCancel != nil && (id == 0 || warpVerifyCurrentID == id) {
		warpVerifyCancel()
	}
}

// VerifyWarpNode tests the connectivity of a single already discovered node over
// its own short-lived tunnel. It blocks for at most the request timeout and
// answers with the measured latency, so the caller can order the list.
func VerifyWarpNode(reqJSON string) string {
	response := func(r WarpVerifyResponse) string { b, _ := json.Marshal(r); return string(b) }
	var req WarpVerifyRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		return response(WarpVerifyResponse{RttMs: -1, Error: "连通性测试参数无效"})
	}
	target, err := parseConnectivityURL(req.ConnectivityURL)
	if err != nil {
		return response(WarpVerifyResponse{RttMs: -1, Error: err.Error()})
	}
	if req.Node.IP == "" || req.Node.Port < 1 || req.Node.Port > 65535 {
		return response(WarpVerifyResponse{RttMs: -1, Error: "WARP 节点无效"})
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 3800
	}
	ctx, finish := beginWarpVerify(req.VerifyID, time.Duration(req.TimeoutMs)*time.Millisecond)
	if ctx == nil {
		return response(WarpVerifyResponse{RttMs: -1, Canceled: true, Error: "连通性测试已停止"})
	}
	defer finish()
	if req.PeerPublicKey == "" {
		req.PeerPublicKey = warpDefaultPeerPublicKey
	}
	scan := WarpScanRequest{
		PrivateKey:      req.PrivateKey,
		PeerPublicKey:   req.PeerPublicKey,
		AddressV4:       req.AddressV4,
		Reserved:        req.Reserved,
		AwgEnabled:      req.AwgEnabled,
		AwgQuic:         req.AwgQuic,
		FastPorts:       req.FastPorts,
		VerifyTimeoutMs: req.TimeoutMs,
	}
	var hint atomic.Pointer[string]
	rtt, ok := scan.checkEndpoint(ctx, req.Node, target, &hint, false)
	switch {
	case ok:
		return response(WarpVerifyResponse{OK: true, RttMs: rtt})
	case errors.Is(ctx.Err(), context.Canceled):
		return response(WarpVerifyResponse{RttMs: -1, Canceled: true, Error: "连通性测试已停止"})
	default:
		return response(WarpVerifyResponse{RttMs: -1})
	}
}
