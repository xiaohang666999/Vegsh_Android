package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

const (
	warpHopHandshake = 3 * time.Second  // a node that has not answered by now is skipped
	warpHopTimeout   = 5 * time.Second  // limit for one node to carry traffic
	warpHopBudget    = 30 * time.Second // limit for all nodes together
)

var errWarpHopSilent = errors.New("隧道无响应")

// dialWarpHop opens the first hop of a chain over WireGuard. When a node does
// not carry traffic in time, it is closed and the next one is tried.
func (e *VpnEngine) dialWarpHop(ctx context.Context, id uint64, cfg WireGuardConfig) (*device.Device, tunnelNetwork, string, error) {
	hopCtx, cancel := context.WithTimeoutCause(ctx, warpHopBudget, errWarpHopSilent)
	defer cancel()
	endpoints := append([]string{cfg.Endpoint}, cfg.Alternatives...)
	tried := 0
	var lastErr error
	for i, endpoint := range endpoints {
		if hopCtx.Err() != nil {
			break
		}
		tried++
		cfg.Endpoint = endpoint
		e.setWarpHopPhase(id, i, len(endpoints), endpoint)
		dev, tnet, err := newWarpNetstack(hopCtx, cfg)
		if err == nil {
			if !e.setPendingHop(id, dev, endpoint) {
				dev.Close()
				return nil, nil, "", context.Canceled
			}
			if err = waitWarpHop(hopCtx, dev, tnet); err == nil {
				return dev, tnet, endpoint, nil
			}
			e.setPendingHop(id, nil, endpoint)
			dev.Close()
		}
		if ctx.Err() != nil || e.isAborted(id) {
			return nil, nil, "", context.Canceled
		}
		lastErr = err
	}
	if tried > 1 {
		return nil, nil, "", fmt.Errorf("第1跳已尝试 %d 个 WARP 节点，均无法建立隧道，请检查网络或重新扫描节点（%v）", tried, lastErr)
	}
	return nil, nil, "", fmt.Errorf("第1跳 WARP 节点 (%s) 无法建立隧道，请检查网络或重新扫描节点（%v）", cfg.Endpoint, lastErr)
}

// setPendingHop lets Stop close the device. It reports false once the attempt is over.
func (e *VpnEngine) setPendingHop(id uint64, dev *device.Device, endpoint string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.attemptID != id {
		return false
	}
	e.pendingDev = dev
	e.endpoint = endpoint
	return true
}

func (e *VpnEngine) setWarpHopPhase(id uint64, index, total int, node string) {
	if index == 0 {
		e.setPhase(id, fmt.Sprintf("链式第1跳：正在建立 WARP 隧道 (%s)…", node))
		return
	}
	e.setPhase(id, fmt.Sprintf("WARP 节点连接失败，自动切换 [%d/%d] (%s)…", index+1, total, node))
}

func waitWarpHop(ctx context.Context, dev *device.Device, tnet tunnelNetwork) error {
	dialCtx, cancel := context.WithTimeoutCause(ctx, warpHopTimeout, errWarpHopSilent)
	defer cancel()
	waitCtx, giveUp := context.WithCancelCause(dialCtx)
	defer giveUp(nil)
	early := time.AfterFunc(warpHopHandshake, func() {
		if done, err := handshakeDone(dev); err != nil || !done {
			giveUp(errors.New("握手无响应"))
		}
	})
	defer early.Stop()
	c, err := tnet.DialContext(waitCtx, "tcp", "1.1.1.1:443")
	if err != nil {
		if cause := context.Cause(waitCtx); cause != nil {
			return cause
		}
		return err
	}
	return c.Close()
}

// handshakeDone reports whether the peer of dev has completed a handshake.
func handshakeDone(dev *device.Device) (bool, error) {
	ipc, err := dev.IpcGet()
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(ipc, "\n") {
		if sec, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && sec != "" && sec != "0" {
			return true, nil
		}
	}
	return false, nil
}
