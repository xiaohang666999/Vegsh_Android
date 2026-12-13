package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

func masqueScanError(err error) string {
	b, _ := json.Marshal(WarpScanProgress{Error: err.Error(), AuthRejected: errors.Is(err, errMasqueCredentials), Nodes: []WarpNodeResult{}})
	return string(b)
}

// Each candidate gets a single authenticated CONNECT-IP attempt. H2/TCP and
// H3/QUIC are distinct rows, including when both use the same host and port.
func (r *WarpScanRequest) scanMasque(check *connectivityTarget) string {
	dialer, err := newMasqueDialer(*r.MasqueConfig)
	if err != nil {
		return masqueScanError(err)
	}
	ctx, finish := beginWarpScan(r.ScanID, len(dialer.targets), "masque")
	if ctx == nil {
		return `{"scanning":false,"nodes":[]}`
	}
	defer finish()
	dialTimeout := 5 * time.Second
	if r.FastPorts {
		dialTimeout = 3500 * time.Millisecond
	}
	var next atomic.Int64
	var rejected atomic.Bool
	var workers sync.WaitGroup
	for range min(6, len(dialer.targets)) {
		workers.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(dialer.targets) {
					return
				}
				err := r.probeMasqueCandidate(ctx, dialer, dialer.targets[i], dialTimeout, check)
				if errors.Is(err, errMasqueCredentials) {
					rejected.Store(true)
				}
				scanDone.Add(1)
			}
		})
	}
	workers.Wait()
	scanActive.Store(false)
	setScanPhase("done")
	if ctx.Err() == nil && scanFoundCount.Load() == 0 {
		if rejected.Load() && scanHandshakeCount.Load() == 0 {
			return masqueScanError(errMasqueCredentials)
		}
		if scanGoogleFailCnt.Load() > 0 {
			return masqueScanError(errors.New("MASQUE 已握手，但未通过连通性测试"))
		}
		return masqueScanError(errors.New("未找到可用的 MASQUE 节点，请检查网络或切换地址范围"))
	}
	return GetWarpScanProgressJSON()
}

func (r *WarpScanRequest) probeMasqueCandidate(ctx context.Context, d *masqueDialer, option MasqueTarget, timeout time.Duration, check *connectivityTarget) error {
	session, err := d.dial(ctx, option, timeout)
	if err != nil {
		return err
	}
	defer session.Close()
	scanHandshakeCount.Add(1)
	ap, err := netip.ParseAddrPort(option.Endpoint)
	if err != nil {
		return err
	}
	node := WarpNodeResult{IP: ap.Addr().String(), Port: int(ap.Port()), Transport: session.info.Transport, RttMs: session.info.RttMs}
	if check != nil {
		if err = session.startBridge(*r.MasqueConfig); err != nil {
			return err
		}
		if err = session.check(ctx, check); err != nil {
			if ctx.Err() == nil {
				scanGoogleFailCnt.Add(1)
			}
			return err
		}
		node.GoogleRttMs = session.info.CheckMs
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	id := publishWarpNode(node)
	if check != nil && r.ProbeColo && ctx.Err() == nil {
		colo, region := lookupWarpColo(ctx, session.network, time.Second)
		if ctx.Err() == nil {
			updateWarpRegion(id, colo, region)
		}
	}
	return nil
}
