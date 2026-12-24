package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func (s *masqueSession) check(ctx context.Context, target *connectivityTarget) error {
	if target == nil {
		return s.network.ctx.Err()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.network.ctx, cancel)
	defer stop()
	ms, err := target.probeInTunnel(checkCtx, s.network, false)
	if err != nil {
		return err
	}
	s.info.CheckMs = ms
	return checkCtx.Err()
}

// Keep the verified CONNECT-IP stream. A fallback must pass the same check
// before its endpoint and negotiated transport can be reported to Android.
func startMasqueNetstack(ctx context.Context, cfg MasqueConfig, target *connectivityTarget) (*masqueSession, error) {
	dialer, err := newMasqueDialer(cfg)
	if err != nil {
		return nil, err
	}
	var lastErr error
	var rejected, authenticated bool
	timeout := 5 * time.Second
	if len(dialer.targets) == 1 {
		timeout = 8 * time.Second
	}
	for i, option := range dialer.targets {
		if ctx.Err() != nil {
			break
		}
		if cfg.onDial != nil {
			cfg.onDial(i, len(dialer.targets), option.Endpoint)
		}
		session, err := dialer.dial(ctx, option, timeout)
		if err != nil {
			if errors.Is(err, errMasqueCredentials) {
				if rejected && !authenticated {
					return nil, errMasqueCredentials
				}
				rejected = true
			}
			lastErr = err
			continue
		}
		authenticated = true
		if err := session.startBridge(cfg); err != nil {
			session.Close()
			return nil, err
		}
		err = session.check(ctx, target)
		if err == nil && ctx.Err() == nil && session.network.ctx.Err() == nil {
			return session, nil
		}
		session.Close()
		if err == nil {
			err = net.ErrClosed
		}
		lastErr = err
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	if rejected && !authenticated {
		return nil, errMasqueCredentials
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if authenticated && errors.Is(lastErr, errMasqueCredentials) {
		return nil, errors.New("MASQUE 端点未通过连通性测试")
	}
	return nil, fmt.Errorf("MASQUE 端点不可用：%w", lastErr)
}

func ProbeMasqueGoogle204(reqJSON string) string {
	response := func(r MasqueProbeResponse) string { b, _ := json.Marshal(r); return string(b) }
	var req MasqueProbeRequest
	if json.Unmarshal([]byte(reqJSON), &req) != nil {
		return response(MasqueProbeResponse{Error: "MASQUE 检测参数无效"})
	}
	if req.MasqueConfig.PrivateKey == "" {
		_ = json.Unmarshal([]byte(reqJSON), &req.MasqueConfig)
	}
	target, err := parseConnectivityURL(req.ConnectivityURL)
	if err != nil {
		return response(MasqueProbeResponse{Error: err.Error()})
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 12000
	}
	ctx, cancel := beginWarpProbe(time.Duration(req.TimeoutMs) * time.Millisecond)
	defer cancel()
	s, err := startMasqueNetstack(ctx, req.MasqueConfig, target)
	if err != nil {
		return response(MasqueProbeResponse{RttMs: -1, Error: err.Error(), AuthRejected: errors.Is(err, errMasqueCredentials)})
	}
	defer s.Close()
	return response(MasqueProbeResponse{OK: true, RttMs: s.info.CheckMs, Transport: s.info.Transport, Endpoint: s.info.Endpoint})
}

type masqueStartResponse struct {
	Connection   *MasqueConnection `json:"connection,omitempty"`
	AuthRejected bool              `json:"authRejected,omitempty"`
	Error        string            `json:"error,omitempty"`
}

func (e *VpnEngine) startMasqueJSON(tunFd int, raw string) string {
	var cfg MasqueConfig
	var result masqueStartResponse
	if json.Unmarshal([]byte(raw), &cfg) != nil {
		result.Error = "MASQUE 配置格式无效"
	} else {
		info, err := e.StartMasque(tunFd, cfg)
		if err != nil {
			result.Error = err.Error()
			result.AuthRejected = errors.Is(err, errMasqueCredentials)
		} else {
			result.Connection = &info
		}
	}
	b, _ := json.Marshal(result)
	return string(b)
}

func (e *VpnEngine) watchMasque(id uint64, s *masqueSession) {
	if s == nil {
		return
	}
	go func() {
		<-s.network.ctx.Done()
		e.handleTunnelDrop(id, "MASQUE 隧道已断开")
	}()
}

// The descriptor is borrowed only for this JNI call. Android closes its own
// ParcelFileDescriptor on every path, and the session owns a nonblocking copy.
func (e *VpnEngine) StartMasque(tunFd int, cfg MasqueConfig) (MasqueConnection, error) {
	var target *connectivityTarget
	var err error
	if cfg.ConnectivityURL != "" {
		target, err = parseConnectivityURL(cfg.ConnectivityURL)
		if err != nil {
			return MasqueConnection{}, err
		}
	}
	e.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	e.mu.Lock()
	e.attemptID++
	id := e.attemptID
	e.connecting = true
	e.mode = "masque"
	e.endpoint = cfg.Endpoint
	e.phase = "正在建立 MASQUE 隧道…"
	e.lastError = ""
	e.connectCancel = cancel
	e.mu.Unlock()
	fail := func(err error) (MasqueConnection, error) {
		if e.isAborted(id) {
			return MasqueConnection{}, errors.New("连接已取消")
		}
		e.setFailed(id, err.Error())
		return MasqueConnection{}, err
	}
	session, err := startMasqueNetstack(ctx, cfg, target)
	if err != nil {
		return fail(err)
	}
	fd, err := syscall.Dup(tunFd)
	if err != nil {
		session.Close()
		return fail(err)
	}
	syscall.CloseOnExec(fd)
	if err = syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		session.Close()
		return fail(err)
	}
	file := os.NewFile(uintptr(fd), "vegsh-masque-tun")
	if file == nil {
		_ = syscall.Close(fd)
		session.Close()
		return fail(errors.New("无效的 TUN 文件描述符"))
	}
	e.mu.Lock()
	if e.attemptID != id || ctx.Err() != nil || session.network.ctx.Err() != nil {
		e.mu.Unlock()
		_ = file.Close()
		session.Close()
		return fail(errors.New("MASQUE 隧道已关闭"))
	}
	e.masqueSess = session
	e.tunFile = file
	e.rxBytes.Store(0)
	e.txBytes.Store(0)
	e.activeMux = session.attachAndroid(e, file)
	e.connectCancel = nil
	e.running = true
	e.connecting = false
	e.phase = ""
	e.endpoint = session.info.Endpoint
	e.exitNode = fmt.Sprintf("Cloudflare MASQUE %s (%s)", session.info.Transport, e.endpoint)
	e.assignedIP = cfg.AddressV4
	e.mu.Unlock()
	e.watchMasque(id, session)
	return session.info, nil
}
