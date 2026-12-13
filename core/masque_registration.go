package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var masqueRegBaseURLs = []string{
	"https://api.cloudflareclient.com/v0a4471/reg",
	"https://api.cloudflareclient.com/v0a5641/reg",
	"https://api.cloudflareclient.com/v0a2158/reg",
}

// Android serializes enrollment. An ID also covers a cancellation arriving
// between dispatching a coroutine and entering the blocking JNI call.
var masqueRegistration struct {
	sync.Mutex
	current, cancelled int64
	cancel             context.CancelFunc
}

func cancelMasqueRegistration(id int64) {
	r := &masqueRegistration
	r.Lock()
	defer r.Unlock()
	r.cancelled = max(r.cancelled, id)
	if r.current == id && r.cancel != nil {
		r.cancel()
	}
}

func RegisterMasqueAccountJSON(id int64) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := &masqueRegistration
	r.Lock()
	if r.cancel != nil || id <= r.cancelled {
		r.Unlock()
		return `{"error":"MASQUE 注册已取消"}`
	}
	r.current, r.cancel = id, cancel
	r.Unlock()
	defer func() { r.Lock(); r.cancel = nil; r.current = 0; r.Unlock() }()
	result := registerMasqueAccount(ctx)
	b, _ := json.Marshal(result)
	return string(b)
}

type masqueDevice struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				V4H2  string `json:"v4_h2"`
				V6H2  string `json:"v6_h2"`
				H2V4  string `json:"h2_v4"`
				H2V6  string `json:"h2_v6"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

func masqueDeviceRequest(ctx context.Context, client *http.Client, method, address, token string, payload map[string]any) (masqueDevice, error) {
	var device masqueDevice
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return device, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return device, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return device, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return device, fmt.Errorf("Cloudflare %s HTTP %d", method, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return device, err
	}
	if len(raw) == 0 && method == http.MethodPatch {
		return device, nil
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return device, errors.New("Cloudflare 设备响应格式无效")
	}
	if len(envelope.Result) > 0 {
		raw = envelope.Result
	}
	if err = json.Unmarshal(raw, &device); err != nil {
		return device, errors.New("Cloudflare 设备配置格式无效")
	}
	return device, nil
}

func masqueIP(value string, ipv6 bool) (string, int) {
	s := strings.TrimSpace(value)
	var port int
	if host, p, err := net.SplitHostPort(s); err == nil {
		s = host
		if n, e := strconv.ParseUint(p, 10, 16); e == nil {
			port = int(n)
		}
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		s = prefix.Addr().String()
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil || a.Zone() != "" || !a.IsGlobalUnicast() || a.Unmap().Is6() != ipv6 {
		return "", 0
	}
	return a.Unmap().String(), port
}

func masqueDeviceConfig(d masqueDevice) (MasqueRegisterResponse, error) {
	for _, peer := range d.Config.Peers {
		pin, err := parseMasquePublicKey(peer.PublicKey)
		if err != nil || pin.Curve.Params().Name != "P-256" {
			continue
		}
		ep := peer.Endpoint
		v4, p4 := masqueIP(ep.V4, false)
		v6, p6 := masqueIP(ep.V6, true)
		h24, _ := masqueIP(ep.V4H2, false)
		h26, _ := masqueIP(ep.V6H2, true)
		if h24 == "" {
			h24, _ = masqueIP(ep.H2V4, false)
		}
		if h26 == "" {
			h26, _ = masqueIP(ep.H2V6, true)
		}
		if v4 == "" {
			v4 = masqueDefaultEndpointV4
		}
		addr4, _ := masqueIP(d.Config.Interface.Addresses.V4, false)
		addr6, _ := masqueIP(d.Config.Interface.Addresses.V6, true)
		if addr4 == "" {
			addr4 = "172.16.0.2"
		}
		ports := make([]int, 0, 8)
		seen := map[int]bool{}
		for _, p := range append([]int{p4, p6}, ep.Ports...) {
			if p > 0 && p <= 65535 && !seen[p] {
				ports = append(ports, p)
				seen[p] = true
			}
		}
		return MasqueRegisterResponse{
			OK: true, EndpointPublicKey: strings.TrimSpace(peer.PublicKey),
			EndpointV4: v4, EndpointV6: v6, EndpointH2V4: h24, EndpointH2V6: h26,
			Ports: ports, AddressV4: addr4, AddressV6: addr6,
		}, nil
	}
	return MasqueRegisterResponse{}, errors.New("Cloudflare 未返回有效的 MASQUE P-256 端点公钥")
}

func registerMasqueAccount(ctx context.Context) MasqueRegisterResponse {
	client := &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, priv, pub, err := generateMasqueECKeyPair()
	if err != nil {
		return MasqueRegisterResponse{Error: "无法创建 MASQUE 设备密钥"}
	}
	// This bootstrap identity is ephemeral and never used as a tunnel key.
	bootstrap, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return MasqueRegisterResponse{Error: "无法创建设备注册密钥"}
	}
	registration := map[string]any{
		"key":      base64.StdEncoding.EncodeToString(bootstrap.PublicKey().Bytes()),
		"key_type": "curve25519", "tunnel_type": "wireguard", "install_id": "", "fcm_token": "",
		"model": "Android", "type": "Android", "locale": "en_US", "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	activation := map[string]any{"key": pub, "key_type": "secp256r1", "tunnel_type": "masque", "warp_enabled": true}
	var lastErr error
	for _, base := range masqueRegBaseURLs {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		reg, err := masqueDeviceRequest(ctx, client, http.MethodPost, base, "", registration)
		if err != nil {
			lastErr = err
			continue
		}
		if reg.ID == "" || reg.Token == "" {
			lastErr = errors.New("Cloudflare 注册响应缺少设备凭据")
			continue
		}
		address := base + "/" + url.PathEscape(reg.ID)
		updated, err := masqueDeviceRequest(ctx, client, http.MethodPatch, address, reg.Token, activation)
		if err != nil {
			lastErr = err
			continue
		}
		result, err := masqueDeviceConfig(updated)
		if err != nil {
			refreshed, fetchErr := masqueDeviceRequest(ctx, client, http.MethodGet, address, reg.Token, nil)
			if fetchErr != nil {
				lastErr = fetchErr
				continue
			}
			result, err = masqueDeviceConfig(refreshed)
		}
		if err != nil {
			lastErr = err
			continue
		}
		result.DeviceID = reg.ID
		result.Token = reg.Token
		result.PrivateKey = priv
		result.PublicKey = pub
		return result
	}
	return MasqueRegisterResponse{Error: fmt.Sprintf("MASQUE 注册失败：%v", lastErr)}
}
