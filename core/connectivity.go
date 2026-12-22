package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Kept as the default for requests from existing clients. An invalid custom
// address is an error, never permission to contact a different site.
const defaultConnectivityURL = "http://cp.cloudflare.com/generate_204"
const defaultConnectivityFallbackIP = "104.16.132.229"

var errConnectivityURL = errors.New("连通性测试网址无效，请使用 HTTP 或 HTTPS 网址")

// Immutable for the duration of one scan/batch. The resolved IP is used only
// for the TCP connection; HTTP Host, request target and TLS use the URL.
type connectivityTarget struct {
	host    string
	port    string
	secure  bool
	stock   bool
	request []byte
}

type probeDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func parseConnectivityURL(raw string) (*connectivityTarget, error) {
	if raw == "" {
		raw = defaultConnectivityURL
	}
	// Android supplies an ASCII, percent-encoded URL (including IDN hosts).
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\") {
		return nil, errConnectivityURL
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 127 {
			return nil, errConnectivityURL
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Opaque != "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, errConnectivityURL
	}
	host := u.Hostname()
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || strings.HasPrefix(u.Host, "[") != ip.Is6() {
			return nil, errConnectivityURL
		}
	} else {
		if strings.HasPrefix(u.Host, "[") || len(host) > 253 {
			return nil, errConnectivityURL
		}
		for _, part := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return nil, errConnectivityURL
			}
			for _, c := range part {
				if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
					return nil, errConnectivityURL
				}
			}
		}
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, errConnectivityURL
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	} else if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, errConnectivityURL
	}
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Close: true, Header: http.Header{"User-Agent": {"Mozilla/5.0"}}}
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		return nil, errConnectivityURL
	}
	return &connectivityTarget{host: host, port: port, secure: u.Scheme == "https", stock: raw == defaultConnectivityURL, request: wire.Bytes()}, nil
}

// resolve keeps node verification working when only DNS misbehaves: the default
// URL falls back to a fixed Cloudflare address.
func (t *connectivityTarget) resolve(ctx context.Context, resolver *net.Resolver) (string, error) {
	ip, err := t.lookup(ctx, resolver)
	if err != nil && t.stock && resolver != nil && ctx.Err() == nil {
		return defaultConnectivityFallbackIP, nil
	}
	return ip, err
}

// The caller chooses a resolver on the actual route, not the Android default
// network. Some inner tunnels are IPv4-only, so prefer an A record.
func (t *connectivityTarget) lookup(ctx context.Context, resolver *net.Resolver) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a, err := netip.ParseAddr(t.host); err == nil {
		return a.Unmap().String(), nil
	}
	if resolver == nil {
		return "", errors.New("测试网址缺少 DNS 解析通道")
	}
	rctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	ips, err := resolver.LookupHost(rctx, t.host)
	cancel()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	var v6 string
	if err == nil {
		for _, value := range ips {
			ip, err := netip.ParseAddr(value)
			if err != nil {
				continue
			}
			if ip.Unmap().Is4() {
				return ip.Unmap().String(), nil
			}
			if v6 == "" {
				v6 = ip.String()
			}
		}
	}
	// The default URL sticks to IPv4; resolve() supplies its fallback.
	if v6 != "" && !t.stock {
		return v6, nil
	}
	return "", errors.New("无法解析连通性测试网址")
}

func (t *connectivityTarget) probe(ctx context.Context, d probeDialer, ip string, strict204 bool) (int64, error) {
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, t.port))
	if err != nil {
		return -1, fmt.Errorf("无法连接测试网址: %w", err)
	}
	return t.check(ctx, c, start, strict204)
}

func (t *connectivityTarget) probeInTunnel(ctx context.Context, d probeDialer, strict204 bool) (int64, error) {
	ip, err := t.resolve(ctx, makeNetstackDNSResolver(d))
	if err != nil {
		return -1, err
	}
	return t.probe(ctx, d, ip, strict204)
}

// Own exactly one connection. Read only a bounded status line: no redirect,
// response body, cookies, idle HTTP transport or detached dial goroutine.
func (t *connectivityTarget) check(ctx context.Context, raw net.Conn, start time.Time, strict204 bool) (int64, error) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(5 * time.Second)
	}
	_ = raw.SetDeadline(dl)
	c := raw
	if t.secure {
		secure := tls.Client(raw, &tls.Config{ServerName: t.host, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			return -1, fmt.Errorf("连通性测试 TLS 握手失败: %w", err)
		}
		c = secure
	}
	if n, err := c.Write(t.request); err != nil || n != len(t.request) {
		return -1, errors.New("发送连通性测试请求失败")
	}
	line, err := bufio.NewReaderSize(c, 1024).ReadSlice('\n')
	if err != nil {
		return -1, errors.New("读取连通性测试响应失败")
	}
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	fields := bytes.Fields(line)
	if len(fields) < 2 || (string(fields[0]) != "HTTP/1.1" && string(fields[0]) != "HTTP/1.0") || len(fields[1]) != 3 {
		return -1, errors.New("连通性测试响应格式错误")
	}
	code, err := strconv.Atoi(string(fields[1]))
	if err != nil || code < 100 || code > 599 {
		return -1, errors.New("连通性测试响应格式错误")
	}
	// Preserve stricter checks of the default 204 endpoint on exit nodes.
	// A user-selected URL can also be a simple page returning 200.
	allowOK := !strict204 || !t.stock
	if code != http.StatusNoContent && !(allowOK && code == http.StatusOK) {
		return -1, fmt.Errorf("连通性测试返回 HTTP %d", code)
	}
	return max(1, time.Since(start).Milliseconds()), nil
}
