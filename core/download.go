package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// The app is excluded from its own VPN, so its own sockets stay on the physical
// network, where the hosts of the rule files can be unreachable. Downloads made
// here dial through the connected tunnel and resolve names inside it. They skip
// the regional routing rules on purpose.

// downloadRoots replaces the system certificates in tests. They must not load
// those: a process reads them once, and another test chooses its own.
var downloadRoots *x509.CertPool

type tunnelDownloadResponse struct {
	NoTunnel bool   `json:"noTunnel,omitempty"`
	Status   int    `json:"status,omitempty"`
	Error    string `json:"error,omitempty"`
}

// DownloadViaTunnel saves the body of a 200 response to path.
func (e *VpnEngine) DownloadViaTunnel(rawURL, path string, maxBytes int64, timeoutMs int) string {
	reply := func(response tunnelDownloadResponse) string {
		b, _ := json.Marshal(response)
		return string(b)
	}
	e.mu.Lock()
	running, mux := e.running, e.activeMux
	e.mu.Unlock()
	if !running || mux == nil || mux.closed.Load() {
		return reply(tunnelDownloadResponse{NoTunnel: true})
	}
	if timeoutMs <= 0 {
		timeoutMs = 90_000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	status, err := downloadToFile(ctx, mux, rawURL, path, maxBytes)
	response := tunnelDownloadResponse{Status: status}
	if err != nil {
		// The app shows this text; the request URL only makes it unreadable.
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			err = errors.New("连接超时")
		}
		response.Error = err.Error()
	}
	return reply(response)
}

func downloadToFile(ctx context.Context, dialer probeDialer, rawURL, path string, maxBytes int64) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	if request.URL.Scheme != "https" && request.URL.Scheme != "http" {
		return 0, errors.New("下载地址无效")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig:       &tls.Config{RootCAs: downloadRoots},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	out, err := os.Create(path)
	if err != nil {
		return response.StatusCode, err
	}
	written, err := io.Copy(out, io.LimitReader(response.Body, maxBytes+1))
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil && written > maxBytes {
		err = errors.New("规则文件过大")
	}
	return response.StatusCode, err
}
