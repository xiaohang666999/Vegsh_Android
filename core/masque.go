package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

const (
	masqueDefaultSNI        = "consumer-masque.cloudflareclient.com"
	masqueDefaultConnectURI = "https://cloudflareaccess.com"
	masqueDefaultEndpointV4 = "162.159.198.1"
	masqueDefaultMTU        = 1280
	masqueH3                = "H3/QUIC"
	masqueH2                = "H2/TCP"
)

var errMasqueCredentials = errors.New("MASQUE 设备凭据被拒绝")

type MasqueTarget struct {
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
}

type MasqueConnection struct {
	MasqueTarget
	RttMs   int64 `json:"rttMs"`
	CheckMs int64 `json:"checkMs,omitempty"`
}

type MasqueConfig struct {
	Transport         string         `json:"transport,omitempty"`
	Alternatives      []MasqueTarget `json:"alternatives,omitempty"`
	ConnectivityURL   string         `json:"connectivityUrl,omitempty"`
	PrivateKey        string         `json:"privateKey"`        // base64(SEC1 ECPrivateKey DER, P-256)
	EndpointPublicKey string         `json:"endpointPublicKey"` // PEM or base64(PKIX SPKI DER)
	Endpoint          string         `json:"endpoint"`          // e.g. "162.159.198.1:443"
	AddressV4         string         `json:"addressV4"`         // e.g. "172.16.0.2"
	AddressV6         string         `json:"addressV6"`         // e.g. "2606:4700:..."
	SNI               string         `json:"sni,omitempty"`
	ConnectURI        string         `json:"connectUri,omitempty"`
	UseHTTP2          bool           `json:"useHttp2,omitempty"`
	MTU               int            `json:"mtu,omitempty"`
}

type MasqueRegisterResponse struct {
	EndpointH2V4      string `json:"endpointH2V4,omitempty"`
	EndpointH2V6      string `json:"endpointH2V6,omitempty"`
	OK                bool   `json:"ok"`
	DeviceID          string `json:"deviceId,omitempty"`
	Token             string `json:"token,omitempty"`
	PrivateKey        string `json:"privateKey,omitempty"`        // base64 SEC1 DER
	PublicKey         string `json:"publicKey,omitempty"`         // base64 PKIX SPKI DER
	EndpointPublicKey string `json:"endpointPublicKey,omitempty"` // PEM EC pubkey
	EndpointV4        string `json:"endpointV4,omitempty"`
	EndpointV6        string `json:"endpointV6,omitempty"`
	Ports             []int  `json:"ports,omitempty"`
	AddressV4         string `json:"addressV4,omitempty"`
	AddressV6         string `json:"addressV6,omitempty"`
	Error             string `json:"error,omitempty"`
}

type MasqueProbeRequest struct {
	ConnectivityURL string       `json:"connectivityUrl"`
	MasqueConfig    MasqueConfig `json:"masqueConfig"`
	TimeoutMs       int          `json:"timeoutMs"`
}

type MasqueProbeResponse struct {
	AuthRejected bool   `json:"authRejected,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	OK           bool   `json:"ok"`
	RttMs        int64  `json:"rttMs"`
	Transport    string `json:"transport,omitempty"` // "H3/QUIC" or "H2/TCP"
	Error        string `json:"error,omitempty"`
}

// masqueSession encapsulates an active RFC 9484 CONNECT-IP tunnel over either
// HTTP/3 (QUIC) or HTTP/2 (TCP/TLS) plus optional netstack bridge teardown.
type masqueSession struct {
	ipConn      *connectip.Conn
	h3Transport *http3.Transport
	quicConn    *quic.Conn
	quicTr      *quic.Transport
	udpConn     *net.UDPConn
	h2Transport *http2.Transport
	h2Cancel    context.CancelFunc
	transport   string // "H3/QUIC" or "H2/TCP"

	info      MasqueConnection
	network   *masqueNetwork
	direct    atomic.Pointer[masqueAttachment]
	workers   sync.WaitGroup
	closeOnce sync.Once
}

func (s *masqueSession) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.network != nil {
			_ = s.network.Close()
		}
		if a := s.direct.Load(); a != nil {
			_ = a.file.Close()
		}
		if s.h2Cancel != nil {
			s.h2Cancel()
		}
		if s.ipConn != nil {
			_ = s.ipConn.Close()
		}
		if s.h3Transport != nil {
			_ = s.h3Transport.Close()
		}
		if s.quicConn != nil {
			_ = s.quicConn.CloseWithError(0, "closed")
		}
		if s.quicTr != nil {
			_ = s.quicTr.Close()
		}
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
		if s.h2Transport != nil {
			s.h2Transport.CloseIdleConnections()
		}
		s.workers.Wait()
		if s.network != nil {
			s.network.destroy()
		}
	})
}

func generateMasqueECKeyPair() (*ecdsa.PrivateKey, string, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, "", "", err
	}
	return priv, base64.StdEncoding.EncodeToString(privDER), base64.StdEncoding.EncodeToString(pubDER), nil
}

func parseMasquePrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty MASQUE privateKey")
	}
	var der []byte
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM privateKey")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode privateKey: %w", err)
		}
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	pkcs8, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse EC privateKey: %w", err)
	}
	ecKey, ok := pkcs8.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("privateKey is not ECDSA")
	}
	return ecKey, nil
}

func parseMasquePublicKey(raw string) (*ecdsa.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty MASQUE endpointPublicKey")
	}
	var der []byte
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("invalid PEM endpointPublicKey")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode endpointPublicKey: %w", err)
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX endpointPublicKey: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("endpointPublicKey is not ECDSA")
	}
	return ecPub, nil
}

func generateMasqueSelfSignedCert(priv *ecdsa.PrivateKey) ([][]byte, error) {
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return [][]byte{certDER}, nil
}

func prepareMasqueTLSConfig(priv *ecdsa.PrivateKey, peerPub *ecdsa.PublicKey, sni string) (*tls.Config, error) {
	if priv == nil || priv.Curve != elliptic.P256() || peerPub == nil || peerPub.Curve != elliptic.P256() {
		return nil, errors.New("MASQUE 需要有效的 P-256 设备私钥和端点公钥")
	}
	certDER, err := generateMasqueSelfSignedCert(priv)
	if err != nil {
		return nil, fmt.Errorf("generate MASQUE client cert: %w", err)
	}
	if sni == "" {
		sni = masqueDefaultSNI
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: certDER,
				PrivateKey:  priv,
			},
		},
		ServerName:         sni,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}
	// The WARP endpoint uses the device registration's SPKI pin, not a Web PKI name.
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("empty server certificate")
		}
		c, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		srvPub, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return x509.ErrUnsupportedAlgorithm
		}
		if !srvPub.Equal(peerPub) {
			return fmt.Errorf("%w：端点公钥不匹配", errMasqueCredentials)
		}
		return nil
	}
	return tlsCfg, nil
}

func dialMasqueHTTP3(
	ctx context.Context,
	tlsCfg *tls.Config,
	connectURI string,
	endpointAddr string,
) (*masqueSession, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", endpointAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve UDP endpoint %s: %w", endpointAddr, err)
	}
	var udpNet string
	var bindAddr *net.UDPAddr
	if udpAddr.IP.To4() == nil {
		udpNet = "udp6"
		bindAddr = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
	} else {
		udpNet = "udp4"
		bindAddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	template, err := uritemplate.New(connectURI)
	if err != nil {
		return nil, fmt.Errorf("MASQUE CONNECT-IP URI: %w", err)
	}
	headers := http.Header{
		"User-Agent": []string{""},
	}

	quicCfg := &quic.Config{
		EnableDatagrams:         true,
		KeepAlivePeriod:         20 * time.Second,
		MaxIdleTimeout:          45 * time.Second,
		InitialPacketSize:       1350,
		DisablePathMTUDiscovery: true,
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		udpConn, err := net.ListenUDP(udpNet, bindAddr)
		if err != nil {
			return nil, fmt.Errorf("listen UDP: %w", err)
		}
		// ConnectionIDLength=20 avoids Cloudflare edge PROTOCOL_VIOLATION
		qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
		qConn, err := qtr.Dial(ctx, udpAddr, tlsCfg.Clone(), quicCfg)
		if err != nil {
			_ = qtr.Close()
			_ = udpConn.Close()
			if rejectedMasqueCredential(err, nil) {
				return nil, errMasqueCredentials
			}
			lastErr = err
			if !strings.Contains(err.Error(), "PROTOCOL_VIOLATION") {
				break
			}
			continue
		}

		h3Tr := &http3.Transport{
			EnableDatagrams: true,
			AdditionalSettings: map[uint64]uint64{
				// SETTINGS_H3_DATAGRAM_00 = 0x276 (still sent by official WARP client)
				0x276: 1,
			},
			DisableCompression: true,
		}
		h3Conn := h3Tr.NewClientConn(qConn)
		// ReadResponse can block after QUIC has completed its handshake.
		stopDial := context.AfterFunc(ctx, func() { _ = qConn.CloseWithError(0, "connect canceled") })
		ipConn, rsp, err := connectip.Dial(ctx, h3Conn, template, "cf-connect-ip", headers, true)
		stopDial()
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			if ipConn != nil {
				_ = ipConn.Close()
			}
			_ = h3Tr.Close()
			_ = qConn.CloseWithError(0, "dial failed")
			_ = qtr.Close()
			_ = udpConn.Close()
			lastErr = err
			if rejectedMasqueCredential(err, rsp) {
				return nil, errMasqueCredentials
			}
			if strings.Contains(err.Error(), "PROTOCOL_VIOLATION") {
				continue
			}
			break
		}
		if rsp != nil && rsp.StatusCode != http.StatusOK {
			_ = ipConn.Close()
			_ = h3Tr.Close()
			_ = qConn.CloseWithError(0, "bad status")
			_ = qtr.Close()
			_ = udpConn.Close()
			return nil, fmt.Errorf("MASQUE HTTP/3 返回异常状态 %d", rsp.StatusCode)
		}
		return &masqueSession{
			ipConn:      ipConn,
			h3Transport: h3Tr,
			quicConn:    qConn,
			quicTr:      qtr,
			udpConn:     udpConn,
			transport:   masqueH3,
		}, nil
	}
	return nil, fmt.Errorf("MASQUE HTTP/3 连接失败: %w", lastErr)
}

func dialMasqueHTTP2(
	ctx context.Context,
	baseTLSCfg *tls.Config,
	connectURI string,
	endpointAddr string,
) (*masqueSession, error) {
	host, port, err := net.SplitHostPort(endpointAddr)
	if err != nil {
		host = strings.Trim(endpointAddr, "[]")
		port = "443"
	}
	if port == "" {
		port = "443"
	}
	// Never translate a selected TCP endpoint into a different port.
	tcpTarget := net.JoinHostPort(host, port)

	h2TLS := baseTLSCfg.Clone()
	h2TLS.NextProtos = []string{"h2"}

	h2Tr := &http2.Transport{
		ReadIdleTimeout:    25 * time.Second,
		PingTimeout:        12 * time.Second,
		WriteByteTimeout:   20 * time.Second,
		DisableCompression: true,
		DialTLSContext: func(c context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 25 * time.Second}
			rawConn, derr := d.DialContext(c, "tcp", tcpTarget)
			if derr != nil {
				return nil, derr
			}
			tlsConn := tls.Client(rawConn, h2TLS)
			if herr := tlsConn.HandshakeContext(c); herr != nil {
				_ = rawConn.Close()
				return nil, herr
			}
			if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
				_ = tlsConn.Close()
				return nil, errors.New("MASQUE 端点未协商 HTTP/2")
			}
			return tlsConn, nil
		},
	}

	h2Client := &http.Client{Transport: h2Tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	template, err := uritemplate.New(connectURI)
	if err != nil {
		return nil, fmt.Errorf("MASQUE CONNECT-IP URI: %w", err)
	}
	headers := http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{"cf-connect-ip"},
		"pq-enabled":       []string{"false"},
	}

	// CONNECT-IP keeps the HTTP/2 request body open for the entire tunnel.
	// Propagate dial cancellation only until CONNECT succeeds. Thereafter
	// the stream belongs to the session, not to the short dial deadline.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	streamCtx, closeStream := context.WithCancel(context.WithoutCancel(ctx))
	releaseDial := context.AfterFunc(ctx, closeStream)
	ipConn, rsp, err := connectip.DialH2(streamCtx, h2Client, template, headers)
	releaseDial()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		closeStream()
		if ipConn != nil {
			_ = ipConn.Close()
		}
		h2Tr.CloseIdleConnections()
		if rejectedMasqueCredential(err, rsp) {
			return nil, errMasqueCredentials
		}
		return nil, fmt.Errorf("MASQUE HTTP/2 连接失败: %w", err)
	}
	if rsp != nil && rsp.StatusCode != http.StatusOK {
		closeStream()
		_ = ipConn.Close()
		h2Tr.CloseIdleConnections()
		return nil, fmt.Errorf("MASQUE HTTP/2 返回异常状态 %d", rsp.StatusCode)
	}
	return &masqueSession{
		ipConn:      ipConn,
		h2Transport: h2Tr,
		h2Cancel:    closeStream,
		transport:   masqueH2,
	}, nil
}

func rejectedMasqueCredential(err error, rsp *http.Response) bool {
	if rsp != nil && (rsp.StatusCode == http.StatusForbidden || rsp.StatusCode == http.StatusUnauthorized) {
		return true
	}
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return errors.Is(err, errMasqueCredentials) || strings.Contains(text, "tls: access denied") || strings.Contains(text, "tls: bad certificate")
}

// A target is a transport and an address. A successful TCP fallback is never
// attributed to the original UDP port, even if both endpoints use the same IP.
func (cfg MasqueConfig) targets() ([]MasqueTarget, error) {
	address := strings.TrimSpace(cfg.Endpoint)
	if address == "" {
		address = net.JoinHostPort(masqueDefaultEndpointV4, "443")
	}
	transport := cfg.Transport
	if transport == "" {
		transport = masqueH3
		if cfg.UseHTTP2 {
			transport = masqueH2
		}
	}
	options := []MasqueTarget{{address, transport}}
	if cfg.Transport == "" && !cfg.UseHTTP2 && len(cfg.Alternatives) == 0 {
		if host, _, err := net.SplitHostPort(address); err == nil {
			options = append(options, MasqueTarget{net.JoinHostPort(host, "443"), masqueH2})
		}
	}
	if len(cfg.Alternatives) > 63 {
		return nil, errors.New("MASQUE 候选端点过多")
	}
	options = append(options, cfg.Alternatives...)
	seen := make(map[MasqueTarget]bool, len(options))
	ok := options[:0]
	for _, opt := range options {
		ap, err := netip.ParseAddrPort(opt.Endpoint)
		if err != nil || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() || ap.Addr().Zone() != "" {
			return nil, errors.New("无效的 MASQUE IP 或端口")
		}
		if opt.Transport != masqueH2 && opt.Transport != masqueH3 {
			return nil, errors.New("未知 MASQUE 传输协议")
		}
		opt.Endpoint = ap.String()
		if !seen[opt] {
			ok = append(ok, opt)
			seen[opt] = true
		}
	}
	return ok, nil
}

type masqueDialer struct {
	tls     *tls.Config
	uri     string
	targets []MasqueTarget
}

func newMasqueDialer(cfg MasqueConfig) (*masqueDialer, error) {
	targets, err := cfg.targets()
	if err != nil {
		return nil, err
	}
	priv, err := parseMasquePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w：设备私钥无效", errMasqueCredentials)
	}
	pin, err := parseMasquePublicKey(cfg.EndpointPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w：端点公钥无效", errMasqueCredentials)
	}
	conf, err := prepareMasqueTLSConfig(priv, pin, strings.TrimSpace(cfg.SNI))
	if err != nil {
		return nil, err
	}
	uri := strings.TrimSpace(cfg.ConnectURI)
	if uri == "" {
		uri = masqueDefaultConnectURI
	}
	return &masqueDialer{tls: conf, uri: uri, targets: targets}, nil
}

func (d *masqueDialer) dial(ctx context.Context, target MasqueTarget, timeout time.Duration) (*masqueSession, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := dialCtx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	var session *masqueSession
	var err error
	if target.Transport == masqueH2 {
		session, err = dialMasqueHTTP2(dialCtx, d.tls, d.uri, target.Endpoint)
	} else {
		session, err = dialMasqueHTTP3(dialCtx, d.tls, d.uri, target.Endpoint)
	}
	if err != nil {
		return nil, err
	}
	if err = dialCtx.Err(); err != nil {
		session.Close()
		return nil, err
	}
	target.Transport = session.transport
	session.info = MasqueConnection{MasqueTarget: target, RttMs: max(1, time.Since(start).Milliseconds())}
	return session, nil
}
