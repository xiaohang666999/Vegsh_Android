package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"

	utls "github.com/refraction-networking/utls"
)

const tlsRecordHandshake = 22

// helloSplitConn divides the first TLS record inside the server name, so that
// neither one TCP segment nor one TLS record carries the whole name.
type helloSplitConn struct {
	net.Conn
	name string
	done bool
}

func (c *helloSplitConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	const recordHeader = 5
	at := -1
	if c.name != "" && len(p) > recordHeader && p[0] == tlsRecordHandshake {
		at = bytes.Index(p, []byte(c.name))
	}
	if at < recordHeader {
		return c.Conn.Write(p)
	}
	record := func(body []byte) []byte {
		out := append(make([]byte, 0, recordHeader+len(body)), p[:3]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
		return append(out, body...)
	}
	cut := at + len(c.name)/2
	for _, part := range [][]byte{record(p[recordHeader:cut]), record(p[cut:])} {
		if _, err := c.Conn.Write(part); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// chromeTLSClient performs a TLS handshake with the fingerprint of Chrome. An
// empty name sends none, as browsers do for an address without a host name.
func chromeTLSClient(ctx context.Context, raw net.Conn, name string, certs []tls.Certificate, verify func([][]byte, [][]*x509.Certificate) error) (*utls.UConn, error) {
	config := &utls.Config{
		ServerName:            name,
		InsecureSkipVerify:    true, // verify checks the peer instead
		VerifyPeerCertificate: verify,
	}
	for _, cert := range certs {
		config.Certificates = append(config.Certificates, utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey})
	}
	conn := utls.UClient(&helloSplitConn{Conn: raw, name: name}, config, utls.HelloChrome_Auto)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return conn, nil
}

// One HTTP/2 ingress address is served by many machines and only some of them
// hold the MASQUE certificate. A new connection usually reaches another one.
const masqueH2Attempts = 5

func dialMasqueTLS(ctx context.Context, conf *tls.Config, stealth bool, address string) (net.Conn, error) {
	var lastErr error
	for range masqueH2Attempts {
		conn, err := dialMasqueTLSOnce(ctx, conf, stealth, address)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil || !errors.Is(err, errMasqueCredentials) {
			break
		}
	}
	return nil, lastErr
}

func dialMasqueTLSOnce(ctx context.Context, conf *tls.Config, stealth bool, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: masqueTCPTimeout, KeepAlive: masqueTCPKeepAlive}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	var protocol string
	var version uint16
	if stealth {
		c, err := chromeTLSClient(ctx, raw, conf.ServerName, conf.Certificates, conf.VerifyPeerCertificate)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		state := c.ConnectionState()
		conn, protocol, version = c, state.NegotiatedProtocol, state.Version
	} else {
		c := tls.Client(raw, conf)
		if err := c.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		state := c.ConnectionState()
		conn, protocol, version = c, state.NegotiatedProtocol, state.Version
	}
	if protocol != "h2" || version != tls.VersionTLS13 {
		_ = conn.Close()
		return nil, errors.New("MASQUE 端点未协商 HTTP/2")
	}
	return conn, nil
}
