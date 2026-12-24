package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// SSTP (MS-SSTP) carries PPP frames inside one HTTPS connection. VPNGate
// servers accept it on the TCP port that also serves OpenVPN.
const (
	sstpPath       = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
	sstpVersion    = 0x10
	sstpHeaderSize = 4
	sstpMaxPacket  = 4095

	sstpConnectRequest = 1
	sstpConnectAck     = 2
	sstpConnectNak     = 3
	sstpConnected      = 4
	sstpAbort          = 5
	sstpDisconnect     = 6
	sstpDisconnectAck  = 7
	sstpEchoRequest    = 8
	sstpEchoResponse   = 9

	sstpAttrProtocol       = 1
	sstpAttrBinding        = 3
	sstpAttrBindingRequest = 4
	sstpHashSHA1           = 1
	sstpHashSHA256         = 2

	pppIPv4 = 0x0021
	pppIPCP = 0x8021
	pppLCP  = 0xc021
	pppPAP  = 0xc023
	pppCHAP = 0xc223

	pppConfigureRequest = 1
	pppConfigureAck     = 2
	pppConfigureNak     = 3
	pppConfigureReject  = 4
	pppTerminateRequest = 5
	pppTerminateAck     = 6
	pppProtocolReject   = 8
	pppEchoRequest      = 9
	pppEchoReply        = 10

	sstpMRU          = 1400
	sstpRetry        = 3 * time.Second
	sstpIdle         = 75 * time.Second
	sstpEchoTimeout  = 15 * time.Second
	sstpWriteTimeout = 20 * time.Second
)

var errSSTPClosed = errors.New("远端 SSTP 隧道已断开")

// packetTunnel exchanges whole IP packets with a VPN server.
type packetTunnel interface {
	io.ReadWriteCloser
	LocalAddr() net.Addr
}

type sstpTunnel struct {
	conn     net.Conn
	in       *bufio.Reader
	certHash [sha256.Size]byte
	local    netip.Addr
	magic    [4]byte

	writeMu   sync.Mutex
	out       [sstpMaxPacket]byte
	closeOnce sync.Once
	echoSent  bool // used by the only reader
}

var _ packetTunnel = (*sstpTunnel)(nil)

// startSSTP connects to a VPNGate server. The TLS handshake looks like Chrome
// opening an address without a host name; the certificate must still be valid
// for hostName.
func startSSTP(ctx context.Context, dialer probeDialer, address, hostName, user, password string) (*sstpTunnel, error) {
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("无法连接服务器: %w", err)
	}
	t := &sstpTunnel{}
	conn, err := chromeTLSClient(ctx, raw, "", nil, func(chain [][]byte, _ [][]*x509.Certificate) error {
		if len(chain) > 0 {
			t.certHash = sha256.Sum256(chain[0])
		}
		return verifySSTPCertificate(chain, hostName)
	})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS 握手失败: %w", err)
	}
	if err := t.open(ctx, conn, hostName, user, password); err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return t, nil
}

var sstpRoots *x509.CertPool // nil means the system roots

func verifySSTPCertificate(chain [][]byte, hostName string) error {
	if len(chain) == 0 {
		return errors.New("服务器未提供证书")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	options := x509.VerifyOptions{DNSName: hostName, Roots: sstpRoots, Intermediates: x509.NewCertPool()}
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			options.Intermediates.AddCert(c)
		}
	}
	_, err = leaf.Verify(options)
	return err
}

func (t *sstpTunnel) open(ctx context.Context, conn net.Conn, hostName, user, password string) error {
	t.conn = conn
	t.in = bufio.NewReaderSize(conn, sstpMaxPacket+1)
	_, _ = rand.Read(t.magic[:])
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(15 * time.Second)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	_ = conn.SetDeadline(deadline)
	var id [16]byte
	_, _ = rand.Read(id[:])
	if _, err := fmt.Fprintf(conn, "SSTP_DUPLEX_POST %s HTTP/1.1\r\nHost: %s\r\nSSTPCORRELATIONID: {%X-%X-%X-%X-%X}\r\nContent-Length: 18446744073709551615\r\n\r\n",
		sstpPath, hostName, id[:4], id[4:6], id[6:8], id[8:10], id[10:]); err != nil {
		return err
	}
	// The body never ends, so only the head is read here.
	status, err := t.in.ReadString('\n')
	if err != nil {
		return fmt.Errorf("读取 SSTP 响应失败: %w", err)
	}
	if fields := strings.Fields(status); len(fields) < 2 || fields[1] != fmt.Sprint(http.StatusOK) {
		return errors.New("该服务器不提供 SSTP")
	}
	for size := 0; ; {
		line, err := t.in.ReadString('\n')
		if err != nil {
			return fmt.Errorf("读取 SSTP 响应失败: %w", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		if size += len(line); size > 16<<10 {
			return errors.New("SSTP 响应格式错误")
		}
	}
	if err := t.sendControl(sstpConnectRequest, sstpAttribute(sstpAttrProtocol, []byte{0, 1})); err != nil {
		return err
	}
	negotiation := &pppNegotiation{t: t, user: user, password: password}
	if err := negotiation.run(deadline); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func sstpAttribute(id byte, value []byte) []byte {
	out := []byte{0, id}
	out = binary.BigEndian.AppendUint16(out, uint16(sstpHeaderSize+len(value)))
	return append(out, value...)
}

func (t *sstpTunnel) sendControl(kind uint16, attributes ...[]byte) error {
	body := binary.BigEndian.AppendUint16(nil, kind)
	body = binary.BigEndian.AppendUint16(body, uint16(len(attributes)))
	for _, a := range attributes {
		body = append(body, a...)
	}
	return t.send(true, body)
}

// send writes one SSTP packet made of the given parts.
func (t *sstpTunnel) send(control bool, parts ...[]byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.sendLocked(control, parts...)
}

func (t *sstpTunnel) sendLocked(control bool, parts ...[]byte) error {
	n := sstpHeaderSize
	for _, part := range parts {
		if n+len(part) > len(t.out) {
			return errors.New("SSTP 数据包过大")
		}
		n += copy(t.out[n:], part)
	}
	t.out[0], t.out[1] = sstpVersion, 0
	if control {
		t.out[1] = 1
	}
	binary.BigEndian.PutUint16(t.out[2:], uint16(n))
	_ = t.conn.SetWriteDeadline(time.Now().Add(sstpWriteTimeout))
	_, err := t.conn.Write(t.out[:n])
	return err
}

func (t *sstpTunnel) sendPPP(protocol uint16, code, id byte, data []byte) error {
	head := []byte{0xff, 0x03, byte(protocol >> 8), byte(protocol), code, id, 0, 0}
	binary.BigEndian.PutUint16(head[6:], uint16(4+len(data)))
	return t.send(false, head, data)
}

// next returns the body of the next packet, valid until the following call. A
// timeout consumes nothing, so the caller can continue afterwards.
func (t *sstpTunnel) next() (control bool, body []byte, err error) {
	head, err := t.in.Peek(sstpHeaderSize)
	if err != nil {
		return false, nil, err
	}
	size := int(binary.BigEndian.Uint16(head[2:]) & 0x0fff)
	if head[0] != sstpVersion || size < sstpHeaderSize {
		return false, nil, errors.New("SSTP 数据格式错误")
	}
	control = head[1]&1 != 0
	packet, err := t.in.Peek(size)
	if err != nil {
		return false, nil, err
	}
	_, _ = t.in.Discard(size)
	return control, packet[sstpHeaderSize:], nil
}

func parseSSTPControl(body []byte) (kind uint16, attributes map[byte][]byte, err error) {
	if len(body) < 4 {
		return 0, nil, errors.New("SSTP 控制消息格式错误")
	}
	kind = binary.BigEndian.Uint16(body)
	attributes = make(map[byte][]byte)
	rest := body[4:]
	for range binary.BigEndian.Uint16(body[2:]) {
		if len(rest) < 4 {
			return 0, nil, errors.New("SSTP 控制消息格式错误")
		}
		size := int(binary.BigEndian.Uint16(rest[2:]) & 0x0fff)
		if size < 4 || size > len(rest) {
			return 0, nil, errors.New("SSTP 控制消息格式错误")
		}
		attributes[rest[1]] = rest[4:size]
		rest = rest[size:]
	}
	return kind, attributes, nil
}

func splitPPP(body []byte) (protocol uint16, data []byte, ok bool) {
	if len(body) >= 2 && body[0] == 0xff && body[1] == 0x03 {
		body = body[2:]
	}
	if len(body) >= 1 && body[0]&1 != 0 {
		return uint16(body[0]), body[1:], true
	}
	if len(body) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(body), body[2:], true
}

type pppPacket struct {
	code, id byte
	data     []byte
}

func parsePPPPacket(data []byte) (pppPacket, bool) {
	if len(data) < 4 {
		return pppPacket{}, false
	}
	size := int(binary.BigEndian.Uint16(data[2:]))
	if size < 4 || size > len(data) {
		return pppPacket{}, false
	}
	return pppPacket{code: data[0], id: data[1], data: data[4:size]}, true
}

type pppOption struct {
	kind  byte
	value []byte
}

func parsePPPOptions(data []byte) ([]pppOption, bool) {
	var options []pppOption
	for len(data) > 0 {
		if len(data) < 2 || data[1] < 2 || int(data[1]) > len(data) {
			return nil, false
		}
		options = append(options, pppOption{data[0], data[2:data[1]]})
		data = data[data[1]:]
	}
	return options, true
}

func encodePPPOptions(options []pppOption) []byte {
	var out []byte
	for _, o := range options {
		out = append(out, o.kind, byte(2+len(o.value)))
		out = append(out, o.value...)
	}
	return out
}

// pppNegotiation runs LCP, authentication and IPCP in the opening goroutine.
type pppNegotiation struct {
	t              *sstpTunnel
	user, password string

	ackReceived bool // the SSTP call was accepted
	binding     []byte
	bindingHash byte

	lcp, ipcp         []pppOption // what this side still requests
	lcpID, ipcpID     byte
	lcpDone, lcpPeer  bool // our request, the server's request
	auth              uint16
	authID            byte
	authSent, authOK  bool
	chap              msChapV2
	innerKey          [32]byte
	ipcpDone, ipcpEnd bool
	resend            func() error
}

func (n *pppNegotiation) run(deadline time.Time) error {
	for !n.ipcpDone || !n.ipcpEnd {
		wait := time.Now().Add(sstpRetry)
		if deadline.Before(wait) {
			wait = deadline
		}
		_ = n.t.conn.SetReadDeadline(wait)
		control, body, err := n.t.next()
		if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(deadline) {
			if n.resend != nil {
				if err := n.resend(); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("SSTP 协商中断: %w", err)
		}
		if control {
			err = n.control(body)
		} else {
			err = n.frame(body)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (n *pppNegotiation) control(body []byte) error {
	kind, attributes, err := parseSSTPControl(body)
	if err != nil {
		return err
	}
	switch kind {
	case sstpConnectAck:
		request := attributes[sstpAttrBindingRequest]
		if len(request) < 36 || request[3]&(sstpHashSHA1|sstpHashSHA256) == 0 {
			return errors.New("SSTP 服务器响应无效")
		}
		n.ackReceived = true
		n.bindingHash = sstpHashSHA256
		n.binding = append([]byte(nil), request[4:36]...)
		n.lcp = []pppOption{{1, binary.BigEndian.AppendUint16(nil, sstpMRU)}, {5, n.t.magic[:]}}
		return n.requestLCP()
	case sstpEchoRequest:
		return n.t.sendControl(sstpEchoResponse)
	case sstpConnectNak, sstpAbort, sstpDisconnect:
		return errors.New("SSTP 服务器拒绝连接")
	}
	return nil
}

func (n *pppNegotiation) requestLCP() error {
	n.lcpID++
	n.resend = func() error {
		return n.t.sendPPP(pppLCP, pppConfigureRequest, n.lcpID, encodePPPOptions(n.lcp))
	}
	return n.resend()
}

func (n *pppNegotiation) requestIPCP() error {
	n.ipcpID++
	n.resend = func() error {
		return n.t.sendPPP(pppIPCP, pppConfigureRequest, n.ipcpID, encodePPPOptions(n.ipcp))
	}
	return n.resend()
}

func (n *pppNegotiation) frame(body []byte) error {
	protocol, data, ok := splitPPP(body)
	if !ok || !n.ackReceived {
		return nil
	}
	p, ok := parsePPPPacket(data)
	switch protocol {
	case pppLCP:
		if !ok {
			return nil
		}
		return n.handleLCP(p)
	case pppPAP:
		if !ok || n.auth != pppPAP || !n.authSent || n.authOK || p.id != n.authID {
			return nil
		}
		if p.code != 2 {
			return errors.New("SSTP 服务器拒绝认证")
		}
		return n.authenticated()
	case pppCHAP:
		if !ok || n.auth != pppCHAP {
			return nil
		}
		return n.handleCHAP(p)
	case pppIPCP:
		if !ok {
			return nil
		}
		return n.handleIPCP(p)
	case pppIPv4:
		return nil
	}
	if !n.lcpDone || !n.lcpPeer {
		return nil
	}
	rejected := binary.BigEndian.AppendUint16(nil, protocol)
	return n.t.sendPPP(pppLCP, pppProtocolReject, 0x80, append(rejected, data...))
}

func (n *pppNegotiation) handleLCP(p pppPacket) error {
	switch p.code {
	case pppConfigureRequest:
		options, ok := parsePPPOptions(p.data)
		if !ok {
			return nil
		}
		var rejected, refused []pppOption
		auth := uint16(0)
		for _, o := range options {
			switch o.kind {
			case 1, 2, 5: // MRU, character map, magic number
			case 3:
				method := uint16(0)
				if len(o.value) >= 2 {
					method = binary.BigEndian.Uint16(o.value)
				}
				if method == pppPAP || (method == pppCHAP && len(o.value) == 3 && o.value[2] == 0x81) {
					auth = method
				} else {
					refused = append(refused, pppOption{3, []byte{pppCHAP >> 8, pppCHAP & 0xff, 0x81}})
				}
			default:
				rejected = append(rejected, o)
			}
		}
		if len(rejected) > 0 {
			return n.t.sendPPP(pppLCP, pppConfigureReject, p.id, encodePPPOptions(rejected))
		}
		if len(refused) > 0 {
			return n.t.sendPPP(pppLCP, pppConfigureNak, p.id, encodePPPOptions(refused))
		}
		if err := n.t.sendPPP(pppLCP, pppConfigureAck, p.id, p.data); err != nil {
			return err
		}
		n.auth, n.lcpPeer = auth, true
		return n.lcpOpened()
	case pppConfigureAck:
		if p.id != n.lcpID || n.lcpDone {
			return nil
		}
		n.lcpDone, n.resend = true, nil
		return n.lcpOpened()
	case pppConfigureNak, pppConfigureReject:
		if p.id != n.lcpID || n.lcpDone {
			return nil
		}
		// Neither option is required: continue with the defaults.
		n.lcp = withoutPPPOptions(n.lcp, p.data)
		return n.requestLCP()
	case pppTerminateRequest:
		_ = n.t.sendPPP(pppLCP, pppTerminateAck, p.id, nil)
		return errors.New("SSTP 服务器拒绝连接")
	case pppEchoRequest:
		return n.t.replyEcho(p)
	}
	return nil
}

func withoutPPPOptions(options []pppOption, encoded []byte) []pppOption {
	named, _ := parsePPPOptions(encoded)
	var kept []pppOption
	for _, o := range options {
		drop := false
		for _, r := range named {
			drop = drop || r.kind == o.kind
		}
		if !drop {
			kept = append(kept, o)
		}
	}
	return kept
}

func (n *pppNegotiation) lcpOpened() error {
	if !n.lcpDone || !n.lcpPeer || n.authSent || n.authOK {
		return nil
	}
	switch n.auth {
	case 0:
		return n.authenticated()
	case pppPAP:
		n.authSent = true
		n.authID++
		data := append([]byte{byte(len(n.user))}, n.user...)
		data = append(data, byte(len(n.password)))
		data = append(data, n.password...)
		n.resend = func() error { return n.t.sendPPP(pppPAP, 1, n.authID, data) }
		return n.resend()
	}
	return nil // the server starts CHAP
}

func (n *pppNegotiation) handleCHAP(p pppPacket) error {
	switch p.code {
	case 1:
		if len(p.data) < 17 || p.data[0] != 16 {
			return errors.New("SSTP 认证数据无效")
		}
		var server, peer [16]byte
		copy(server[:], p.data[1:17])
		_, _ = rand.Read(peer[:])
		n.chap = newMSChapV2(server, peer, n.user, n.password)
		data := append([]byte{49}, peer[:]...)
		data = append(data, make([]byte, 8)...)
		data = append(data, n.chap.response[:]...)
		data = append(data, 0)
		data = append(data, n.user...)
		n.authSent, n.authID = true, p.id
		return n.t.sendPPP(pppCHAP, 2, p.id, data)
	case 3:
		if !n.authSent || n.authOK || p.id != n.authID {
			return nil
		}
		if !n.chap.verifies(string(p.data)) {
			return errors.New("SSTP 服务器认证无效")
		}
		n.innerKey = n.chap.sessionKeys()
		return n.authenticated()
	case 4:
		return errors.New("SSTP 服务器拒绝认证")
	}
	return nil
}

// authenticated completes the SSTP call and starts address assignment.
func (n *pppNegotiation) authenticated() error {
	n.authOK = true
	if err := n.t.sendControl(sstpConnected, sstpAttribute(sstpAttrBinding, n.cryptoBinding())); err != nil {
		return err
	}
	n.ipcp = []pppOption{{3, make([]byte, 4)}}
	return n.requestIPCP()
}

// cryptoBinding ties the PPP authentication to this TLS connection (MS-SSTP,
// section 3.2.5.2).
func (n *pppNegotiation) cryptoBinding() []byte {
	value := make([]byte, 100)
	value[3] = n.bindingHash
	copy(value[4:], n.binding)
	copy(value[36:], n.t.certHash[:])
	message := binary.BigEndian.AppendUint16([]byte{sstpVersion, 1}, 112)
	message = binary.BigEndian.AppendUint16(message, sstpConnected)
	message = binary.BigEndian.AppendUint16(message, 1)
	message = append(message, sstpAttribute(sstpAttrBinding, value)...)

	key := hmac.New(sha256.New, n.innerKey[:])
	key.Write([]byte("SSTP inner method derived CMK"))
	key.Write([]byte{sha256.Size, 0, 1})
	mac := hmac.New(sha256.New, key.Sum(nil))
	mac.Write(message)
	copy(value[68:], mac.Sum(nil))
	return value
}

func (n *pppNegotiation) handleIPCP(p pppPacket) error {
	if !n.authOK {
		return nil
	}
	options, ok := parsePPPOptions(p.data)
	if !ok {
		return nil
	}
	switch p.code {
	case pppConfigureRequest:
		var rejected []pppOption
		for _, o := range options {
			if o.kind != 3 {
				rejected = append(rejected, o)
			}
		}
		if len(rejected) > 0 {
			return n.t.sendPPP(pppIPCP, pppConfigureReject, p.id, encodePPPOptions(rejected))
		}
		n.ipcpEnd = true
		return n.t.sendPPP(pppIPCP, pppConfigureAck, p.id, p.data)
	case pppConfigureNak:
		if p.id != n.ipcpID || n.ipcpDone {
			return nil
		}
		for _, o := range options {
			if o.kind == 3 && len(o.value) == 4 {
				n.ipcp = []pppOption{{3, append([]byte(nil), o.value...)}}
			}
		}
		return n.requestIPCP()
	case pppConfigureReject:
		return errors.New("SSTP 服务器未分配地址")
	case pppConfigureAck:
		if p.id != n.ipcpID || n.ipcpDone {
			return nil
		}
		address, _ := netip.AddrFromSlice(n.ipcp[0].value)
		if !address.IsValid() || address.IsUnspecified() {
			return errors.New("SSTP 服务器未分配地址")
		}
		n.t.local, n.ipcpDone, n.resend = address, true, nil
	}
	return nil
}

func (t *sstpTunnel) replyEcho(p pppPacket) error {
	data := append([]byte(nil), t.magic[:]...)
	if len(p.data) > 4 {
		data = append(data, p.data[4:]...)
	}
	return t.sendPPP(pppLCP, pppEchoReply, p.id, data)
}

func (t *sstpTunnel) LocalAddr() net.Addr { return &net.IPAddr{IP: t.local.AsSlice()} }

// Read returns the next IPv4 packet and answers keepalives on the way. It is
// meant for a single reader. A silent server is asked for an echo before the
// tunnel counts as lost.
func (t *sstpTunnel) Read(buf []byte) (int, error) {
	for {
		wait := sstpIdle
		if t.echoSent {
			wait = sstpEchoTimeout
		}
		_ = t.conn.SetReadDeadline(time.Now().Add(wait))
		control, body, err := t.next()
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) || t.echoSent {
				return 0, errSSTPClosed
			}
			t.echoSent = true
			if t.sendControl(sstpEchoRequest) != nil {
				return 0, errSSTPClosed
			}
			continue
		}
		t.echoSent = false
		if control {
			kind, _, err := parseSSTPControl(body)
			if err != nil {
				return 0, err
			}
			switch kind {
			case sstpEchoRequest:
				err = t.sendControl(sstpEchoResponse)
			case sstpDisconnect:
				_ = t.sendControl(sstpDisconnectAck)
				err = errSSTPClosed
			case sstpAbort, sstpDisconnectAck:
				err = errSSTPClosed
			}
			if err != nil {
				return 0, errSSTPClosed
			}
			continue
		}
		protocol, data, ok := splitPPP(body)
		if !ok {
			continue
		}
		if protocol == pppIPv4 {
			if len(data) > len(buf) {
				continue
			}
			return copy(buf, data), nil
		}
		if p, ok := parsePPPPacket(data); ok && protocol == pppLCP {
			switch p.code {
			case pppEchoRequest:
				if t.replyEcho(p) != nil {
					return 0, errSSTPClosed
				}
			case pppTerminateRequest:
				_ = t.sendPPP(pppLCP, pppTerminateAck, p.id, nil)
				return 0, errSSTPClosed
			}
		}
	}
}

var pppIPv4Header = []byte{0xff, 0x03, 0, pppIPv4}

func (t *sstpTunnel) Write(packet []byte) (int, error) {
	if err := t.send(false, pppIPv4Header, packet); err != nil {
		return 0, errSSTPClosed
	}
	return len(packet), nil
}

func (t *sstpTunnel) Close() error {
	t.closeOnce.Do(func() {
		// Say goodbye only if no other write is stuck on this connection.
		if t.writeMu.TryLock() {
			var kind [4]byte
			binary.BigEndian.PutUint16(kind[:], sstpDisconnect)
			_ = t.sendLocked(true, kind[:])
			t.writeMu.Unlock()
		}
		_ = t.conn.Close()
	})
	return nil
}
