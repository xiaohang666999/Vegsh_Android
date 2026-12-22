package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Ad blocking works on DNS only. While it is on, Android is given the virtual
// resolver addresses below instead of the real ones. A dnsFilter between the
// TUN and the tunnel answers blocked names locally and redirects every other
// query to the real resolver at the same index. Nothing runs in the background:
// the work is a few byte comparisons on packets that are already being moved.
var adBlockVirtualDNS = [2]netip.Addr{
	netip.MustParseAddr("198.18.0.53"),
	netip.MustParseAddr("198.18.0.54"),
}

const (
	protoTCP = 6
	protoUDP = 17

	adBlockTTL     = 300
	maxAdRuleBytes = 32 << 20
)

var errAdBlocked = errors.New("该域名已被广告拦截规则阻止")

var adHashSeed = maphash.MakeSeed()

// adRuleSet keeps one 64-bit hash per domain, so 110k rules take under 1 MB.
type adRuleSet struct{ hashes []uint64 }

var (
	adRules   atomic.Pointer[adRuleSet]    // live rules; nil means "block nothing"
	adDNS     atomic.Pointer[[]netip.Addr] // real resolvers for tunnels attached next
	adBlocked atomic.Int64

	adLoadMu sync.Mutex
	adLoaded struct {
		path string
		size int64
		mod  time.Time
	}
)

func validRuleDomain(name string) bool {
	if len(name) < 3 || len(name) > 253 || !strings.Contains(name, ".") ||
		name[0] == '.' || name[len(name)-1] == '.' || strings.Contains(name, "..") {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return false
		}
	}
	// A hosts file may map addresses to themselves; those are not domains.
	_, err := netip.ParseAddr(name)
	return err != nil
}

// parseAdRules accepts one domain per line or hosts-file entries.
func parseAdRules(r io.Reader) (*adRuleSet, error) {
	scanner := bufio.NewScanner(r)
	var hashes []uint64
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0][0] == '!' {
			continue
		}
		name := fields[0]
		if len(fields) > 1 {
			if name != "0.0.0.0" && name != "127.0.0.1" && name != "::" {
				continue
			}
			name = fields[1]
		}
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if validRuleDomain(name) {
			hashes = append(hashes, maphash.String(adHashSeed, name))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	slices.Sort(hashes)
	// Copy to drop the slack left by append and Compact.
	return &adRuleSet{hashes: append([]uint64(nil), slices.Compact(hashes)...)}, nil
}

// blocked matches a lower-case domain and each of its parents, never a bare TLD.
func (s *adRuleSet) blocked(name string) bool {
	if s == nil {
		return false
	}
	name = strings.TrimSuffix(name, ".")
	for {
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return false
		}
		if _, ok := slices.BinarySearch(s.hashes, maphash.String(adHashSeed, name)); ok {
			return true
		}
		name = name[dot+1:]
	}
}

// LoadAdBlockRules replaces the live rules and returns their number. An empty
// path turns blocking off but keeps the DNS redirect of a running tunnel.
func LoadAdBlockRules(path string) (int, error) {
	adLoadMu.Lock()
	defer adLoadMu.Unlock()
	if path == "" {
		adRules.Store(nil)
		return 0, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if current := adRules.Load(); current != nil && adLoaded.path == path &&
		adLoaded.size == info.Size() && adLoaded.mod.Equal(info.ModTime()) {
		return len(current.hashes), nil
	}
	if info.Size() > maxAdRuleBytes {
		return 0, errors.New("广告规则文件过大")
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	set, err := parseAdRules(file)
	if err != nil {
		return 0, err
	}
	if len(set.hashes) == 0 {
		return 0, errors.New("广告规则为空")
	}
	adRules.Store(set)
	adLoaded.path, adLoaded.size, adLoaded.mod = path, info.Size(), info.ModTime()
	return len(set.hashes), nil
}

// SetAdBlockDNS takes the comma separated resolvers that sit behind the virtual
// addresses for tunnels attached from now on. An empty list disables filtering.
func SetAdBlockDNS(upstreams string) {
	var list []netip.Addr
	for _, value := range strings.Split(upstreams, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err == nil && ip.Is4() && len(list) < len(adBlockVirtualDNS) && !slices.Contains(list, ip) {
			list = append(list, ip)
		}
	}
	adBlocked.Store(0)
	if len(list) == 0 {
		adDNS.Store(nil)
		return
	}
	adDNS.Store(&list)
}

// adBlocksHost covers in-process clients that resolve names themselves (LAN proxy).
func adBlocksHost(host string) bool {
	if net.ParseIP(host) != nil || !adRules.Load().blocked(strings.ToLower(host)) {
		return false
	}
	adBlocked.Add(1)
	return true
}

// portSet is a lock free set of 16-bit values.
type portSet [2048]atomic.Uint32

func (s *portSet) add(v uint16)      { s[v>>5].Or(1 << (v & 31)) }
func (s *portSet) del(v uint16)      { s[v>>5].And(^uint32(1 << (v & 31))) }
func (s *portSet) has(v uint16) bool { return s[v>>5].Load()&(1<<(v&31)) != 0 }

// dnsFilter belongs to one TUN attachment. All methods accept a nil receiver.
type dnsFilter struct {
	upstream   []netip.Addr
	redirected [2][2]portSet // [resolver][UDP, TCP]: client ports sent upstream
	fragments  [2]portSet    // IPv4 IDs of fragmented replies being restored
}

func newDNSFilter() *dnsFilter {
	list := adDNS.Load()
	if list == nil {
		return nil
	}
	return &dnsFilter{upstream: *list}
}

type ipPacket struct {
	v6       bool
	proto    uint8
	src, dst netip.Addr
	l4       []byte // transport header and payload; nil in later fragments
	id       uint16
	fragment bool
	later    bool
}

func parseIPPacket(pkt []byte) (p ipPacket, ok bool) {
	if len(pkt) < 20 {
		return p, false
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if ihl < 20 || total < ihl || total > len(pkt) {
			return p, false
		}
		frag := binary.BigEndian.Uint16(pkt[6:8])
		p = ipPacket{
			proto: pkt[9],
			src:   netip.AddrFrom4([4]byte(pkt[12:16])),
			dst:   netip.AddrFrom4([4]byte(pkt[16:20])),
			id:    binary.BigEndian.Uint16(pkt[4:6]),
			// More-fragments flag or a fragment offset.
			fragment: frag&0x3fff != 0,
			later:    frag&0x1fff != 0,
		}
		if !p.later {
			p.l4 = pkt[ihl:total]
		}
		return p, true
	case 6:
		if len(pkt) < 40 {
			return p, false
		}
		end := 40 + int(binary.BigEndian.Uint16(pkt[4:6]))
		if end > len(pkt) {
			return p, false
		}
		return ipPacket{
			v6:    true,
			proto: pkt[6],
			src:   netip.AddrFrom16([16]byte(pkt[8:24])),
			dst:   netip.AddrFrom16([16]byte(pkt[24:40])),
			l4:    pkt[40:end],
		}, true
	}
	return p, false
}

func (p ipPacket) ports() (src, dst uint16, ok bool) {
	if (p.proto != protoTCP && p.proto != protoUDP) || len(p.l4) < 4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(p.l4[0:2]), binary.BigEndian.Uint16(p.l4[2:4]), true
}

func transportSlot(proto uint8) int {
	if proto == protoTCP {
		return 1
	}
	return 0
}

// Uplink inspects a packet read from the TUN. When drop is true the packet goes
// no further, and a non-empty reply must be written back to the TUN. Redirected
// packets are rewritten in place.
func (f *dnsFilter) Uplink(pkt []byte) (reply []byte, drop bool) {
	if f == nil {
		return nil, false
	}
	p, ok := parseIPPacket(pkt)
	if !ok {
		return nil, false
	}
	sport, dport, hasPorts := p.ports()

	// Blocked names are answered locally, whichever resolver the app chose.
	if hasPorts && p.proto == protoUDP && dport == 53 && !p.fragment {
		if answer := blockedDNSReply(p); answer != nil {
			return answer, true
		}
	}

	resolver := slices.Index(adBlockVirtualDNS[:len(f.upstream)], p.dst)
	if resolver < 0 {
		// An app using the real resolver directly from a reused port must get
		// its replies untouched.
		if i := slices.Index(f.upstream, p.dst); i >= 0 && hasPorts && dport == 53 {
			f.redirected[i][transportSlot(p.proto)].del(sport)
		}
		return nil, false
	}
	switch {
	case p.later && p.proto == protoUDP:
		rewriteIPv4Address(pkt, p, 16, f.upstream[resolver])
		return nil, false
	case hasPorts && dport == 53:
		f.redirected[resolver][transportSlot(p.proto)].add(sport)
		rewriteIPv4Address(pkt, p, 16, f.upstream[resolver])
		return nil, false
	case hasPorts && p.proto == protoTCP:
		// Android probes DNS-over-TLS on port 853. Refusing it at once keeps
		// lookups on port 53, where they can be filtered.
		return tcpReset(p), true
	}
	return nil, true
}

// Downlink restores the virtual resolver address on redirected replies.
func (f *dnsFilter) Downlink(pkt []byte) {
	if f == nil {
		return
	}
	p, ok := parseIPPacket(pkt)
	if !ok || p.v6 {
		return
	}
	i := slices.Index(f.upstream, p.src)
	if i < 0 {
		return
	}
	if p.later {
		if p.proto == protoUDP && f.fragments[i].has(p.id) {
			rewriteIPv4Address(pkt, p, 12, adBlockVirtualDNS[i])
		}
		return
	}
	sport, dport, hasPorts := p.ports()
	if !hasPorts || sport != 53 || !f.redirected[i][transportSlot(p.proto)].has(dport) {
		return
	}
	if p.fragment {
		f.fragments[i].add(p.id)
	} else {
		f.fragments[i].del(p.id)
	}
	rewriteIPv4Address(pkt, p, 12, adBlockVirtualDNS[i])
}

// parseDNSQuestion reads the name of a standard query with one question.
func parseDNSQuestion(msg []byte) (name string, qtype uint16, end int, ok bool) {
	// QR and opcode must be zero.
	if len(msg) < 12 || msg[2]&0xf8 != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return "", 0, 0, false
	}
	var b strings.Builder
	i := 12
	for {
		if i >= len(msg) {
			return "", 0, 0, false
		}
		n := int(msg[i])
		i++
		if n == 0 {
			break
		}
		// Compression pointers have no place in a question.
		if n > 63 || i+n > len(msg) || b.Len()+n+1 > 254 {
			return "", 0, 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for _, c := range msg[i : i+n] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
		i += n
	}
	if i+4 > len(msg) {
		return "", 0, 0, false
	}
	return b.String(), binary.BigEndian.Uint16(msg[i:]), i + 4, true
}

// dnsSinkholeAnswer resolves a blocked name to the unspecified address. Other
// record types get an empty, successful answer. question is header plus question.
func dnsSinkholeAnswer(question []byte, qtype uint16) []byte {
	msg := append([]byte(nil), question...)
	msg[2] = 0x80 | msg[2]&0x01 // response, recursion desired as asked
	msg[3] = 0x80               // recursion available, NOERROR
	size := 0
	switch qtype {
	case 1: // A
		size = 4
	case 28: // AAAA
		size = 16
	}
	clear(msg[6:12])
	if size == 0 {
		return msg
	}
	msg[7] = 1                    // one answer
	msg = append(msg, 0xc0, 0x0c) // name: pointer to the question
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	msg = binary.BigEndian.AppendUint32(msg, adBlockTTL)
	msg = binary.BigEndian.AppendUint16(msg, uint16(size))
	return append(msg, make([]byte, size)...)
}

func blockedDNSReply(p ipPacket) []byte {
	rules := adRules.Load()
	if rules == nil || len(p.l4) < 8 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(p.l4[4:6]))
	if length < 8 || length > len(p.l4) {
		return nil
	}
	query := p.l4[8:length]
	name, qtype, end, ok := parseDNSQuestion(query)
	if !ok || !rules.blocked(name) {
		return nil
	}
	adBlocked.Add(1)
	return udpReply(p, dnsSinkholeAnswer(query[:end], qtype))
}

func sumBytes(sum uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func foldSum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func transportChecksum(pkt []byte, proto uint8, segment []byte) uint16 {
	addresses := pkt[12:20]
	if pkt[0]>>4 == 6 {
		addresses = pkt[8:40]
	}
	sum := sumBytes(uint32(proto)+uint32(len(segment)), addresses)
	return ^foldSum(sumBytes(sum, segment))
}

// newReplyPacket builds the IP header of an answer to p, ends swapped.
func newReplyPacket(p ipPacket, proto uint8, size int) (pkt, payload []byte) {
	if p.v6 {
		pkt = make([]byte, 40+size)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:], uint16(size))
		pkt[6], pkt[7] = proto, 64
		src, dst := p.dst.As16(), p.src.As16()
		copy(pkt[8:], src[:])
		copy(pkt[24:], dst[:])
		return pkt, pkt[40:]
	}
	pkt = make([]byte, 20+size)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[6] = 0x40 // don't fragment
	pkt[8], pkt[9] = 64, proto
	src, dst := p.dst.As4(), p.src.As4()
	copy(pkt[12:], src[:])
	copy(pkt[16:], dst[:])
	binary.BigEndian.PutUint16(pkt[10:], ^foldSum(sumBytes(0, pkt[:20])))
	return pkt, pkt[20:]
}

func udpReply(p ipPacket, payload []byte) []byte {
	pkt, udp := newReplyPacket(p, protoUDP, 8+len(payload))
	copy(udp[0:2], p.l4[2:4])
	copy(udp[2:4], p.l4[0:2])
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	checksum := transportChecksum(pkt, protoUDP, udp)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], checksum)
	return pkt
}

// tcpReset refuses a segment as described in RFC 793.
func tcpReset(p ipPacket) []byte {
	if len(p.l4) < 20 || p.l4[13]&0x04 != 0 {
		return nil
	}
	flags := p.l4[13]
	pkt, tcp := newReplyPacket(p, protoTCP, 20)
	copy(tcp[0:2], p.l4[2:4])
	copy(tcp[2:4], p.l4[0:2])
	tcp[12] = 5 << 4
	if flags&0x10 != 0 { // ACK: continue from what the peer expects
		copy(tcp[4:8], p.l4[8:12])
		tcp[13] = 0x04
	} else {
		length := len(p.l4) - int(p.l4[12]>>4)*4
		if flags&0x02 != 0 { // SYN
			length++
		}
		if flags&0x01 != 0 { // FIN
			length++
		}
		binary.BigEndian.PutUint32(tcp[8:12], binary.BigEndian.Uint32(p.l4[4:8])+uint32(length))
		tcp[13] = 0x14
	}
	binary.BigEndian.PutUint16(tcp[16:], transportChecksum(pkt, protoTCP, tcp))
	return pkt
}

// adjustChecksum updates a checksum for a changed IPv4 address (RFC 1624).
func adjustChecksum(field []byte, old, updated [4]byte) {
	sum := uint32(^binary.BigEndian.Uint16(field))
	for i := 0; i < 4; i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:]))
		sum += uint32(binary.BigEndian.Uint16(updated[i:]))
	}
	binary.BigEndian.PutUint16(field, ^foldSum(sum))
}

// rewriteIPv4Address replaces the source (offset 12) or destination (16).
func rewriteIPv4Address(pkt []byte, p ipPacket, offset int, to netip.Addr) {
	old, updated := [4]byte(pkt[offset:offset+4]), to.As4()
	copy(pkt[offset:offset+4], updated[:])
	adjustChecksum(pkt[10:12], old, updated)
	switch {
	case p.proto == protoTCP && len(p.l4) >= 18:
		adjustChecksum(p.l4[16:18], old, updated)
	case p.proto == protoUDP && len(p.l4) >= 8 && p.l4[6]|p.l4[7] != 0:
		adjustChecksum(p.l4[6:8], old, updated)
		if p.l4[6]|p.l4[7] == 0 {
			p.l4[6], p.l4[7] = 0xff, 0xff
		}
	}
}
