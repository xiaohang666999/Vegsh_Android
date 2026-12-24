package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math/big"
)

const (
	quicInitialSize   = 1250 // datagram size used by Chrome
	quicCryptoLimit   = quicInitialSize - 64
	quicLongInitial   = 0xc3 // Initial with a 4-byte packet number
	quicLongHandshake = 0xe3 // Handshake with a 4-byte packet number
)

// RFC 9001, section 5.2.
var quicV1Salt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// Names of ordinary Cloudflare sites. They are used where the server ignores
// the name, so that a name filter sees a common destination.
var camouflageNames = []string{
	"www.cloudflare.com",
	"cdnjs.cloudflare.com",
	"developers.cloudflare.com",
	"blog.cloudflare.com",
}

func camouflageName() string {
	return camouflageNames[awgRandIntRange(0, len(camouflageNames)-1)]
}

func quicExpandLabel(secret []byte, label string, size int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(size))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), size)
}

type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func quicClientInitialKeys(dcid []byte) (*quicKeys, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		return nil, err
	}
	secret, err := quicExpandLabel(initial, "client in", sha256.Size)
	if err != nil {
		return nil, err
	}
	key, err := quicExpandLabel(secret, "quic key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := quicExpandLabel(secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hp, err := quicExpandLabel(secret, "quic hp", 16)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	mask, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	return &quicKeys{aead: aead, iv: iv, hp: mask}, nil
}

func quicTransportParameters() []byte {
	var out []byte
	varint := func(v uint64) []byte {
		if v < 1<<6 {
			return []byte{byte(v)}
		}
		if v < 1<<14 {
			return binary.BigEndian.AppendUint16(nil, uint16(v)|0x4000)
		}
		return binary.BigEndian.AppendUint32(nil, uint32(v)|0x80000000)
	}
	add := func(id, v uint64) {
		value := varint(v)
		out = append(out, varint(id)...)
		out = append(out, byte(len(value)))
		out = append(out, value...)
	}
	add(0x01, 30000)    // max_idle_timeout
	add(0x03, 1472)     // max_udp_payload_size
	add(0x04, 15728640) // initial_max_data
	add(0x05, 6291456)  // initial_max_stream_data_bidi_local
	add(0x06, 6291456)  // initial_max_stream_data_bidi_remote
	add(0x07, 6291456)  // initial_max_stream_data_uni
	add(0x08, 100)      // initial_max_streams_bidi
	add(0x09, 103)      // initial_max_streams_uni
	out = append(out, 0x0f, 0)
	return out
}

// quicClientHello returns a genuine TLS 1.3 ClientHello for HTTP/3.
func quicClientHello(name string) ([]byte, error) {
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: name,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
		// One datagram has no room for a post-quantum key share.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}})
	conn.SetTransportParameters(quicTransportParameters())
	if err := conn.Start(context.Background()); err != nil {
		return nil, err
	}
	defer conn.Close()
	for {
		switch event := conn.NextEvent(); event.Kind {
		case tls.QUICWriteData:
			return append([]byte(nil), event.Data...), nil
		case tls.QUICNoEvent:
			return nil, errors.New("no ClientHello")
		}
	}
}

// buildQUICInitial returns a complete QUIC v1 client Initial datagram for name.
// It decrypts and parses like the first packet of an HTTP/3 connection.
func buildQUICInitial(name string) (packet, dcid []byte, err error) {
	hello, err := quicClientHello(name)
	if err != nil {
		return nil, nil, err
	}
	if len(hello) > quicCryptoLimit {
		return nil, nil, errors.New("ClientHello does not fit")
	}
	dcid = make([]byte, 8)
	_, _ = rand.Read(dcid)
	keys, err := quicClientInitialKeys(dcid)
	if err != nil {
		return nil, nil, err
	}

	header := []byte{quicLongInitial, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, 0, 0) // no source connection ID, no token
	const pnSize = 4
	payloadSize := quicInitialSize - len(header) - 2 - pnSize - keys.aead.Overhead()
	header = binary.BigEndian.AppendUint16(header, uint16(pnSize+payloadSize+keys.aead.Overhead())|0x4000)
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, 1)

	// One CRYPTO frame, then PADDING frames (zero bytes).
	payload := make([]byte, 0, payloadSize)
	payload = append(payload, 0x06, 0)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(hello))|0x4000)
	payload = append(payload, hello...)
	payload = payload[:payloadSize]

	nonce := append([]byte(nil), keys.iv...)
	nonce[len(nonce)-1] ^= 1
	packet = keys.aead.Seal(header, nonce, payload, header)

	var mask [aes.BlockSize]byte
	keys.hp.Encrypt(mask[:], packet[pnOffset+pnSize:pnOffset+pnSize+aes.BlockSize])
	packet[0] ^= mask[0] & 0x0f
	for i := range pnSize {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet, dcid, nil
}

// buildQUICHandshake returns a datagram with the outer form of a QUIC Handshake
// packet of the same connection. Its contents are random, as ciphertext is.
func buildQUICHandshake(dcid []byte, size int) []byte {
	header := []byte{quicLongHandshake, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, 0)
	size = max(size, len(header)+2+32)
	header = binary.BigEndian.AppendUint16(header, uint16(size-len(header)-2)|0x4000)
	packet := make([]byte, size)
	_, _ = rand.Read(packet[copy(packet, header):])
	packet[0] = quicLongHandshake&0xf0 | packet[size-1]&0x0f
	return packet
}

// buildQUICPreface returns the datagrams that open a UDP flow as HTTP/3 would.
func buildQUICPreface() [][]byte {
	initial, dcid, err := buildQUICInitial(camouflageName())
	if err != nil {
		return nil
	}
	return [][]byte{initial, buildQUICHandshake(dcid, awgRandIntRange(90, 140))}
}

func awgRandIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := int64(maxVal - minVal + 1)
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}
