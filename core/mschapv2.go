package main

import (
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// MS-CHAPv2 (RFC 2759) and its session keys (RFC 3079).
type msChapV2 struct {
	passwordHashHash [16]byte
	challengeHash    [8]byte
	response         [24]byte
}

func newMSChapV2(server, peer [16]byte, user, password string) msChapV2 {
	var c msChapV2
	h := sha1.New()
	h.Write(peer[:])
	h.Write(server[:])
	h.Write([]byte(user))
	copy(c.challengeHash[:], h.Sum(nil))

	m := md4.New()
	for _, unit := range utf16.Encode([]rune(password)) {
		m.Write(binary.LittleEndian.AppendUint16(nil, unit))
	}
	var hash [21]byte
	copy(hash[:], m.Sum(nil))
	m.Reset()
	m.Write(hash[:16])
	copy(c.passwordHashHash[:], m.Sum(nil))
	for i := range 3 {
		desEncrypt(c.response[8*i:8*i+8], hash[7*i:7*i+7], c.challengeHash[:])
	}
	return c
}

// desEncrypt encrypts one block with a 56-bit key.
func desEncrypt(dst, key, block []byte) {
	var padded [8]byte
	copy(padded[1:], key)
	v := binary.BigEndian.Uint64(padded[:])
	var expanded [8]byte
	for i := range expanded {
		b := byte(v>>(49-7*i)) << 1
		expanded[i] = b | byte(1^bits.OnesCount8(b)&1)
	}
	cipher, err := des.NewCipher(expanded[:])
	if err != nil {
		return // impossible: the key size is fixed
	}
	cipher.Encrypt(dst, block)
}

// authenticator is the server's proof that it knows the password too.
func (c *msChapV2) authenticator() string {
	h := sha1.New()
	h.Write(c.passwordHashHash[:])
	h.Write(c.response[:])
	h.Write([]byte("Magic server to client signing constant"))
	digest := h.Sum(nil)
	h.Reset()
	h.Write(digest)
	h.Write(c.challengeHash[:])
	h.Write([]byte("Pad to make it do more than one iteration"))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func (c *msChapV2) verifies(message string) bool {
	return strings.HasPrefix(strings.ToUpper(message), "S="+c.authenticator())
}

// sessionKeys returns the client's send key followed by its receive key.
func (c *msChapV2) sessionKeys() [32]byte {
	h := sha1.New()
	h.Write(c.passwordHashHash[:])
	h.Write(c.response[:])
	h.Write([]byte("This is the MPPE Master Key"))
	master := h.Sum(nil)[:16]
	pad1 := make([]byte, 40)
	pad2 := []byte(strings.Repeat("\xf2", 40))
	var keys [32]byte
	for i, magic := range []string{
		"On the client side, this is the send key; on the server side, it is the receive key.",
		"On the client side, this is the receive key; on the server side, it is the send key.",
	} {
		h.Reset()
		h.Write(master)
		h.Write(pad1)
		h.Write([]byte(magic))
		h.Write(pad2)
		copy(keys[16*i:16*i+16], h.Sum(nil))
	}
	return keys
}
