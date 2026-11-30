package main

import (
	"golang.zx2c4.com/wireguard/conn"
)

// ReservedBind wraps a wireguard-go conn.Bind to inject Cloudflare WARP's
// 3-byte client_id ("reserved") into bytes [1..3] of outgoing WireGuard packets
// and zero them on incoming packets so standard wireguard-go accepts them.
type ReservedBind struct {
	inner    conn.Bind
	reserved [3]byte
	hasRes   bool
}

func NewReservedBind(inner conn.Bind, reserved []byte) conn.Bind {
	rb := &ReservedBind{inner: inner}
	if len(reserved) == 3 && (reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0) {
		copy(rb.reserved[:], reserved[:3])
		rb.hasRes = true
	}
	return rb
}

func (b *ReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil || !b.hasRes {
		return fns, actualPort, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, err
		}
	}
	return wrapped, actualPort, nil
}

func (b *ReservedBind) Close() error {
	return b.inner.Close()
}

func (b *ReservedBind) SetMark(mark uint32) error {
	return b.inner.SetMark(mark)
}

func (b *ReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.hasRes {
		for _, pkt := range bufs {
			if len(pkt) >= 4 {
				pkt[1] = b.reserved[0]
				pkt[2] = b.reserved[1]
				pkt[3] = b.reserved[2]
			}
		}
	}
	return b.inner.Send(bufs, ep)
}

func (b *ReservedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *ReservedBind) BatchSize() int {
	return b.inner.BatchSize()
}
