// Package sm3 implements the SM3 hash algorithm (GB/T 32905-2016).
package sm3

import (
	"encoding/binary"
	"hash"
)

const (
	Size      = 32
	BlockSize = 64
)

var iv = [8]uint32{
	0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
	0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
}

// Digest is an SM3 hash.Hash.
type Digest struct {
	h  [8]uint32
	x  [BlockSize]byte
	nx int
	n  uint64
}

// New returns a new SM3 hash.
func New() hash.Hash { d := new(Digest); d.Reset(); return d }

func (d *Digest) Size() int      { return Size }
func (d *Digest) BlockSize() int { return BlockSize }

func (d *Digest) Reset() {
	d.h = iv
	d.nx = 0
	d.n = 0
}

func (d *Digest) Write(p []byte) (int, error) {
	nn := len(p)
	d.n += uint64(nn)
	if d.nx > 0 {
		n := copy(d.x[d.nx:], p)
		d.nx += n
		if d.nx == BlockSize {
			d.block(d.x[:])
			d.nx = 0
		}
		p = p[n:]
	}
	if len(p) >= BlockSize {
		n := len(p) &^ (BlockSize - 1)
		for i := 0; i < n; i += BlockSize {
			d.block(p[i : i+BlockSize])
		}
		p = p[n:]
	}
	if len(p) > 0 {
		d.nx = copy(d.x[:], p)
	}
	return nn, nil
}

func (d *Digest) Sum(in []byte) []byte {
	// Work on a copy so Sum does not change the running state.
	c := *d
	var pad [72]byte
	pad[0] = 0x80
	lenBits := c.n << 3
	rem := (c.nx + 1) % BlockSize
	padLen := 56 - rem + 1
	if rem > 56 {
		padLen = 120 - rem + 1
	}
	binary.BigEndian.PutUint64(pad[padLen:], lenBits)
	_, _ = c.Write(pad[:padLen+8])
	var out [Size]byte
	for i, v := range c.h {
		binary.BigEndian.PutUint32(out[i*4:], v)
	}
	return append(in, out[:]...)
}

func (d *Digest) block(p []byte) {
	var w [68]uint32
	var w1 [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(p[i*4:])
	}
	for i := 16; i < 68; i++ {
		w[i] = p1(w[i-16]^w[i-9]^rotl(w[i-3], 15)) ^ rotl(w[i-13], 7) ^ w[i-6]
	}
	for i := 0; i < 64; i++ {
		w1[i] = w[i] ^ w[i+4]
	}
	a, b, c, dd, e, f, g, h := d.h[0], d.h[1], d.h[2], d.h[3], d.h[4], d.h[5], d.h[6], d.h[7]
	for j := 0; j < 64; j++ {
		t := uint32(0x7a879d8a)
		if j < 16 {
			t = 0x79cc4519
		}
		ss1 := rotl(rotl(a, 12)+e+rotl(t, uint(j)), 7)
		ss2 := ss1 ^ rotl(a, 12)
		var ff, gg uint32
		if j < 16 {
			ff = a ^ b ^ c
			gg = e ^ f ^ g
		} else {
			ff = (a & b) | (a & c) | (b & c)
			gg = (e & f) | (^e & g)
		}
		tt1 := ff + dd + ss2 + w1[j]
		tt2 := gg + h + ss1 + w[j]
		dd = c
		c = rotl(b, 9)
		b = a
		a = tt1
		h = g
		g = rotl(f, 19)
		f = e
		e = p0(tt2)
	}
	d.h[0] ^= a
	d.h[1] ^= b
	d.h[2] ^= c
	d.h[3] ^= dd
	d.h[4] ^= e
	d.h[5] ^= f
	d.h[6] ^= g
	d.h[7] ^= h
}

func rotl(x uint32, n uint) uint32 { return x<<(n&31) | x>>((32-n)&31) }
func p0(x uint32) uint32           { return x ^ rotl(x, 9) ^ rotl(x, 17) }
func p1(x uint32) uint32           { return x ^ rotl(x, 15) ^ rotl(x, 23) }
