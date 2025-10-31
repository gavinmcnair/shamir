package shamir
// Copyright 2024 Gavin McNair
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import (
	"crypto/rand"
	"errors"
	"io"
)

const (
	minShares      = 2
	maxShares      = 255
	fieldGenerator = 0x03
)

// Share represents a single SSS share (X coordinate, Y bytes)
type Share struct {
	X byte   // Never 0.
	Y []byte // Share segment.
}

// expTable, logTable: exp/log tables for fast GF(256) math
var expTable [512]byte
var logTable [256]byte

func init() {
	// Build exp and log tables for fast mul/div in GF(256)
	x := byte(1)
	for i := 0; i < 255; i++ {
		expTable[i] = x
		logTable[x] = byte(i)
		x = mulNoTable(x, fieldGenerator)
	}
	for i := 255; i < 512; i++ {
		expTable[i] = expTable[i-255]
	}
}

// add performs addition in GF(256) (XOR)
func add(a, b byte) byte {
	return a ^ b
}

// mul performs multiplication in GF(256) using tables
func mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return expTable[int(logTable[a])+int(logTable[b])]
}

// div performs safe division in GF(256) using tables
func div(a, b byte) byte {
	if a == 0 {
		return 0
	}
	if b == 0 {
		panic("divide by zero in GF(256)")
	}
	return expTable[(int(logTable[a])+255-int(logTable[b]))%255]
}

func mulNoTable(a, b byte) byte {
	var res uint16 = 0
	aa := uint16(a)
	bb := uint16(b)
	for bb > 0 {
		if (bb & 1) != 0 {
			res ^= aa
		}
		aa <<= 1
		if aa&0x100 != 0 {
			aa ^= 0x11b
		}
		bb >>= 1
	}
	return byte(res)
}

// Split splits the secret into n shares, such that any k can recover it.
func Split(secret []byte, n, k int, rnd io.Reader) ([]Share, error) {
	if k < minShares || k > maxShares || n < k || n > maxShares {
		return nil, errors.New("invalid n or k")
	}
	if len(secret) == 0 {
		return nil, errors.New("empty secret")
	}
	shares := make([]Share, n)
	for i := 0; i < n; i++ {
		shares[i].X = byte(i + 1)
		shares[i].Y = make([]byte, len(secret))
	}
	coeff := make([]byte, k-1)
	for idx := 0; idx < len(secret); idx++ {
		if _, err := io.ReadFull(rnd, coeff); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			x := shares[i].X
			y := secret[idx]
			pow := byte(1)
			for j := 0; j < k-1; j++ {
				pow = mul(pow, x)
				y ^= mul(coeff[j], pow)
			}
			shares[i].Y[idx] = y
		}
	}
	return shares, nil
}

// Combine reconstructs the secret from k unique shares.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) < minShares {
		return nil, errors.New("not enough shares")
	}
	slen := len(shares[0].Y)
	for _, s := range shares {
		if len(s.Y) != slen {
			return nil, errors.New("share size mismatch")
		}
	}
	// Ensure no duplicate X
	seen := map[byte]bool{}
	for _, s := range shares {
		if seen[s.X] {
			return nil, errors.New("duplicate share X value")
		}
		seen[s.X] = true
	}

	secret := make([]byte, slen)
	for idx := 0; idx < slen; idx++ {
		var acc byte = 0
		for i, si := range shares {
			num, den := byte(1), byte(1)
			for j, sj := range shares {
				if i == j {
					continue
				}
				num = mul(num, sj.X)
				den = mul(den, add(si.X, sj.X))
			}
			if den == 0 {
				return nil, errors.New("invalid share set (colliding x?)")
			}
			lagCoeff := div(num, den)
			acc ^= mul(lagCoeff, si.Y[idx])
		}
		secret[idx] = acc
	}
	return secret, nil
}

// MarshalBinary encodes a Share as raw []byte: [X][Y...]
func (s Share) MarshalBinary() []byte {
	raw := make([]byte, 1+len(s.Y))
	raw[0] = s.X
	copy(raw[1:], s.Y)
	return raw
}

// ParseShare parses a []byte of `[X][Y...]` into a Share.
func ParseShare(buf []byte) (Share, error) {
	if len(buf) < 2 {
		return Share{}, errors.New("share buffer too short")
	}
	x := buf[0]
	y := make([]byte, len(buf)-1)
	copy(y, buf[1:])
	return Share{X: x, Y: y}, nil
}

// MarshalShares encodes []Share as [][]byte.
func MarshalShares(ss []Share) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = s.MarshalBinary()
	}
	return out
}

// ParseShares decodes [][]byte as []Share, errors if any invalid.
func ParseShares(bs [][]byte) ([]Share, error) {
	out := make([]Share, len(bs))
	for i, b := range bs {
		s, err := ParseShare(b)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// SplitBytes: sugar for a raw [][]byte output (X packed as first byte).
func SplitRaw(secret []byte, n, k int) ([][]byte, error) {
	ss, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		return nil, err
	}
	return MarshalShares(ss), nil
}

// CombineRaw: sugar for use with [][]byte input (X in first byte).
func CombineRaw(bs [][]byte) ([]byte, error) {
	ss, err := ParseShares(bs)
	if err != nil {
		return nil, err
	}
	return Combine(ss)
}

