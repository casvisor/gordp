// Copyright 2026 The casbin Authors. All Rights Reserved.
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

package sec

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"math/bits"
)

var fipsIV = []byte{0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef}

// fipsKeys holds the Triple DES and HMAC keys of the FIPS encryption level
// (MS-RDPBCGR 5.3.5.2). The CBC chain runs on across PDUs.
type fipsKeys struct {
	enc      cipher.BlockMode
	dec      cipher.BlockMode
	sign     []byte
	encCount uint32
	decCount uint32
}

func newFIPS(clientRandom, serverRandom []byte) (*fipsKeys, error) {
	h := sha1.New()
	h.Write(clientRandom[16:32])
	h.Write(serverRandom[16:32])
	encT := h.Sum(nil)
	h.Reset()
	h.Write(clientRandom[:16])
	h.Write(serverRandom[:16])
	decT := h.Sum(nil)

	h.Reset()
	h.Write(decT)
	h.Write(encT)
	sign := h.Sum(nil)

	encBlock, err := des.NewTripleDESCipher(expandKey(encT))
	if err != nil {
		return nil, err
	}
	decBlock, err := des.NewTripleDESCipher(expandKey(decT))
	if err != nil {
		return nil, err
	}
	return &fipsKeys{
		enc:  cipher.NewCBCEncrypter(encBlock, fipsIV),
		dec:  cipher.NewCBCDecrypter(decBlock, fipsIV),
		sign: sign,
	}, nil
}

// expandKey spreads the 168 bits of a 21-byte key (the 20-byte hash followed
// by its first byte) over 24 bytes, seven per byte, and sets odd parity.
func expandKey(hash []byte) []byte {
	in := make([]byte, 21)
	copy(in, hash)
	in[20] = hash[0]
	for i := range in {
		in[i] = bits.Reverse8(in[i])
	}
	out := make([]byte, 24)
	for i, b := 0, 0; i < 24; i, b = i+1, b+7 {
		p, r := b/8, uint(b%8)
		c := in[p] << r
		if r > 1 {
			c |= in[p+1] >> (8 - r)
		}
		out[i] = c & 0xfe
	}
	for i := range out {
		v := bits.Reverse8(out[i])
		if bits.OnesCount8(v)%2 == 0 {
			v ^= 1
		}
		out[i] = v
	}
	return out
}

func (f *fipsKeys) mac(data []byte, count uint32) []byte {
	m := hmac.New(sha1.New, f.sign)
	m.Write(data)
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], count)
	m.Write(n[:])
	return m.Sum(nil)[:8]
}
