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

// Package sec implements Standard RDP Security (MS-RDPBCGR 5.3): the client
// random sent under the server's RSA key, the RC4 session keys derived from
// both randoms, the MAC on every PDU and the key update every 4096 packets.
// It is only used for servers whose security layer is set to RDP; over TLS
// and CredSSP the transport does the encryption.
package sec

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"fmt"

	"github.com/casvisor/gordp/core"
)

// Security header flags (MS-RDPBCGR 2.2.8.1.1.2.1).
const (
	FlagExchangePkt    uint16 = 0x0001
	FlagEncrypt        uint16 = 0x0008
	FlagInfoPkt        uint16 = 0x0040
	FlagLicensePkt     uint16 = 0x0080
	FlagLicenseEncrypt uint16 = 0x0200
	FlagRedirectionPkt uint16 = 0x0400
	FlagSecureChecksum uint16 = 0x0800
	FlagAutodetectReq  uint16 = 0x1000
	FlagHeartbeat      uint16 = 0x4000
)

// Encryption methods (MS-RDPBCGR 2.2.1.3.3).
const (
	Method40Bit  uint32 = 0x00000001
	Method128Bit uint32 = 0x00000002
	Method56Bit  uint32 = 0x00000008
	MethodFIPS   uint32 = 0x00000010

	// ClientMethods are the methods offered in the client security data.
	ClientMethods = Method40Bit | Method128Bit | Method56Bit | MethodFIPS
)

// Fast-path header flags (MS-RDPBCGR 2.2.9.1.2 and 2.2.8.1.2).
const (
	FastPathSecureChecksum byte = 0x40
	FastPathEncrypted      byte = 0x80
)

const keyUpdateInterval = 4096

var (
	pad1 = bytes.Repeat([]byte{0x36}, 40)
	pad2 = bytes.Repeat([]byte{0x5c}, 48)
	salt = []byte{0xd1, 0x26, 0x9e}
)

type direction struct {
	key     []byte
	initKey []byte
	rc4     *rc4.Cipher
	// used counts packets since the last key update, total since the start
	// of the session (the salted MAC covers it).
	used  int
	total uint32
}

func newDirection(key []byte) (*direction, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &direction{key: key, initKey: bytes.Clone(key), rc4: c}, nil
}

// Context holds the session keys of one connection.
type Context struct {
	method uint32
	macKey []byte
	enc    *direction
	dec    *direction
	fips   *fipsKeys
}

// NewClient derives the client's session keys from the two randoms
// (MS-RDPBCGR 5.3.5.1).
func NewClient(method uint32, clientRandom, serverRandom []byte) (*Context, error) {
	if len(clientRandom) != 32 || len(serverRandom) != 32 {
		return nil, fmt.Errorf("sec: randoms must be 32 bytes, got %d and %d", len(clientRandom), len(serverRandom))
	}
	keyLen := 16
	switch method {
	case Method128Bit:
	case Method40Bit, Method56Bit:
		keyLen = 8
	case MethodFIPS:
		f, err := newFIPS(clientRandom, serverRandom)
		if err != nil {
			return nil, err
		}
		return &Context{method: method, fips: f}, nil
	default:
		return nil, fmt.Errorf("sec: unknown encryption method 0x%08x", method)
	}

	preMaster := append(bytes.Clone(clientRandom[:24]), serverRandom[:24]...)
	var master []byte
	for _, in := range []string{"A", "BB", "CCC"} {
		master = append(master, saltedHash(preMaster, []byte(in), clientRandom, serverRandom)...)
	}
	var blob []byte
	for _, in := range []string{"X", "YY", "ZZZ"} {
		blob = append(blob, saltedHash(master, []byte(in), clientRandom, serverRandom)...)
	}

	macKey := blob[:16]
	decKey := finalHash(blob[16:32], clientRandom, serverRandom)
	encKey := finalHash(blob[32:48], clientRandom, serverRandom)
	macKey, decKey, encKey = macKey[:keyLen], decKey[:keyLen], encKey[:keyLen]
	for _, k := range [][]byte{macKey, decKey, encKey} {
		applySalt(k, method)
	}

	enc, err := newDirection(encKey)
	if err != nil {
		return nil, err
	}
	dec, err := newDirection(decKey)
	if err != nil {
		return nil, err
	}
	return &Context{method: method, macKey: macKey, enc: enc, dec: dec}, nil
}

func saltedHash(s, in, r1, r2 []byte) []byte {
	sh := sha1.New()
	sh.Write(in)
	sh.Write(s)
	sh.Write(r1)
	sh.Write(r2)
	m := md5.New()
	m.Write(s)
	m.Write(sh.Sum(nil))
	return m.Sum(nil)
}

func finalHash(k, clientRandom, serverRandom []byte) []byte {
	m := md5.New()
	m.Write(k)
	m.Write(clientRandom)
	m.Write(serverRandom)
	return m.Sum(nil)
}

func applySalt(key []byte, method uint32) {
	switch method {
	case Method40Bit:
		copy(key, salt)
	case Method56Bit:
		key[0] = salt[0]
	}
}

// mac computes the MAC signature (MS-RDPBCGR 5.3.6.1); the salted form also
// covers the packet's position in the stream.
func (c *Context) mac(data []byte, salted bool, count uint32) []byte {
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(data)))
	sh := sha1.New()
	sh.Write(c.macKey)
	sh.Write(pad1)
	sh.Write(n[:])
	sh.Write(data)
	if salted {
		binary.LittleEndian.PutUint32(n[:], count)
		sh.Write(n[:])
	}
	m := md5.New()
	m.Write(c.macKey)
	m.Write(pad2)
	m.Write(sh.Sum(nil))
	return m.Sum(nil)[:8]
}

// update replaces a key after 4096 packets (MS-RDPBCGR 5.3.7).
func (c *Context) update(d *direction) error {
	sh := sha1.New()
	sh.Write(d.initKey)
	sh.Write(pad1)
	sh.Write(d.key)
	m := md5.New()
	m.Write(d.initKey)
	m.Write(pad2)
	m.Write(sh.Sum(nil))
	key := m.Sum(nil)[:len(d.key)]
	tmp, err := rc4.NewCipher(key)
	if err != nil {
		return err
	}
	tmp.XORKeyStream(key, key)
	applySalt(key, c.method)
	if d.rc4, err = rc4.NewCipher(key); err != nil {
		return err
	}
	d.key = key
	d.used = 0
	return nil
}

func (c *Context) crypt(d *direction, data []byte) error {
	if d.used == keyUpdateInterval {
		if err := c.update(d); err != nil {
			return err
		}
	}
	d.rc4.XORKeyStream(data, data)
	d.used++
	d.total++
	return nil
}

// Seal encrypts data and returns the bytes that go before it: the signature,
// and under FIPS the length, version and padding fields ahead of it, which
// the slow-path header and the fast-path fipsInformation lay out the same.
func (c *Context) Seal(data []byte) (prefix, out []byte, err error) {
	if c.fips != nil {
		f := c.fips
		pad := (8 - len(data)%8) % 8
		out = make([]byte, len(data)+pad)
		copy(out, data)
		sig := f.mac(data, f.encCount)
		f.enc.CryptBlocks(out, out)
		f.encCount++
		prefix = []byte{0x10, 0x00, 0x01, byte(pad)}
		return append(prefix, sig...), out, nil
	}
	out = bytes.Clone(data)
	sig := c.mac(out, false, 0)
	if err := c.crypt(c.enc, out); err != nil {
		return nil, nil, err
	}
	return sig, out, nil
}

// Open reverses Seal on data that starts with its prefix and checks the
// signature.
func (c *Context) Open(data []byte, salted bool) ([]byte, error) {
	if c.fips != nil {
		f := c.fips
		if len(data) < 12 || (len(data)-12)%8 != 0 {
			return nil, fmt.Errorf("sec: bad FIPS pdu length %d", len(data))
		}
		pad := int(data[3])
		sig := data[4:12]
		out := bytes.Clone(data[12:])
		if pad > 7 || pad > len(out) {
			return nil, fmt.Errorf("sec: bad FIPS padding %d", pad)
		}
		f.dec.CryptBlocks(out, out)
		out = out[:len(out)-pad]
		if !hmac.Equal(f.mac(out, f.decCount), sig) {
			return nil, fmt.Errorf("sec: bad MAC signature")
		}
		f.decCount++
		return out, nil
	}
	if len(data) < 8 {
		return nil, fmt.Errorf("sec: encrypted pdu too short")
	}
	out := bytes.Clone(data[8:])
	count := c.dec.total
	if err := c.crypt(c.dec, out); err != nil {
		return nil, err
	}
	if !hmac.Equal(c.mac(out, salted, count), data[:8]) {
		return nil, fmt.Errorf("sec: bad MAC signature")
	}
	return out, nil
}

// Wrap puts the security header in front of a slow-path PDU, encrypting it
// unless encrypt is false (licensing PDUs the server did not ask to have
// encrypted).
func (c *Context) Wrap(flags uint16, encrypt bool, payload []byte) ([]byte, error) {
	w := core.NewWriter()
	if !encrypt {
		w.WriteUint16LE(flags)
		w.WriteUint16LE(0)
		w.Write(payload)
		return w.Bytes(), nil
	}
	prefix, data, err := c.Seal(payload)
	if err != nil {
		return nil, err
	}
	w.WriteUint16LE(flags | FlagEncrypt)
	w.WriteUint16LE(0)
	w.Write(prefix)
	w.Write(data)
	return w.Bytes(), nil
}

// Unwrap reads the security header of a slow-path PDU and decrypts its body.
func (c *Context) Unwrap(payload []byte) (uint16, []byte, error) {
	if len(payload) < 4 {
		return 0, nil, fmt.Errorf("sec: pdu too short for a security header")
	}
	flags := binary.LittleEndian.Uint16(payload)
	body := payload[4:]
	if flags&FlagEncrypt == 0 {
		return flags, body, nil
	}
	data, err := c.Open(body, flags&FlagSecureChecksum != 0)
	if err != nil {
		return 0, nil, err
	}
	return flags, data, nil
}

// UnwrapFastPath decrypts the body of a fast-path update whose header has
// the encrypted flag.
func (c *Context) UnwrapFastPath(header byte, payload []byte) ([]byte, error) {
	if header&FastPathEncrypted == 0 {
		if c.fips != nil && len(payload) >= 4 {
			return payload[4:], nil // fipsInformation
		}
		return payload, nil
	}
	return c.Open(payload, header&FastPathSecureChecksum != 0)
}
