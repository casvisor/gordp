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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/casvisor/gordp/core"
)

const (
	certProprietary = 1
	certX509        = 2
	rsa1Magic       = 0x31415352 // "RSA1"
)

// ParseServerCertificate returns the RSA key in the server certificate of the
// server security data (MS-RDPBCGR 2.2.1.4.3.1): either a proprietary
// certificate or an X.509 chain whose last certificate is the server's.
func ParseServerCertificate(data []byte) (*rsa.PublicKey, error) {
	r := core.NewReader(data)
	version, err := r.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	switch version & 0x7fffffff {
	case certProprietary:
		return parseProprietary(r)
	case certX509:
		return parseChain(r)
	default:
		return nil, fmt.Errorf("sec: unknown server certificate version %d", version&0x7fffffff)
	}
}

func parseProprietary(r *core.Reader) (*rsa.PublicKey, error) {
	if err := r.Skip(8); err != nil { // dwSigAlgId, dwKeyAlgId
		return nil, err
	}
	if _, err := r.ReadUint16LE(); err != nil { // wPublicKeyBlobType
		return nil, err
	}
	blobLen, err := r.ReadUint16LE()
	if err != nil {
		return nil, err
	}
	blob, err := r.ReadBytes(int(blobLen))
	if err != nil {
		return nil, err
	}
	b := core.NewReader(blob)
	magic, err := b.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	if magic != rsa1Magic {
		return nil, fmt.Errorf("sec: bad public key magic 0x%08x", magic)
	}
	keyLen, err := b.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	bitLen, err := b.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	if _, err := b.ReadUint32LE(); err != nil { // datalen
		return nil, err
	}
	exp, err := b.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	if bitLen == 0 || bitLen/8 > keyLen {
		return nil, fmt.Errorf("sec: bad public key length %d/%d", keyLen, bitLen)
	}
	modulus, err := b.ReadBytes(int(bitLen / 8))
	if err != nil {
		return nil, err
	}
	return &rsa.PublicKey{N: leInt(modulus), E: int(exp)}, nil
}

func parseChain(r *core.Reader) (*rsa.PublicKey, error) {
	count, err := r.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	if count == 0 || count > 16 {
		return nil, fmt.Errorf("sec: bad certificate count %d", count)
	}
	var last []byte
	for i := uint32(0); i < count; i++ {
		n, err := r.ReadUint32LE()
		if err != nil {
			return nil, err
		}
		if last, err = r.ReadBytes(int(n)); err != nil {
			return nil, err
		}
	}
	if cert, err := x509.ParseCertificate(last); err == nil {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			return pub, nil
		}
	}
	// Terminal server certificates use algorithm identifiers Go does not
	// know, so read the key out of the subject public key info directly.
	return rsaKeyFromCertificate(last)
}

func rsaKeyFromCertificate(der []byte) (*rsa.PublicKey, error) {
	var cert struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return nil, fmt.Errorf("sec: parse certificate: %w", err)
	}
	rest := cert.TBS.Bytes
	var fields []asn1.RawValue
	for len(rest) > 0 {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return nil, fmt.Errorf("sec: parse certificate: %w", err)
		}
		fields = append(fields, v)
	}
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific {
		fields = fields[1:] // version
	}
	// serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
	if len(fields) < 6 {
		return nil, fmt.Errorf("sec: certificate has no public key")
	}
	var spki struct {
		Alg asn1.RawValue
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(fields[5].FullBytes, &spki); err != nil {
		return nil, fmt.Errorf("sec: parse public key info: %w", err)
	}
	var key struct {
		N *big.Int
		E int
	}
	if _, err := asn1.Unmarshal(spki.Key.RightAlign(), &key); err != nil {
		return nil, fmt.Errorf("sec: parse RSA key: %w", err)
	}
	return &rsa.PublicKey{N: key.N, E: key.E}, nil
}

// RSAEncrypt encrypts a random value (the client random, the licensing
// premaster secret) with the server's key as raw little-endian RSA
// (MS-RDPBCGR 5.3.4.1).
func RSAEncrypt(pub *rsa.PublicKey, data []byte) []byte {
	m := leInt(data)
	c := new(big.Int).Exp(m, big.NewInt(int64(pub.E)), pub.N)
	size := (pub.N.BitLen() + 7) / 8
	out := make([]byte, size)
	be := c.FillBytes(make([]byte, size))
	for i := range be {
		out[i] = be[size-1-i]
	}
	return out
}

// Fingerprint is the SHA-256 of the server's public key, used to pin a
// server that speaks Standard RDP Security.
func Fingerprint(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func leInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(be)
}
