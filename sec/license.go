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
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
)

// LicenseKeys derives the licensing MAC salt key and RC4 key from the
// randoms and the premaster secret (MS-RDPELE 5.1.3).
func LicenseKeys(clientRandom, serverRandom, preMaster []byte) (macSalt, key []byte) {
	var master []byte
	for _, in := range []string{"A", "BB", "CCC"} {
		master = append(master, saltedHash(preMaster, []byte(in), clientRandom, serverRandom)...)
	}
	var blob []byte
	for _, in := range []string{"A", "BB", "CCC"} {
		blob = append(blob, saltedHash(master, []byte(in), serverRandom, clientRandom)...)
	}
	return blob[:16], finalHash(blob[16:32], clientRandom, serverRandom)
}

// LicenseMAC is the 16-byte MAC of licensing data (MS-RDPELE 5.1.6).
func LicenseMAC(macSalt, data []byte) []byte {
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(data)))
	sh := sha1.New()
	sh.Write(macSalt)
	sh.Write(pad1)
	sh.Write(n[:])
	sh.Write(data)
	m := md5.New()
	m.Write(macSalt)
	m.Write(pad2)
	m.Write(sh.Sum(nil))
	return m.Sum(nil)
}

// RC4 encrypts or decrypts data with a fresh RC4 stream, as each licensing
// blob is.
func RC4(key, data []byte) []byte {
	out := make([]byte, len(data))
	c, err := rc4.NewCipher(key)
	if err != nil {
		return out
	}
	c.XORKeyStream(out, data)
	return out
}
