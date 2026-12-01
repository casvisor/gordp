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

package pdu

import (
	"fmt"

	"github.com/casvisor/gordp/core"
)

// Licensing message types (MS-RDPELE 2.2.2).
const (
	LicenseRequest            = 0x01
	PlatformChallenge         = 0x02
	NewLicense                = 0x03
	UpgradeLicense            = 0x04
	newLicenseRequest         = 0x13
	platformChallengeResponse = 0x15
	licenseErrorAlert         = 0xFF
)

// Licensing error codes (MS-RDPELE 2.2.2.4).
const (
	errValidClient     = 0x00000007 // STATUS_VALID_CLIENT: no license needed, proceed
	errNoLicenseServer = 0x00000006
	errNoLicense       = 0x00000005
	errInvalidClient   = 0x00000008
)

// Licensing binary blob types (MS-RDPELE 2.2.1.2).
const (
	blobRandom        = 0x0002
	blobEncryptedData = 0x0009
	blobUserName      = 0x000F
	blobMachineName   = 0x0010
)

const (
	preambleVersion3 = 0x03
	extendedErrors   = 0x80
	keyExchangeRSA   = 0x00000001
	// PlatformID is CLIENT_OS_ID_WINNT_POST_52 | CLIENT_IMAGE_ID_MICROSOFT.
	PlatformID = 0x04010000
)

// LicenseMessage is one licensing PDU from the server.
type LicenseMessage struct {
	Type byte
	// Done is set when the server lets the session proceed: the "valid
	// client" error alert, or a new or upgraded license.
	Done bool
	// ServerRandom and ServerCertificate are from a License Request; the
	// certificate is empty when the server sent it in the GCC data instead.
	ServerRandom      []byte
	ServerCertificate []byte
	// EncryptedChallenge is from a Platform Challenge.
	EncryptedChallenge []byte
}

// ParseLicensing reads a licensing PDU. It returns done=true when the server
// says the session may proceed (the common "valid client" case for admin
// connections).
func ParseLicensing(payload []byte) (done bool, err error) {
	r := core.NewReader(payload)
	if _, err := readSecurityHeader(r); err != nil {
		return false, err
	}
	msg, err := readLicensing(r)
	if err != nil {
		return false, err
	}
	if !msg.Done {
		return false, fmt.Errorf("license: server requires a licensing negotiation (message type 0x%02x)", msg.Type)
	}
	return true, nil
}

// ReadLicensing reads a licensing PDU whose security header was already
// removed.
func ReadLicensing(body []byte) (*LicenseMessage, error) {
	return readLicensing(core.NewReader(body))
}

func readLicensing(r *core.Reader) (*LicenseMessage, error) {
	msgType, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if _, err := r.ReadByte(); err != nil { // flags
		return nil, err
	}
	if _, err := r.ReadUint16LE(); err != nil { // wMsgSize
		return nil, err
	}
	msg := &LicenseMessage{Type: msgType}

	switch msgType {
	case licenseErrorAlert:
		code, err := r.ReadUint32LE()
		if err != nil {
			return nil, err
		}
		if _, err := r.ReadUint32LE(); err != nil { // dwStateTransition
			return nil, err
		}
		if code != errValidClient {
			return nil, fmt.Errorf("license: server error 0x%08x (%s)", code, licenseError(code))
		}
		msg.Done = true
	case NewLicense, UpgradeLicense:
		msg.Done = true
	case LicenseRequest:
		if msg.ServerRandom, err = r.ReadBytes(32); err != nil {
			return nil, err
		}
		if err := r.Skip(4); err != nil { // ProductInfo.dwVersion
			return nil, err
		}
		for i := 0; i < 2; i++ { // pbCompanyName, pbProductId
			n, err := r.ReadUint32LE()
			if err != nil {
				return nil, err
			}
			if err := r.Skip(int(n)); err != nil {
				return nil, err
			}
		}
		if _, err := readBlob(r); err != nil { // KeyExchangeList
			return nil, err
		}
		if msg.ServerCertificate, err = readBlob(r); err != nil {
			return nil, err
		}
	case PlatformChallenge:
		if err := r.Skip(4); err != nil { // ConnectFlags
			return nil, err
		}
		if msg.EncryptedChallenge, err = readBlob(r); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("license: unexpected message type 0x%02x", msgType)
	}
	return msg, nil
}

func readBlob(r *core.Reader) ([]byte, error) {
	if _, err := r.ReadUint16LE(); err != nil { // wBlobType
		return nil, err
	}
	n, err := r.ReadUint16LE()
	if err != nil {
		return nil, err
	}
	return r.ReadBytes(int(n))
}

func writeBlob(w *core.Writer, blobType uint16, data []byte) {
	w.WriteUint16LE(blobType)
	w.WriteUint16LE(uint16(len(data)))
	w.Write(data)
}

func licensingPDU(msgType byte, body []byte) []byte {
	w := core.NewWriter()
	w.PutByte(msgType)
	w.PutByte(preambleVersion3 | extendedErrors)
	w.WriteUint16LE(uint16(4 + len(body)))
	w.Write(body)
	return w.Bytes()
}

// BuildNewLicenseRequest builds the Client New License Request (MS-RDPELE
// 2.2.2.2) carrying the client random and the encrypted premaster secret.
func BuildNewLicenseRequest(clientRandom, encryptedPreMaster []byte, user, machine string) []byte {
	w := core.NewWriter()
	w.WriteUint32LE(keyExchangeRSA)
	w.WriteUint32LE(PlatformID)
	w.Write(clientRandom)
	writeBlob(w, blobRandom, encryptedPreMaster)
	writeBlob(w, blobUserName, append([]byte(user), 0))
	writeBlob(w, blobMachineName, append([]byte(machine), 0))
	return licensingPDU(newLicenseRequest, w.Bytes())
}

// BuildPlatformChallengeResponse builds the Client Platform Challenge
// Response (MS-RDPELE 2.2.2.5) from the already encrypted response data and
// hardware ID and their MAC.
func BuildPlatformChallengeResponse(encryptedResponse, encryptedHWID, mac []byte) []byte {
	w := core.NewWriter()
	writeBlob(w, blobEncryptedData, encryptedResponse)
	writeBlob(w, blobEncryptedData, encryptedHWID)
	w.Write(mac)
	return licensingPDU(platformChallengeResponse, w.Bytes())
}

// PlatformChallengeResponseData wraps the decrypted challenge
// (MS-RDPELE 2.2.2.5.1).
func PlatformChallengeResponseData(challenge []byte) []byte {
	w := core.NewWriter()
	w.WriteUint16LE(0x0100) // wVersion
	w.WriteUint16LE(0xFF00) // wClientType: OTHER_PLATFORM_CHALLENGE_TYPE
	w.WriteUint16LE(0x0003) // wLicenseDetailLevel: LICENSE_DETAIL_DETAIL
	w.WriteUint16LE(uint16(len(challenge)))
	w.Write(challenge)
	return w.Bytes()
}

func licenseError(code uint32) string {
	switch code {
	case errNoLicenseServer:
		return "ERR_NO_LICENSE_SERVER"
	case errNoLicense:
		return "ERR_NO_LICENSE"
	case errInvalidClient:
		return "ERR_INVALID_CLIENT"
	default:
		return "unknown"
	}
}
