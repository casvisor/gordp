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

// Package cliprdr builds and parses the clipboard virtual channel protocol
// (MS-RDPECLIP) carried on the "cliprdr" static virtual channel: the
// capability/monitor handshake, format-list exchange, format-data
// request/response, and the file contents a copied file is streamed with.
package cliprdr

import (
	"unicode/utf16"

	"github.com/casvisor/gordp/core"
)

// CLIPRDR_HEADER message types (MS-RDPECLIP 2.2.1).
const (
	MsgMonitorReady       = 0x0001
	MsgFormatList         = 0x0002
	MsgFormatListResponse = 0x0003
	MsgFormatDataRequest  = 0x0004
	MsgFormatDataResponse = 0x0005
	MsgClipCaps           = 0x0007
	MsgFileContentsReq    = 0x0008
	MsgFileContentsResp   = 0x0009
)

// CLIPRDR_HEADER message flags.
const (
	FlagResponseOK   = 0x0001
	FlagResponseFail = 0x0002
	FlagAsciiNames   = 0x0004
)

// Standard Windows clipboard format IDs.
const (
	CfText        = 1
	CfDib         = 8
	CfUnicodeText = 13
)

// Names of the registered formats for images and copied files.
const (
	FormatPNG          = "PNG"
	FormatFileGroup    = "FileGroupDescriptorW"
	FormatFileContents = "FileContents"
)

// General capability flags (CLIPRDR_GENERAL_CAPABILITY.generalFlags).
const (
	capUseLongFormatNames  = 0x00000002
	CapStreamFileclip      = 0x00000004
	CapFileclipNoFilePaths = 0x00000008
	CapHugeFileSupport     = 0x00000020
)

const (
	capsTypeGeneral = 0x0001
	capsVersion2    = 0x00000002
)

// Message is a parsed CLIPRDR PDU: its type, flags and body (the bytes after
// the 8-byte CLIPRDR_HEADER).
type Message struct {
	Type  uint16
	Flags uint16
	Body  []byte
}

// Parse reads one CLIPRDR PDU from a reassembled channel payload.
func Parse(data []byte) (*Message, error) {
	r := core.NewReader(data)
	msgType, err := r.ReadUint16LE()
	if err != nil {
		return nil, err
	}
	flags, err := r.ReadUint16LE()
	if err != nil {
		return nil, err
	}
	length, err := r.ReadUint32LE()
	if err != nil {
		return nil, err
	}
	body, err := r.ReadBytes(int(length))
	if err != nil {
		// Some servers pad; fall back to whatever remains.
		body = data[8:]
	}
	return &Message{Type: msgType, Flags: flags, Body: body}, nil
}

func build(msgType, flags uint16, body []byte) []byte {
	w := core.NewWriter()
	w.WriteUint16LE(msgType)
	w.WriteUint16LE(flags)
	w.WriteUint32LE(uint32(len(body)))
	w.Write(body)
	return w.Bytes()
}

// BuildCaps builds a Clipboard Capabilities PDU advertising the general
// capability set. When longFormat is set, CB_USE_LONG_FORMAT_NAMES is offered.
func BuildCaps(longFormat bool) []byte {
	var flags uint32
	if longFormat {
		flags = capUseLongFormatNames
	}
	return BuildCapsFlags(flags)
}

// BuildCapsFlags builds a Clipboard Capabilities PDU with the given general
// capability flags.
func BuildCapsFlags(flags uint32) []byte {
	body := core.NewWriter()
	body.WriteUint16LE(1) // cCapabilitiesSets
	body.WriteUint16LE(0) // pad
	// CLIPRDR_CAPS_SET: type, length (12), then the general capability.
	body.WriteUint16LE(capsTypeGeneral)
	body.WriteUint16LE(12)
	body.WriteUint32LE(capsVersion2)
	body.WriteUint32LE(flags)
	return build(MsgClipCaps, 0, body.Bytes())
}

// ServerSupportsLongFormat reads a server Clipboard Capabilities PDU body and
// reports whether it advertised CB_USE_LONG_FORMAT_NAMES.
func ServerSupportsLongFormat(body []byte) bool {
	return ServerCapsFlags(body)&capUseLongFormatNames != 0
}

// ServerCapsFlags returns the general capability flags of a server Clipboard
// Capabilities PDU body.
func ServerCapsFlags(body []byte) uint32 {
	r := core.NewReader(body)
	count, err := r.ReadUint16LE()
	if err != nil {
		return 0
	}
	if _, err := r.ReadUint16LE(); err != nil { // pad
		return 0
	}
	for i := 0; i < int(count); i++ {
		setType, err := r.ReadUint16LE()
		if err != nil {
			return 0
		}
		setLen, err := r.ReadUint16LE()
		if err != nil || setLen < 4 {
			return 0
		}
		setBody, err := r.ReadBytes(int(setLen) - 4)
		if err != nil {
			return 0
		}
		if setType == capsTypeGeneral && len(setBody) >= 8 {
			f, _ := core.NewReader(setBody[4:8]).ReadUint32LE()
			return f
		}
	}
	return 0
}

// Format is one clipboard format: a standard format ID, or a registered one
// that the other end knows by name.
type Format struct {
	ID   uint32
	Name string
}

// BuildFormatList builds a Format List PDU announcing the given standard format
// IDs, with empty names.
func BuildFormatList(formatIDs []uint32, longFormat bool) []byte {
	formats := make([]Format, len(formatIDs))
	for i, id := range formatIDs {
		formats[i] = Format{ID: id}
	}
	return BuildFormats(formats, longFormat)
}

// BuildFormats builds a Format List PDU announcing formats, with long or short
// format names depending on longFormat.
func BuildFormats(formats []Format, longFormat bool) []byte {
	body := core.NewWriter()
	for _, f := range formats {
		body.WriteUint32LE(f.ID)
		name := utf16.Encode([]rune(f.Name))
		if longFormat {
			for _, u := range name {
				body.WriteUint16LE(u)
			}
			body.WriteUint16LE(0)
		} else {
			// 32-byte fixed name field: as many UTF-16 units as fit, null padded.
			field := make([]byte, 32)
			for i := 0; i < len(name) && i < 15; i++ {
				field[2*i] = byte(name[i])
				field[2*i+1] = byte(name[i] >> 8)
			}
			body.Write(field)
		}
	}
	return build(MsgFormatList, 0, body.Bytes())
}

// ParseFormatList returns the format IDs in a Format List PDU body.
func ParseFormatList(body []byte, longFormat bool) []uint32 {
	var ids []uint32
	for _, f := range ParseFormats(body, longFormat, false) {
		ids = append(ids, f.ID)
	}
	return ids
}

// ParseFormats returns the formats in a Format List PDU body. asciiNames is
// the CB_ASCII_NAMES header flag, which only applies to short format names.
func ParseFormats(body []byte, longFormat bool, asciiNames bool) []Format {
	var formats []Format
	r := core.NewReader(body)
	if longFormat {
		for r.Remaining() >= 4 {
			id, err := r.ReadUint32LE()
			if err != nil {
				break
			}
			var name []uint16
			for {
				u, err := r.ReadUint16LE()
				if err != nil || u == 0 {
					break
				}
				name = append(name, u)
			}
			formats = append(formats, Format{ID: id, Name: string(utf16.Decode(name))})
		}
	} else {
		for r.Remaining() >= 36 {
			id, err := r.ReadUint32LE()
			if err != nil {
				break
			}
			field, err := r.ReadBytes(32)
			if err != nil {
				break
			}
			formats = append(formats, Format{ID: id, Name: shortFormatName(field, asciiNames)})
		}
	}
	return formats
}

func shortFormatName(field []byte, ascii bool) string {
	if ascii {
		for i, b := range field {
			if b == 0 {
				return string(field[:i])
			}
		}
		return string(field)
	}
	return DecodeText(field)
}

// BuildFormatListResponse builds a Format List Response PDU.
func BuildFormatListResponse(ok bool) []byte {
	flags := uint16(FlagResponseFail)
	if ok {
		flags = FlagResponseOK
	}
	return build(MsgFormatListResponse, flags, nil)
}

// BuildFormatDataRequest builds a Format Data Request PDU for one format ID.
func BuildFormatDataRequest(formatID uint32) []byte {
	body := core.NewWriter()
	body.WriteUint32LE(formatID)
	return build(MsgFormatDataRequest, 0, body.Bytes())
}

// ParseFormatDataRequest returns the requested format ID.
func ParseFormatDataRequest(body []byte) (uint32, error) {
	return core.NewReader(body).ReadUint32LE()
}

// BuildFormatDataResponse builds a Format Data Response PDU carrying data.
func BuildFormatDataResponse(ok bool, data []byte) []byte {
	flags := uint16(FlagResponseFail)
	if ok {
		flags = FlagResponseOK
	}
	return build(MsgFormatDataResponse, flags, data)
}

// EncodeText encodes s as a CF_UNICODETEXT payload: UTF-16LE with a trailing
// null unit, the form Windows expects in a Format Data Response.
func EncodeText(s string) []byte {
	units := utf16.Encode([]rune(s))
	w := core.NewWriter()
	for _, u := range units {
		w.WriteUint16LE(u)
	}
	w.WriteUint16LE(0) // null terminator
	return w.Bytes()
}

// DecodeText decodes a CF_UNICODETEXT payload (UTF-16LE, possibly null
// terminated) into a Go string.
func DecodeText(data []byte) string {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		u := uint16(data[i]) | uint16(data[i+1])<<8
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}
