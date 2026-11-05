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

package cliprdr

import (
	"encoding/binary"
	"errors"
	"time"
	"unicode/utf16"
)

// FILEDESCRIPTORW flags and attributes (MS-RDPECLIP 2.2.5.2.3.1).
const (
	fdAttributes     = 0x00000004
	fdWritesTime     = 0x00000020
	fdFileSize       = 0x00000040
	fdShowProgressUI = 0x00004000

	fileAttributeDirectory = 0x00000010
	fileAttributeNormal    = 0x00000080
)

// FileContentsRequest dwFlags.
const (
	FileContentsSize  = 0x00000001
	FileContentsRange = 0x00000002
)

const fileDescriptorLength = 592

// FileDescriptor is one entry of a FileGroupDescriptorW: a file or directory of
// the copied selection. Name is its path relative to the selection, with
// backslashes. Size is -1 when the descriptor does not carry it.
type FileDescriptor struct {
	Name      string
	Size      int64
	Dir       bool
	WriteTime time.Time
}

// windows FILETIME epoch, 1601-01-01, in Unix seconds
const filetimeEpoch = -11644473600

// ParseFileGroupDescriptor parses CLIPRDR_FILELIST, the FileGroupDescriptorW
// data a remote host offers for files it copied.
func ParseFileGroupDescriptor(data []byte) ([]FileDescriptor, error) {
	if len(data) < 4 {
		return nil, errors.New("cliprdr: short file list")
	}
	count := int(binary.LittleEndian.Uint32(data))
	data = data[4:]
	if count > len(data)/fileDescriptorLength {
		return nil, errors.New("cliprdr: truncated file list")
	}
	files := make([]FileDescriptor, 0, count)
	for i := 0; i < count; i++ {
		d := data[i*fileDescriptorLength : (i+1)*fileDescriptorLength]
		flags := binary.LittleEndian.Uint32(d)
		attributes := binary.LittleEndian.Uint32(d[36:])
		file := FileDescriptor{
			Name: DecodeText(d[72:]),
			Size: -1,
			Dir:  flags&fdAttributes != 0 && attributes&fileAttributeDirectory != 0,
		}
		if flags&fdFileSize != 0 {
			file.Size = int64(binary.LittleEndian.Uint32(d[64:]))<<32 | int64(binary.LittleEndian.Uint32(d[68:]))
		}
		if flags&fdWritesTime != 0 {
			if ft := int64(binary.LittleEndian.Uint64(d[56:])); ft > 0 {
				file.WriteTime = time.Unix(filetimeEpoch+ft/1e7, ft%1e7*100)
			}
		}
		if file.Name != "" {
			files = append(files, file)
		}
	}
	return files, nil
}

// BuildFileGroupDescriptor builds CLIPRDR_FILELIST for files offered to the
// remote host. A directory must come before the files inside it.
func BuildFileGroupDescriptor(files []FileDescriptor) []byte {
	data := make([]byte, 4+len(files)*fileDescriptorLength)
	binary.LittleEndian.PutUint32(data, uint32(len(files)))
	for i, file := range files {
		d := data[4+i*fileDescriptorLength:]
		flags := uint32(fdAttributes | fdFileSize | fdShowProgressUI)
		attributes := uint32(fileAttributeNormal)
		if file.Dir {
			attributes = fileAttributeDirectory
		}
		if !file.WriteTime.IsZero() {
			flags |= fdWritesTime
			ft := (file.WriteTime.Unix()-filetimeEpoch)*1e7 + int64(file.WriteTime.Nanosecond()/100)
			binary.LittleEndian.PutUint64(d[56:], uint64(ft))
		}
		binary.LittleEndian.PutUint32(d, flags)
		binary.LittleEndian.PutUint32(d[36:], attributes)
		size := file.Size
		if file.Dir || size < 0 {
			size = 0
		}
		binary.LittleEndian.PutUint32(d[64:], uint32(size>>32))
		binary.LittleEndian.PutUint32(d[68:], uint32(size))
		name := utf16.Encode([]rune(file.Name))
		for j := 0; j < len(name) && j < 259; j++ {
			binary.LittleEndian.PutUint16(d[72+2*j:], name[j])
		}
	}
	return data
}

// FileContentsRequest asks for the size, or a range of the bytes, of one file
// of a file list.
type FileContentsRequest struct {
	StreamID uint32
	Index    int
	Flags    uint32
	Position int64
	Size     uint32
}

// BuildFileContentsRequest builds a File Contents Request PDU.
func BuildFileContentsRequest(req FileContentsRequest) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint32(body, req.StreamID)
	binary.LittleEndian.PutUint32(body[4:], uint32(int32(req.Index)))
	binary.LittleEndian.PutUint32(body[8:], req.Flags)
	binary.LittleEndian.PutUint64(body[12:], uint64(req.Position))
	binary.LittleEndian.PutUint32(body[20:], req.Size)
	return build(MsgFileContentsReq, 0, body)
}

// ParseFileContentsRequest parses a File Contents Request PDU body.
func ParseFileContentsRequest(body []byte) (FileContentsRequest, error) {
	if len(body) < 24 {
		return FileContentsRequest{}, errors.New("cliprdr: short file contents request")
	}
	return FileContentsRequest{
		StreamID: binary.LittleEndian.Uint32(body),
		Index:    int(int32(binary.LittleEndian.Uint32(body[4:]))),
		Flags:    binary.LittleEndian.Uint32(body[8:]),
		Position: int64(binary.LittleEndian.Uint64(body[12:])),
		Size:     binary.LittleEndian.Uint32(body[20:]),
	}, nil
}

// BuildFileContentsResponse builds a File Contents Response PDU. For a size
// request data is the size as 8 bytes, for a range request the bytes read.
func BuildFileContentsResponse(ok bool, streamID uint32, data []byte) []byte {
	flags := uint16(FlagResponseFail)
	if ok {
		flags = FlagResponseOK
	}
	body := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(body, streamID)
	copy(body[4:], data)
	return build(MsgFileContentsResp, flags, body)
}

// ParseFileContentsResponse returns the stream ID and data of a File Contents
// Response PDU body.
func ParseFileContentsResponse(body []byte) (uint32, []byte, error) {
	if len(body) < 4 {
		return 0, nil, errors.New("cliprdr: short file contents response")
	}
	return binary.LittleEndian.Uint32(body), body[4:], nil
}
