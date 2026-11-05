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
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math/bits"
)

// BITMAPINFOHEADER biCompression values.
const (
	biRGB            = 0
	biBitfields      = 3
	biAlphaBitfields = 6
)

// maxDIBPixels keeps a malformed header from allocating gigabytes.
const maxDIBPixels = 16384 * 16384

// DecodeDIB decodes CF_DIB data: a BITMAPINFOHEADER (or a V4 / V5 header),
// the color masks or palette, then the pixels. It handles the uncompressed
// 1, 4, 8, 16, 24 and 32 bits per pixel layouts Windows puts on the clipboard.
func DecodeDIB(data []byte) (image.Image, error) {
	if len(data) < 40 {
		return nil, errors.New("cliprdr: short DIB header")
	}
	headerSize := int(binary.LittleEndian.Uint32(data))
	if headerSize < 40 || headerSize > len(data) {
		return nil, fmt.Errorf("cliprdr: unsupported DIB header size %d", headerSize)
	}
	width := int(int32(binary.LittleEndian.Uint32(data[4:])))
	height := int(int32(binary.LittleEndian.Uint32(data[8:])))
	bpp := int(binary.LittleEndian.Uint16(data[14:]))
	compression := binary.LittleEndian.Uint32(data[16:])
	colorsUsed := int(binary.LittleEndian.Uint32(data[32:]))

	topDown := height < 0
	if topDown {
		height = -height
	}
	if width <= 0 || height <= 0 || width*height > maxDIBPixels {
		return nil, fmt.Errorf("cliprdr: bad DIB size %dx%d", width, height)
	}

	offset := headerSize
	var masks [4]uint32
	hasAlpha := false
	switch compression {
	case biRGB:
		switch bpp {
		case 16:
			masks = [4]uint32{0x7c00, 0x03e0, 0x001f, 0}
		case 24, 32:
			masks = [4]uint32{0xff0000, 0x00ff00, 0x0000ff, 0}
		}
	case biBitfields, biAlphaBitfields:
		if bpp != 16 && bpp != 32 {
			return nil, fmt.Errorf("cliprdr: bit fields with %d bits per pixel", bpp)
		}
		n := 3
		if compression == biAlphaBitfields {
			n = 4
		}
		var src []byte
		if headerSize >= 40+4*n {
			src = data[40:] // V4 / V5 headers carry the masks
		} else {
			if len(data) < offset+4*n {
				return nil, errors.New("cliprdr: short DIB masks")
			}
			src = data[offset:]
			offset += 4 * n
		}
		for i := 0; i < n; i++ {
			masks[i] = binary.LittleEndian.Uint32(src[4*i:])
		}
		if headerSize >= 56 && n == 3 {
			masks[3] = binary.LittleEndian.Uint32(data[52:])
		}
		hasAlpha = masks[3] != 0
	default:
		return nil, fmt.Errorf("cliprdr: unsupported DIB compression %d", compression)
	}

	var palette []color.RGBA
	if bpp <= 8 {
		if bpp != 1 && bpp != 4 && bpp != 8 {
			return nil, fmt.Errorf("cliprdr: unsupported %d bits per pixel", bpp)
		}
		if colorsUsed == 0 || colorsUsed > 1<<bpp {
			colorsUsed = 1 << bpp
		}
		if len(data) < offset+4*colorsUsed {
			return nil, errors.New("cliprdr: short DIB palette")
		}
		for i := 0; i < colorsUsed; i++ {
			p := data[offset+4*i:]
			palette = append(palette, color.RGBA{R: p[2], G: p[1], B: p[0], A: 0xff})
		}
		offset += 4 * colorsUsed
	} else if bpp != 16 && bpp != 24 && bpp != 32 {
		return nil, fmt.Errorf("cliprdr: unsupported %d bits per pixel", bpp)
	} else if compression == biRGB && colorsUsed > 0 && colorsUsed <= 256 {
		offset += 4 * colorsUsed // a palette for displays with few colors
	}

	stride := (width*bpp + 31) / 32 * 4
	if len(data) < offset+stride*height {
		return nil, errors.New("cliprdr: short DIB pixels")
	}
	pixels := data[offset:]

	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	anyAlpha := false
	for y := 0; y < height; y++ {
		row := pixels[y*stride:]
		dy := height - 1 - y
		if topDown {
			dy = y
		}
		out := img.Pix[dy*img.Stride:]
		for x := 0; x < width; x++ {
			var c color.RGBA
			switch bpp {
			case 1, 4, 8:
				bit := x * bpp
				index := int(row[bit/8]>>(8-bpp-bit%8)) & (1<<bpp - 1)
				if index < len(palette) {
					c = palette[index]
				}
			case 24:
				c = color.RGBA{R: row[3*x+2], G: row[3*x+1], B: row[3*x], A: 0xff}
			default:
				var v uint32
				if bpp == 16 {
					v = uint32(binary.LittleEndian.Uint16(row[2*x:]))
				} else {
					v = binary.LittleEndian.Uint32(row[4*x:])
				}
				c = color.RGBA{R: maskedValue(v, masks[0]), G: maskedValue(v, masks[1]), B: maskedValue(v, masks[2]), A: 0xff}
				if hasAlpha {
					c.A = maskedValue(v, masks[3])
				} else if bpp == 32 {
					// 32-bit BI_RGB leaves the fourth byte undefined; some
					// applications fill it with alpha.
					c.A = row[4*x+3]
				}
			}
			if c.A != 0 {
				anyAlpha = true
			}
			o := out[4*x:]
			o[0], o[1], o[2], o[3] = c.R, c.G, c.B, c.A
		}
	}
	// An all-zero fourth byte means the image has no alpha at all.
	if !anyAlpha {
		for i := 3; i < len(img.Pix); i += 4 {
			img.Pix[i] = 0xff
		}
	}
	return img, nil
}

// maskedValue scales the bits of v under mask to 0-255.
func maskedValue(v uint32, mask uint32) uint8 {
	if mask == 0 {
		return 0
	}
	shift := bits.TrailingZeros32(mask)
	width := bits.OnesCount32(mask)
	x := (v & mask) >> shift
	if width >= 8 {
		return uint8(x >> (width - 8))
	}
	maxValue := uint32(1)<<width - 1
	return uint8(x * 255 / maxValue)
}

// EncodeDIB encodes img as CF_DIB data: a 32 bits per pixel bottom-up bitmap
// with a BITMAPINFOHEADER. Transparent pixels are blended onto white, since
// most applications ignore the fourth byte of a CF_DIB.
func EncodeDIB(img image.Image) []byte {
	b := img.Bounds()
	width, height := b.Dx(), b.Dy()
	data := make([]byte, 40+width*height*4)
	binary.LittleEndian.PutUint32(data, 40)
	binary.LittleEndian.PutUint32(data[4:], uint32(width))
	binary.LittleEndian.PutUint32(data[8:], uint32(height))
	binary.LittleEndian.PutUint16(data[12:], 1)
	binary.LittleEndian.PutUint16(data[14:], 32)
	binary.LittleEndian.PutUint32(data[20:], uint32(width*height*4))
	pixels := data[40:]
	if rgba, ok := img.(*image.RGBA); ok {
		// Premultiplied: blending onto white adds the white let through.
		for y := 0; y < height; y++ {
			row := pixels[(height-1-y)*width*4:]
			src := rgba.Pix[rgba.PixOffset(b.Min.X, b.Min.Y+y):]
			for x := 0; x < width; x++ {
				s := src[4*x:]
				white := 255 - s[3]
				p := row[4*x:]
				p[0], p[1], p[2], p[3] = s[2]+white, s[1]+white, s[0]+white, 0xff
			}
		}
		return data
	}
	nrgba, ok := img.(*image.NRGBA)
	if !ok {
		nrgba = image.NewNRGBA(image.Rect(0, 0, width, height))
		draw.Draw(nrgba, nrgba.Rect, img, b.Min, draw.Src)
		b = nrgba.Rect
	}
	for y := 0; y < height; y++ {
		row := pixels[(height-1-y)*width*4:]
		src := nrgba.Pix[nrgba.PixOffset(b.Min.X, b.Min.Y+y):]
		for x := 0; x < width; x++ {
			s := src[4*x:]
			a := uint32(s[3])
			p := row[4*x:]
			for i := 0; i < 3; i++ {
				p[2-i] = byte((uint32(s[i])*a + 255*(255-a)) / 255)
			}
			p[3] = 0xff
		}
	}
	return data
}
