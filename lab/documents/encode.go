package documents

import (
	"fmt"
	"unicode/utf16"
)

// cp1252High maps the bytes 0x80 to 0x9F of Windows-1252 to their runes.
var cp1252High = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88,
	'‰': 0x89, 'Š': 0x8A, '‹': 0x8B, 'Œ': 0x8C, 'Ž': 0x8E, '‘': 0x91, '’': 0x92, '“': 0x93,
	'”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9A, '›': 0x9B,
	'œ': 0x9C, 'ž': 0x9E, 'Ÿ': 0x9F,
}

// cp1252Byte returns the Windows-1252 byte for r.
func cp1252Byte(r rune) (byte, bool) {
	switch {
	case r < 0x80, r >= 0xA0 && r <= 0xFF:
		return byte(r), true
	}
	b, ok := cp1252High[r]
	return b, ok
}

// encodeText converts UTF-8 text to the named encoding: utf8, utf8bom,
// utf16le, utf16be (both with a byte order mark) or cp1252.
func encodeText(s, enc string) ([]byte, error) {
	switch enc {
	case "", "utf8":
		return []byte(s), nil
	case "utf8bom":
		return append([]byte{0xEF, 0xBB, 0xBF}, s...), nil
	case "utf16le", "utf16be":
		u := utf16.Encode([]rune(s))
		out := make([]byte, 0, 2+2*len(u))
		if enc == "utf16le" {
			out = append(out, 0xFF, 0xFE)
			for _, c := range u {
				out = append(out, byte(c), byte(c>>8))
			}
		} else {
			out = append(out, 0xFE, 0xFF)
			for _, c := range u {
				out = append(out, byte(c>>8), byte(c))
			}
		}
		return out, nil
	case "cp1252":
		out := make([]byte, 0, len(s))
		for _, r := range s {
			b, ok := cp1252Byte(r)
			if !ok {
				return nil, fmt.Errorf("character U+%04X is not in Windows-1252", r)
			}
			out = append(out, b)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown encoding %q", enc)
}
