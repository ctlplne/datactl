package parse

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/xml"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Images and audio carry text in two ways: pixels and sound that need a
// recogniser, and metadata that this file reads. Metadata fields such as
// author, GPS position and comments are personal data, so they are emitted as
// KindMetadata segments and never as Result.Properties.

type mediaInfo struct {
	width, height int
	duration      float64
	estimated     bool
	fields        [][2]string
}

func (m *mediaInfo) add(field, value string) {
	value = strings.TrimSpace(strings.Trim(value, "\x00"))
	if value != "" && len(m.fields) < 256 {
		m.fields = append(m.fields, [2]string{field, value})
	}
}

func (r *run) applyMedia(m *mediaInfo) error {
	if m.width > 0 && m.height > 0 {
		r.prop("width", strconv.Itoa(m.width))
		r.prop("height", strconv.Itoa(m.height))
	}
	if m.duration > 0 {
		r.prop("duration_seconds", strconv.FormatFloat(math.Round(m.duration*10)/10, 'f', 1, 64))
		if m.estimated {
			r.prop("duration_estimated", "true")
		}
	}
	for _, f := range m.fields {
		if err := r.meta("metadata", f[0], f[1]); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) parseImage(br *bufio.Reader, media string) error {
	data := r.loadBytes(br, "image")
	if r.status != "" || len(data) == 0 {
		return nil
	}
	m := &mediaInfo{}
	func() {
		defer func() { _ = recover() }() // metadata is best effort and never fatal
		switch media {
		case "image/png":
			pngInfo(r, data, m)
		case "image/jpeg":
			jpegInfo(r, data, m)
		case "image/gif":
			gifInfo(data, m)
		case "image/webp":
			webpInfo(r, data, m)
		case "image/tiff":
			exifFields(data, m, true)
		case "image/bmp":
			if len(data) >= 26 {
				m.width = int(binary.LittleEndian.Uint32(data[18:]))
				m.height = int(int32(binary.LittleEndian.Uint32(data[22:])))
				if m.height < 0 {
					m.height = -m.height
				}
			}
		}
	}()
	if m.width < 0 || m.height < 0 || m.width > 1<<20 || m.height > 1<<20 {
		m.width, m.height = 0, 0
	}
	if err := r.applyMedia(m); err != nil {
		return err
	}
	if r.opts.OCR == nil {
		r.fail(StatusUnsupported, "ocr_unavailable", "", "no OCR is configured; the image text was not read")
		return nil
	}
	text, err := r.opts.OCR.Recognize(r.ctx, media, data)
	if err != nil {
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		r.degrade("ocr_failed", "image", "the recogniser reported an error")
		return nil
	}
	return r.emit(Segment{Kind: KindOCR, Text: text, Loc: Location{Part: "image"}})
}

func (r *run) parseAudio(br *bufio.Reader, media string) error {
	data := r.loadBytes(br, "media")
	if r.status != "" || len(data) == 0 {
		return nil
	}
	m := &mediaInfo{}
	func() {
		defer func() { _ = recover() }()
		switch {
		case media == "audio/wav":
			wavInfo(data, m)
		case media == "audio/mpeg":
			mp3Info(data, m)
		case media == "audio/flac":
			flacInfo(data, m)
		case media == "audio/ogg":
			oggInfo(data, m)
		case strings.HasSuffix(media, "/mp4"):
			mp4Info(data, m)
		}
	}()
	if err := r.applyMedia(m); err != nil {
		return err
	}
	if r.opts.Transcribe == nil {
		r.fail(StatusUnsupported, "transcription_unavailable", "", "no transcription is configured; the audio was not read")
		return nil
	}
	text, err := r.opts.Transcribe.Recognize(r.ctx, media, data)
	if err != nil {
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		r.degrade("transcription_failed", "audio", "the recogniser reported an error")
		return nil
	}
	return r.emit(Segment{Kind: KindTranscript, Text: text, Loc: Location{Part: "audio"}})
}

// --- images ---------------------------------------------------------------------------

func latin1(b []byte) string {
	rs := make([]rune, len(b))
	for i, c := range b {
		rs[i] = rune(c)
	}
	return string(rs)
}

func pngInfo(r *run, b []byte, m *mediaInfo) {
	pos := 8
	for n := 0; n < 10000 && pos+12 <= len(b); n++ {
		l := int(binary.BigEndian.Uint32(b[pos:]))
		typ := string(b[pos+4 : pos+8])
		if l < 0 || pos+8+l > len(b) {
			return
		}
		body := b[pos+8 : pos+8+l]
		switch typ {
		case "IHDR":
			if len(body) >= 8 {
				m.width = int(binary.BigEndian.Uint32(body))
				m.height = int(binary.BigEndian.Uint32(body[4:]))
			}
		case "tEXt":
			if i := bytes.IndexByte(body, 0); i > 0 {
				m.add(normalizeKey(latin1(body[:i])), latin1(body[i+1:]))
			}
		case "zTXt":
			if i := bytes.IndexByte(body, 0); i > 0 && i+2 < len(body) {
				if zr, err := zlib.NewReader(bytes.NewReader(body[i+2:])); err == nil {
					t, _ := io.ReadAll(io.LimitReader(zr, 64<<10))
					m.add(normalizeKey(latin1(body[:i])), latin1(t))
				}
			}
		case "iTXt":
			if i := bytes.IndexByte(body, 0); i > 0 && i+3 < len(body) {
				compressed := body[i+1] == 1
				rest := body[i+3:]
				for k := 0; k < 2; k++ { // language tag and translated keyword
					j := bytes.IndexByte(rest, 0)
					if j < 0 {
						rest = nil
						break
					}
					rest = rest[j+1:]
				}
				if compressed {
					if zr, err := zlib.NewReader(bytes.NewReader(rest)); err == nil {
						rest, _ = io.ReadAll(io.LimitReader(zr, 64<<10))
					}
				}
				key := string(body[:i])
				if strings.HasPrefix(key, "XML:com.adobe.xmp") {
					xmpFields(r, rest, m)
				} else {
					m.add(normalizeKey(key), string(rest))
				}
			}
		case "eXIf":
			exifFields(body, m, false)
		case "IDAT", "IEND":
			if typ == "IEND" {
				return
			}
		}
		pos += 12 + l
	}
}

// xmpFields reads the simple text properties of an XMP packet.
func xmpFields(_ *run, b []byte, m *mediaInfo) {
	dec := newXMLDecoder(bytes.NewReader(b))
	var stack []string
	for n := 0; n < 20000; n++ {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			v := strings.TrimSpace(string(t))
			if v == "" || len(stack) < 3 {
				continue
			}
			f := stack[len(stack)-1]
			for i := len(stack) - 1; i >= 0; i-- {
				if !vtTypes[stack[i]] && stack[i] != "li" && stack[i] != "Seq" && stack[i] != "Bag" && stack[i] != "Alt" {
					f = stack[i]
					break
				}
			}
			m.add("xmp_"+normalizeKey(f), v)
		}
	}
}

func jpegInfo(r *run, b []byte, m *mediaInfo) {
	pos := 2
	for n := 0; n < 2000 && pos+4 <= len(b); n++ {
		if b[pos] != 0xFF {
			pos++
			continue
		}
		mk := b[pos+1]
		if mk == 0xFF {
			pos++
			continue
		}
		if mk == 0xD8 || (mk >= 0xD0 && mk <= 0xD7) || mk == 0x01 {
			pos += 2
			continue
		}
		if mk == 0xDA || mk == 0xD9 {
			return
		}
		l := int(binary.BigEndian.Uint16(b[pos+2:]))
		if l < 2 || pos+2+l > len(b) {
			return
		}
		body := b[pos+4 : pos+2+l]
		switch {
		case mk >= 0xC0 && mk <= 0xCF && mk != 0xC4 && mk != 0xC8 && mk != 0xCC:
			if len(body) >= 5 {
				m.height = int(binary.BigEndian.Uint16(body[1:]))
				m.width = int(binary.BigEndian.Uint16(body[3:]))
			}
		case mk == 0xE1 && bytes.HasPrefix(body, []byte("Exif\x00\x00")):
			exifFields(body[6:], m, false)
		case mk == 0xE1 && bytes.HasPrefix(body, []byte("http://ns.adobe.com/xap/1.0/\x00")):
			xmpFields(r, body[29:], m)
		case mk == 0xFE:
			m.add("comment", string(body))
		}
		pos += 2 + l
	}
}

func gifInfo(b []byte, m *mediaInfo) {
	if len(b) < 13 {
		return
	}
	m.width = int(binary.LittleEndian.Uint16(b[6:]))
	m.height = int(binary.LittleEndian.Uint16(b[8:]))
	pos := 13
	if b[10]&0x80 != 0 {
		pos += 3 * (1 << ((b[10] & 7) + 1))
	}
	skipSub := func() {
		for pos < len(b) && b[pos] != 0 {
			pos += int(b[pos]) + 1
		}
		pos++
	}
	for n := 0; n < 100000 && pos < len(b); n++ {
		switch b[pos] {
		case 0x21:
			if pos+2 >= len(b) {
				return
			}
			label := b[pos+1]
			pos += 2
			if label == 0xFE {
				var cm []byte
				for pos < len(b) && b[pos] != 0 {
					l := int(b[pos])
					cm = append(cm, b[pos+1:min(pos+1+l, len(b))]...)
					pos += l + 1
				}
				pos++
				m.add("comment", string(cm))
			} else {
				skipSub()
			}
		case 0x2C:
			if pos+10 >= len(b) {
				return
			}
			f := b[pos+9]
			pos += 10
			if f&0x80 != 0 {
				pos += 3 * (1 << ((f & 7) + 1))
			}
			pos++ // LZW minimum code size
			skipSub()
		default:
			return
		}
	}
}

func webpInfo(r *run, b []byte, m *mediaInfo) {
	pos := 12
	for n := 0; n < 1000 && pos+8 <= len(b); n++ {
		typ := string(b[pos : pos+4])
		l := int(binary.LittleEndian.Uint32(b[pos+4:]))
		if l < 0 || pos+8+l > len(b) {
			l = len(b) - pos - 8
		}
		body := b[pos+8 : pos+8+l]
		switch typ {
		case "VP8 ":
			if len(body) >= 10 {
				m.width = int(binary.LittleEndian.Uint16(body[6:]) & 0x3FFF)
				m.height = int(binary.LittleEndian.Uint16(body[8:]) & 0x3FFF)
			}
		case "VP8L":
			if len(body) >= 5 {
				v := binary.LittleEndian.Uint32(body[1:])
				m.width = int(v&0x3FFF) + 1
				m.height = int((v>>14)&0x3FFF) + 1
			}
		case "VP8X":
			if len(body) >= 10 {
				m.width = int(uint32(body[4])|uint32(body[5])<<8|uint32(body[6])<<16) + 1
				m.height = int(uint32(body[7])|uint32(body[8])<<8|uint32(body[9])<<16) + 1
			}
		case "EXIF":
			exifFields(bytes.TrimPrefix(body, []byte("Exif\x00\x00")), m, false)
		case "XMP ":
			xmpFields(r, body, m)
		}
		pos += 8 + l + l%2
	}
}

// exifFields reads text metadata from a TIFF structure; data that is not
// TIFF is ignored.
func exifFields(b []byte, m *mediaInfo, dimensions bool) {
	if len(b) < 8 {
		return
	}
	var bo binary.ByteOrder
	switch string(b[:4]) {
	case "II*\x00":
		bo = binary.LittleEndian
	case "MM\x00*":
		bo = binary.BigEndian
	default:
		return
	}
	seen := map[uint32]bool{}
	var walk func(off uint32, kind string, depth int)
	walk = func(off uint32, kind string, depth int) {
		if depth > 3 || seen[off] || int(off)+2 > len(b) {
			return
		}
		seen[off] = true
		n := int(bo.Uint16(b[off:]))
		if n > 512 {
			n = 512
		}
		for i := 0; i < n; i++ {
			e := int(off) + 2 + 12*i
			if e+12 > len(b) {
				return
			}
			tag := bo.Uint16(b[e:])
			typ := bo.Uint16(b[e+2:])
			cnt := bo.Uint32(b[e+4:])
			size := uint64(cnt) * uint64(typeSize(typ))
			if size > 64<<10 {
				continue
			}
			var val []byte
			if size <= 4 {
				val = b[e+8 : e+8+int(size)]
			} else {
				vo := uint64(bo.Uint32(b[e+8:]))
				if vo+size > uint64(len(b)) {
					continue
				}
				val = b[vo : vo+size]
			}
			switch kind {
			case "ifd0":
				switch tag {
				case 0x0100:
					if dimensions {
						m.width = int(uintOf(bo, val, typ))
					}
				case 0x0101:
					if dimensions {
						m.height = int(uintOf(bo, val, typ))
					}
				case 0x010E:
					m.add("image_description", asciiOf(val))
				case 0x010F:
					m.add("make", asciiOf(val))
				case 0x0110:
					m.add("model", asciiOf(val))
				case 0x0131:
					m.add("software", asciiOf(val))
				case 0x0132:
					m.add("date_time", asciiOf(val))
				case 0x013B:
					m.add("artist", asciiOf(val))
				case 0x8298:
					m.add("copyright", asciiOf(val))
				case 0x9C9B:
					m.add("xp_title", utf16le(val))
				case 0x9C9C:
					m.add("xp_comment", utf16le(val))
				case 0x9C9D:
					m.add("xp_author", utf16le(val))
				case 0x9C9E:
					m.add("xp_keywords", utf16le(val))
				case 0x9C9F:
					m.add("xp_subject", utf16le(val))
				case 0x8769:
					walk(uint32(uintOf(bo, val, typ)), "exif", depth+1)
				case 0x8825:
					walk(uint32(uintOf(bo, val, typ)), "gps", depth+1)
				}
			case "exif":
				switch tag {
				case 0x9003:
					m.add("date_time_original", asciiOf(val))
				case 0x9286:
					if len(val) > 8 {
						if bytes.HasPrefix(val, []byte("UNICODE")) {
							m.add("user_comment", utf16le(val[8:]))
						} else {
							m.add("user_comment", asciiOf(val[8:]))
						}
					}
				case 0xA430:
					m.add("camera_owner_name", asciiOf(val))
				case 0xA431:
					m.add("body_serial_number", asciiOf(val))
				case 0xA435:
					m.add("lens_serial_number", asciiOf(val))
				case 0xA420:
					m.add("image_unique_id", asciiOf(val))
				}
			case "gps":
				gpsTag(bo, tag, typ, val, m)
			}
		}
	}
	walk(bo.Uint32(b[4:]), "ifd0", 0)
	gpsFinish(m)
}

func typeSize(t uint16) int {
	switch t {
	case 1, 2, 6, 7:
		return 1
	case 3, 8:
		return 2
	case 4, 9, 11:
		return 4
	case 5, 10, 12:
		return 8
	}
	return 1
}

func uintOf(bo binary.ByteOrder, b []byte, typ uint16) uint64 {
	switch {
	case typ == 3 && len(b) >= 2:
		return uint64(bo.Uint16(b))
	case typ == 4 && len(b) >= 4:
		return uint64(bo.Uint32(b))
	case len(b) >= 1:
		return uint64(b[0])
	}
	return 0
}

func asciiOf(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "�")
}

func utf16le(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

func rationals(bo binary.ByteOrder, b []byte) []float64 {
	var out []float64
	for i := 0; i+8 <= len(b) && len(out) < 8; i += 8 {
		n, d := bo.Uint32(b[i:]), bo.Uint32(b[i+4:])
		if d == 0 {
			out = append(out, 0)
		} else {
			out = append(out, float64(n)/float64(d))
		}
	}
	return out
}

// GPS values arrive in several tags; they are combined into decimal degrees
// in gpsFinish through the mediaInfo field list.
func gpsTag(bo binary.ByteOrder, tag, typ uint16, val []byte, m *mediaInfo) {
	switch tag {
	case 1, 3, 5:
		m.add("\x00gps_"+strconv.Itoa(int(tag)), asciiOf(val))
	case 2, 4:
		v := rationals(bo, val)
		if len(v) >= 3 {
			m.add("\x00gps_"+strconv.Itoa(int(tag)), strconv.FormatFloat(v[0]+v[1]/60+v[2]/3600, 'f', 6, 64))
		}
	case 6:
		if v := rationals(bo, val); len(v) >= 1 {
			m.add("\x00gps_6", strconv.FormatFloat(v[0], 'f', 1, 64))
		}
	case 0x1D:
		m.add("gps_date_stamp", asciiOf(val))
	}
	_ = typ
}

func gpsFinish(m *mediaInfo) {
	get := map[string]string{}
	keep := m.fields[:0]
	for _, f := range m.fields {
		if strings.HasPrefix(f[0], "\x00gps_") {
			get[f[0][5:]] = f[1]
			continue
		}
		keep = append(keep, f)
	}
	m.fields = keep
	if lat, ok := get["2"]; ok {
		if get["1"] == "S" {
			lat = "-" + lat
		}
		m.add("gps_latitude", lat)
	}
	if lon, ok := get["4"]; ok {
		if get["3"] == "W" {
			lon = "-" + lon
		}
		m.add("gps_longitude", lon)
	}
	if alt, ok := get["6"]; ok {
		if get["5"] == "\x01" {
			alt = "-" + alt
		}
		m.add("gps_altitude", alt)
	}
}

// --- audio ------------------------------------------------------------------------------

func wavInfo(b []byte, m *mediaInfo) {
	var byteRate uint32
	pos := 12
	for n := 0; n < 1000 && pos+8 <= len(b); n++ {
		id := string(b[pos : pos+4])
		l := int(binary.LittleEndian.Uint32(b[pos+4:]))
		body := b[pos+8 : min(pos+8+max(l, 0), len(b))]
		switch id {
		case "fmt ":
			if len(body) >= 12 {
				byteRate = binary.LittleEndian.Uint32(body[8:])
			}
		case "data":
			size := len(b) - pos - 8
			if l >= 0 && l < size {
				size = l
			}
			if byteRate > 0 {
				m.duration = float64(size) / float64(byteRate)
			}
		case "LIST":
			if len(body) >= 4 && string(body[:4]) == "INFO" {
				p := 4
				for p+8 <= len(body) {
					sid := string(body[p : p+4])
					sl := int(binary.LittleEndian.Uint32(body[p+4:]))
					if sl < 0 || p+8+sl > len(body) {
						break
					}
					m.add("info_"+strings.ToLower(sid), string(body[p+8:p+8+sl]))
					p += 8 + sl + sl%2
				}
			}
		}
		pos += 8 + l + l%2
		if l < 0 {
			return
		}
	}
}

func syncsafe(b []byte) int {
	return int(b[0]&0x7f)<<21 | int(b[1]&0x7f)<<14 | int(b[2]&0x7f)<<7 | int(b[3]&0x7f)
}

func id3Text(enc byte, b []byte) string {
	switch enc {
	case 1, 2:
		if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF || enc == 2 {
			u := make([]uint16, 0, len(b)/2)
			for i := 0; i+1 < len(b); i += 2 {
				u = append(u, binary.BigEndian.Uint16(b[i:]))
			}
			return strings.TrimPrefix(string(utf16.Decode(u)), "\ufeff")
		}
		return strings.TrimPrefix(utf16le(b), "\ufeff")
	case 3:
		return strings.ToValidUTF8(string(b), "�")
	}
	return latin1(b)
}

var id3Fields = map[string]string{"TIT2": "title", "TPE1": "artist", "TALB": "album", "TCOM": "composer", "TCOP": "copyright",
	"TPE2": "album_artist", "TYER": "year", "TDRC": "recording_time", "TCON": "genre", "TENC": "encoded_by", "TPUB": "publisher",
	"TIT3": "subtitle", "TSSE": "encoder", "TEXT": "lyricist", "TOPE": "original_artist"}

func mp3Info(b []byte, m *mediaInfo) {
	audioStart := 0
	if len(b) >= 10 && string(b[:3]) == "ID3" {
		size := syncsafe(b[6:])
		ver := b[3]
		audioStart = 10 + size
		pos := 10
		end := min(10+size, len(b))
		for n := 0; n < 500 && pos+10 <= end; n++ {
			id := string(b[pos : pos+4])
			var fl int
			if ver == 4 {
				fl = syncsafe(b[pos+4:])
			} else {
				fl = int(binary.BigEndian.Uint32(b[pos+4:]))
			}
			if id[0] == 0 || fl < 0 || pos+10+fl > end {
				break
			}
			body := b[pos+10 : pos+10+fl]
			switch {
			case id[0] == 'T' && id != "TXXX" && len(body) > 1:
				f := id3Fields[id]
				if f == "" {
					f = strings.ToLower(id)
				}
				m.add(f, id3Text(body[0], body[1:]))
			case id == "TXXX" && len(body) > 1:
				parts := strings.SplitN(id3Text(body[0], body[1:]), "\x00", 2)
				if len(parts) == 2 {
					m.add("txxx_"+normalizeKey(parts[0]), parts[1])
				}
			case (id == "COMM" || id == "USLT") && len(body) > 4:
				parts := strings.SplitN(id3Text(body[0], body[4:]), "\x00", 2)
				m.add(strings.ToLower(id), parts[len(parts)-1])
			}
			pos += 10 + fl
		}
	}
	if len(b) >= 128 && string(b[len(b)-128:len(b)-125]) == "TAG" {
		t := b[len(b)-128:]
		m.add("title", latin1(t[3:33]))
		m.add("artist", latin1(t[33:63]))
		m.add("album", latin1(t[63:93]))
		m.add("comment", latin1(t[97:125]))
	}
	// duration from the first frame header
	for i := audioStart; i+4 <= len(b) && i < audioStart+65536; i++ {
		if b[i] != 0xFF || b[i+1]&0xE0 != 0xE0 {
			continue
		}
		ver := (b[i+1] >> 3) & 3
		layer := (b[i+1] >> 1) & 3
		bri := int(b[i+2] >> 4)
		sri := int((b[i+2] >> 2) & 3)
		if ver == 1 || layer == 0 || bri == 0 || bri == 15 || sri == 3 {
			continue
		}
		rates := map[byte][3]int{3: {44100, 48000, 32000}, 2: {22050, 24000, 16000}, 0: {11025, 12000, 8000}}[ver]
		sr := rates[sri]
		var kbps int
		switch {
		case ver == 3 && layer == 3:
			kbps = []int{0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448}[bri]
		case ver == 3 && layer == 2:
			kbps = []int{0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384}[bri]
		case ver == 3 && layer == 1:
			kbps = []int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}[bri]
		case layer == 3:
			kbps = []int{0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256}[bri]
		default:
			kbps = []int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}[bri]
		}
		if sr == 0 || kbps == 0 {
			continue
		}
		spf := 1152
		if layer == 3 {
			spf = 384
		} else if layer == 1 && ver != 3 {
			spf = 576
		}
		if x := bytes.Index(b[i:min(i+200, len(b))], []byte("Xing")); x >= 0 || bytes.Contains(b[i:min(i+200, len(b))], []byte("Info")) {
			if x < 0 {
				x = bytes.Index(b[i:min(i+200, len(b))], []byte("Info"))
			}
			if p := i + x + 8; p+4 <= len(b) && binary.BigEndian.Uint32(b[i+x+4:])&1 != 0 {
				m.duration = float64(binary.BigEndian.Uint32(b[p:])) * float64(spf) / float64(sr)
				return
			}
		}
		m.duration = float64(len(b)-i) * 8 / float64(kbps*1000)
		m.estimated = true
		return
	}
}

func vorbisComments(b []byte, m *mediaInfo) {
	if len(b) < 8 {
		return
	}
	vl := int(binary.LittleEndian.Uint32(b))
	p := 4 + vl
	if vl < 0 || p+4 > len(b) {
		return
	}
	n := int(binary.LittleEndian.Uint32(b[p:]))
	p += 4
	for i := 0; i < n && i < 500 && p+4 <= len(b); i++ {
		l := int(binary.LittleEndian.Uint32(b[p:]))
		p += 4
		if l < 0 || p+l > len(b) {
			return
		}
		if k, v, ok := strings.Cut(string(b[p:p+l]), "="); ok {
			m.add(normalizeKey(k), v)
		}
		p += l
	}
}

func flacInfo(b []byte, m *mediaInfo) {
	pos := 4
	for n := 0; n < 64 && pos+4 <= len(b); n++ {
		h := b[pos]
		l := int(b[pos+1])<<16 | int(b[pos+2])<<8 | int(b[pos+3])
		if pos+4+l > len(b) {
			return
		}
		body := b[pos+4 : pos+4+l]
		switch h & 0x7f {
		case 0:
			if len(body) >= 18 {
				sr := int(body[10])<<12 | int(body[11])<<4 | int(body[12])>>4
				total := uint64(body[13]&0x0f)<<32 | uint64(binary.BigEndian.Uint32(body[14:]))
				if sr > 0 {
					m.duration = float64(total) / float64(sr)
				}
			}
		case 4:
			vorbisComments(body, m)
		}
		if h&0x80 != 0 {
			return
		}
		pos += 4 + l
	}
}

func oggInfo(b []byte, m *mediaInfo) {
	rate := 0.0
	if i := bytes.Index(b[:min(len(b), 1<<20)], []byte("\x01vorbis")); i >= 0 && i+16 <= len(b) {
		rate = float64(binary.LittleEndian.Uint32(b[i+12:]))
	} else if bytes.Contains(b[:min(len(b), 4096)], []byte("OpusHead")) {
		rate = 48000
	}
	if i := bytes.Index(b[:min(len(b), 1<<20)], []byte("\x03vorbis")); i >= 0 {
		vorbisComments(b[i+7:min(len(b), i+7+(1<<16))], m)
	} else if i := bytes.Index(b[:min(len(b), 1<<20)], []byte("OpusTags")); i >= 0 {
		vorbisComments(b[i+8:min(len(b), i+8+(1<<16))], m)
	}
	if rate > 0 {
		tail := b[max(0, len(b)-(1<<16)):]
		if i := bytes.LastIndex(tail, []byte("OggS")); i >= 0 && i+14 <= len(tail) {
			g := binary.LittleEndian.Uint64(tail[i+6:])
			if g < 1<<40 {
				m.duration = float64(g) / rate
			}
		}
	}
}

func mp4Info(b []byte, m *mediaInfo) {
	var walk func(b []byte, depth int)
	walk = func(b []byte, depth int) {
		if depth > 6 {
			return
		}
		for pos := 0; pos+8 <= len(b); {
			size := int(binary.BigEndian.Uint32(b[pos:]))
			typ := string(b[pos+4 : pos+8])
			hdr := 8
			if size == 1 && pos+16 <= len(b) {
				size = int(binary.BigEndian.Uint64(b[pos+8:]))
				hdr = 16
			} else if size == 0 {
				size = len(b) - pos
			}
			if size < hdr || pos+size > len(b) {
				return
			}
			body := b[pos+hdr : pos+size]
			switch typ {
			case "moov", "udta", "ilst", "trak", "mdia":
				walk(body, depth+1)
			case "meta":
				if len(body) > 4 {
					walk(body[4:], depth+1)
				}
			case "mvhd":
				if len(body) >= 20 {
					if body[0] == 1 && len(body) >= 32 {
						ts := binary.BigEndian.Uint32(body[20:])
						d := binary.BigEndian.Uint64(body[24:])
						if ts > 0 {
							m.duration = float64(d) / float64(ts)
						}
					} else {
						ts := binary.BigEndian.Uint32(body[12:])
						d := binary.BigEndian.Uint32(body[16:])
						if ts > 0 {
							m.duration = float64(d) / float64(ts)
						}
					}
				}
			default:
				if depth >= 2 && len(typ) == 4 && len(body) > 16 && string(body[4:8]) == "data" {
					f := map[string]string{"\xa9nam": "title", "\xa9ART": "artist", "\xa9alb": "album", "\xa9cmt": "comment",
						"\xa9day": "year", "cprt": "copyright", "\xa9wrt": "composer", "\xa9too": "encoder", "desc": "description", "aART": "album_artist"}[typ]
					if f != "" {
						m.add(f, string(body[16:]))
					}
				}
			}
			pos += size
		}
	}
	walk(b, 0)
}
