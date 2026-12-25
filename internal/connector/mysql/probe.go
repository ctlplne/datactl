package mysql

import (
	"math/big"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

// keyCol is one column of the key a table is read by.
type keyCol struct {
	name     string
	dataType string
	colType  string
	binary   bool // compared as bytes: binary and varbinary
}

// usableKeyType says whether values of the type survive a round trip through
// text, so that "the next key after this one" can be asked for. Floating point,
// bit, json, text, blob and spatial columns cannot.
func usableKeyType(dataType string) bool {
	switch strings.ToLower(dataType) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "decimal", "numeric", "year",
		"date", "datetime", "timestamp", "time", "char", "varchar", "binary", "varbinary":
		return true
	}
	return false
}

// keyValue is a key value as the server printed it. Binary keys are kept as
// bytes and sent back as bytes.
type keyValue struct {
	s   string
	bin bool
}

func (k keyValue) arg() any {
	if k.bin {
		return []byte(k.s)
	}
	return k.s
}

// prober chooses where to start a block of rows. Positions are interpolated
// between the smallest and the largest value of the first key column, which an
// index dive finds without reading rows.
type prober struct {
	next func(r *rand.Rand) (any, bool)
}

func newProber(kc keyCol, minV, maxV string) (*prober, bool) {
	switch strings.ToLower(kc.dataType) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "year":
		lo, ok1 := new(big.Int).SetString(minV, 10)
		hi, ok2 := new(big.Int).SetString(maxV, 10)
		if !ok1 || !ok2 || hi.Cmp(lo) < 0 {
			return nil, false
		}
		span := new(big.Int).Sub(hi, lo)
		span.Add(span, big.NewInt(1))
		return &prober{next: func(r *rand.Rand) (any, bool) {
			v := new(big.Int).Rand(r, span)
			return v.Add(v, lo).String(), true
		}}, true
	case "decimal", "numeric":
		scale := decimalScale(kc.colType)
		lo, ok1 := scaledDecimal(minV, scale)
		hi, ok2 := scaledDecimal(maxV, scale)
		if !ok1 || !ok2 || hi.Cmp(lo) < 0 {
			return nil, false
		}
		span := new(big.Int).Sub(hi, lo)
		span.Add(span, big.NewInt(1))
		return &prober{next: func(r *rand.Rand) (any, bool) {
			v := new(big.Int).Rand(r, span)
			return formatScaled(v.Add(v, lo), scale), true
		}}, true
	case "date", "datetime", "timestamp":
		lo, ok1 := parseTemporal(minV)
		hi, ok2 := parseTemporal(maxV)
		if !ok1 || !ok2 || hi.Before(lo) {
			return nil, false
		}
		layout := "2006-01-02 15:04:05"
		if strings.EqualFold(kc.dataType, "date") {
			layout = "2006-01-02"
		}
		span := hi.Unix() - lo.Unix() + 1
		return &prober{next: func(r *rand.Rand) (any, bool) {
			return time.Unix(lo.Unix()+r.Int63n(span), 0).UTC().Format(layout), true
		}}, true
	case "time":
		lo, ok1 := parseTimeValue(minV)
		hi, ok2 := parseTimeValue(maxV)
		if !ok1 || !ok2 || hi < lo {
			return nil, false
		}
		return &prober{next: func(r *rand.Rand) (any, bool) {
			return formatTimeValue(lo + r.Int63n(hi-lo+1)), true
		}}, true
	case "char", "varchar":
		return newStringProber(minV, maxV, false)
	case "binary", "varbinary":
		return newStringProber(minV, maxV, true)
	}
	return nil, false
}

// newStringProber probes between two strings by varying the first byte where
// they differ and one byte after it. A probe is only a place to start: the
// block begins at the first key at or after it.
func newStringProber(minV, maxV string, bin bool) (*prober, bool) {
	if minV == maxV {
		return &prober{next: func(*rand.Rand) (any, bool) { return stringArg(minV, bin), true }}, true
	}
	p := 0
	for p < len(minV) && p < len(maxV) && minV[p] == maxV[p] {
		p++
	}
	lo, hi := 0, 255
	if p < len(minV) {
		lo = int(minV[p])
	}
	if p < len(maxV) {
		hi = int(maxV[p])
	}
	if !bin {
		// Text probes stay in printable ASCII, which is valid in every
		// character set; a key whose first differing character is not ASCII is
		// not probed.
		if lo > 0x7e || hi < 0x20 {
			return nil, false
		}
		lo, hi = max(lo, 0x20), min(hi, 0x7e)
	}
	if hi < lo {
		return nil, false
	}
	const alnum = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	prefix := minV[:p]
	return &prober{next: func(r *rand.Rand) (any, bool) {
		b := byte(lo + r.Intn(hi-lo+1))
		probe := prefix + string([]byte{b})
		if !bin {
			probe += string(alnum[r.Intn(len(alnum))])
		} else {
			probe += string([]byte{byte(r.Intn(256))})
		}
		return stringArg(probe, bin), true
	}}, true
}

func stringArg(s string, bin bool) any {
	if bin {
		return []byte(s)
	}
	return s
}

func decimalScale(colType string) int {
	t := strings.ToLower(colType)
	i, j := strings.IndexByte(t, '('), strings.IndexByte(t, ')')
	if i < 0 || j < i {
		return 0
	}
	if _, sc, ok := strings.Cut(t[i+1:j], ","); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(sc)); err == nil {
			return n
		}
	}
	return 0
}

// scaledDecimal turns "-12.30" with scale 2 into -1230.
func scaledDecimal(s string, scale int) (*big.Int, bool) {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	whole, frac, _ := strings.Cut(s, ".")
	if len(frac) > scale {
		return nil, false
	}
	frac += strings.Repeat("0", scale-len(frac))
	v, ok := new(big.Int).SetString(whole+frac, 10)
	if !ok {
		return nil, false
	}
	if neg {
		v.Neg(v)
	}
	return v, true
}

func formatScaled(v *big.Int, scale int) string {
	neg := v.Sign() < 0
	s := new(big.Int).Abs(v).String()
	if scale > 0 {
		if len(s) <= scale {
			s = strings.Repeat("0", scale-len(s)+1) + s
		}
		s = s[:len(s)-scale] + "." + s[len(s)-scale:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

func parseTemporal(s string) (time.Time, bool) {
	if strings.HasPrefix(s, "0000") {
		s = "0001" + s[4:]
	}
	s = strings.Replace(s, "-00", "-01", 2) // zero month or day
	for _, layout := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseTimeValue reads [-]HH:MM:SS[.ffffff] as seconds; HH can exceed 24.
func parseTimeValue(s string) (int64, bool) {
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	s, _, _ = strings.Cut(s, ".")
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0, false
	}
	var total int64
	for _, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return 0, false
		}
		total = total*60 + n
	}
	if neg {
		total = -total
	}
	return total, true
}

func formatTimeValue(sec int64) string {
	sign := ""
	if sec < 0 {
		sign, sec = "-", -sec
	}
	return sign + strconv.FormatInt(sec/3600, 10) + ":" + pad2(sec/60%60) + ":" + pad2(sec%60)
}

func pad2(n int64) string {
	if n < 10 {
		return "0" + strconv.FormatInt(n, 10)
	}
	return strconv.FormatInt(n, 10)
}
