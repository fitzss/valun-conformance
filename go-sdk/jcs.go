package valun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// DefaultMaxJSONDepth caps JSON container nesting during strict parsing and canonicalization.
	DefaultMaxJSONDepth = 64
	// DefaultMaxJSONIntDigits caps decimal digits in JSON integer tokens (strictly below IEEE-754 Infinity).
	DefaultMaxJSONIntDigits = 308
	// MaxI63 is the largest signed 63-bit integer (2^63 - 1).
	MaxI63 uint64 = (1 << 63) - 1
)

// JSONOptions configures strict JSON parsing and validation.
type JSONOptions struct {
	MaxBytes      int
	MaxDepth      int
	MaxIntDigits  int
	RejectFloats  bool
	RequireObject bool
}

// ParseStrictJSON validates UTF-8, depth, duplicate keys (including Unicode
// escapes), lone UTF-16 surrogates, and (optionally) floating-point literals
// before returning a decoded Go value using json.Number for numeric tokens.
func ParseStrictJSON(raw []byte, opts JSONOptions) (any, error) {
	if opts.MaxBytes > 0 && len(raw) > opts.MaxBytes {
		return nil, newError(ErrHeaderTooLarge, fmt.Sprintf("JSON payload exceeds %d byte limit", opts.MaxBytes))
	}
	if !utf8.Valid(raw) {
		return nil, newError(ErrInvalidUTF8, "payload is not valid UTF-8")
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	maxIntDigits := opts.MaxIntDigits
	if maxIntDigits <= 0 {
		maxIntDigits = DefaultMaxJSONIntDigits
	}
	p := &jsonParser{
		src:          raw,
		maxDepth:     maxDepth,
		maxIntDigits: maxIntDigits,
		rejectFloats: opts.RejectFloats,
	}
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, newError(ErrJSONFormat, "trailing bytes after JSON value")
	}
	if opts.RequireObject {
		if _, ok := val.(map[string]any); !ok {
			return nil, newError(ErrJSONFormat, "top-level JSON value must be an object")
		}
	}
	return val, nil
}

// CanonicalizeJSON parses raw strict JSON (rejecting duplicate keys, floats,
// NaN/Infinity, and lone surrogates) and emits the Valun v1.2.1 canonical JSON
// wire encoding (Unicode code-point key ordering, no whitespace, RFC 8785
// string escaping, -0 normalized to 0).
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	return canonicalizeRaw(raw, false)
}

// CanonicalizeJSONStrictRFC8785 parses raw strict JSON and emits strict
// RFC 8785 section 3.2.3 canonical JSON using UTF-16BE code-unit key ordering.
//
// Note: Valun v1.2.1 sealed Python (65301f2) and TypeScript (9ad7729) wire
// formats sort object keys by Unicode scalar value (code point); use
// CanonicalizeJSON for byte-for-byte v1.2.1 wire compatibility.
func CanonicalizeJSONStrictRFC8785(raw []byte) ([]byte, error) {
	return canonicalizeRaw(raw, true)
}

func canonicalizeRaw(raw []byte, utf16Order bool) ([]byte, error) {
	val, err := ParseStrictJSON(raw, JSONOptions{
		MaxDepth:     DefaultMaxJSONDepth,
		RejectFloats: true,
	})
	if err != nil {
		return nil, err
	}
	return encodeCanonical(val, utf16Order, false)
}

// CanonicalizeValue serializes an in-memory Go JSON value into the Valun v1.2.1
// canonical JSON encoding (floats rejected).
func CanonicalizeValue(val any) ([]byte, error) {
	return encodeCanonical(val, false, false)
}

// CanonicalizeValueAllowFloats serializes an in-memory Go JSON value matching
// x402 envelope encoding where auxiliary metadata may contain finite numbers.
func CanonicalizeValueAllowFloats(val any) ([]byte, error) {
	return encodeCanonical(val, false, true)
}

func encodeCanonical(val any, utf16Order bool, allowFloats bool) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val, 0, DefaultMaxJSONDepth, utf16Order, allowFloats); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, val any, depth, maxDepth int, utf16Order, allowFloats bool) error {
	if depth > maxDepth {
		return newError(ErrJSONDepth, fmt.Sprintf("JSON nesting depth exceeds maximum of %d", maxDepth))
	}
	switch v := val.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int:
		buf.WriteString(strconv.FormatInt(int64(v), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(v, 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(v, 10))
	case json.Number:
		s := string(v)
		if strings.ContainsAny(s, ".eE") {
			if !allowFloats {
				return newError(ErrFloatForbidden, "floating-point JSON literal is forbidden")
			}
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return wrapError(ErrJSONFormat, "invalid JSON number", err)
			}
			if f == 0 {
				buf.WriteByte('0')
			} else {
				buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
			}
		} else {
			digits := len(s)
			if strings.HasPrefix(s, "-") {
				digits--
			}
			if digits > DefaultMaxJSONIntDigits {
				return newError(ErrJSONFormat, fmt.Sprintf("JSON integer literal exceeds maximum of %d digits", DefaultMaxJSONIntDigits))
			}
			if s == "-0" {
				buf.WriteByte('0')
			} else {
				buf.WriteString(s)
			}
		}
	case float64:
		if !allowFloats {
			return newError(ErrFloatForbidden, "floating-point value is forbidden in canonical JSON")
		}
		if v == 0 {
			buf.WriteByte('0')
		} else {
			b, err := json.Marshal(v)
			if err != nil {
				return wrapError(ErrFloatForbidden, "non-finite float", err)
			}
			buf.Write(b)
		}
	case float32:
		if !allowFloats {
			return newError(ErrFloatForbidden, "floating-point value is forbidden in canonical JSON")
		}
		return writeCanonical(buf, float64(v), depth, maxDepth, utf16Order, allowFloats)
	case string:
		writeJCSString(buf, v)
	case []any:
		if depth >= maxDepth {
			return newError(ErrJSONDepth, fmt.Sprintf("JSON nesting depth exceeds maximum of %d", maxDepth))
		}
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item, depth+1, maxDepth, utf16Order, allowFloats); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		if depth >= maxDepth {
			return newError(ErrJSONDepth, fmt.Sprintf("JSON nesting depth exceeds maximum of %d", maxDepth))
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		if utf16Order {
			sort.Slice(keys, func(i, j int) bool {
				return lessUTF16(keys[i], keys[j])
			})
		} else {
			// For valid UTF-8, byte-lexicographic order equals Unicode scalar value order.
			sort.Strings(keys)
		}
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, v[k], depth+1, maxDepth, utf16Order, allowFloats); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return newError(ErrJSONFormat, fmt.Sprintf("unsupported canonical JSON type %T", val))
	}
	return nil
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// writeJCSString writes a JSON string following RFC 8785 section 3.2.2.2:
// only '"' , '\', and C0 controls (0x00..0x1F) are escaped; '/', '<', '>', '&',
// 0x7F, U+2028, U+2029, and all other valid UTF-8 bytes are emitted verbatim.
func writeJCSString(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0x0f])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

type jsonParser struct {
	src          []byte
	pos          int
	maxDepth     int
	maxIntDigits int
	rejectFloats bool
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue(depth int) (any, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, newError(ErrJSONFormat, "unexpected end of JSON input")
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject(depth)
	case '[':
		return p.parseArray(depth)
	case '"':
		return p.parseString()
	case 't':
		if bytes.HasPrefix(p.src[p.pos:], []byte("true")) {
			p.pos += 4
			return true, nil
		}
		return nil, newError(ErrJSONFormat, "invalid JSON token")
	case 'f':
		if bytes.HasPrefix(p.src[p.pos:], []byte("false")) {
			p.pos += 5
			return false, nil
		}
		return nil, newError(ErrJSONFormat, "invalid JSON token")
	case 'n':
		if bytes.HasPrefix(p.src[p.pos:], []byte("null")) {
			p.pos += 4
			return nil, nil
		}
		return nil, newError(ErrJSONFormat, "invalid JSON token")
	case 'N', 'I':
		return nil, newError(ErrFloatForbidden, "NaN and Infinity are forbidden in strict JSON")
	default:
		if p.src[p.pos] == '-' || (p.src[p.pos] >= '0' && p.src[p.pos] <= '9') {
			return p.parseNumber()
		}
		return nil, newError(ErrJSONFormat, "unexpected character in JSON input")
	}
}

func (p *jsonParser) parseObject(depth int) (map[string]any, error) {
	if depth >= p.maxDepth {
		return nil, newError(ErrJSONDepth, fmt.Sprintf("JSON nesting depth exceeds maximum of %d", p.maxDepth))
	}
	p.pos++ // '{'
	p.skipWS()
	out := make(map[string]any)
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, newError(ErrJSONFormat, "expected string key in JSON object")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, exists := out[key]; exists {
			return nil, newError(ErrDuplicateJSONKey, fmt.Sprintf("duplicate JSON object key %q", key))
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, newError(ErrJSONFormat, "expected ':' after JSON object key")
		}
		p.pos++
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		out[key] = val
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, newError(ErrJSONFormat, "unterminated JSON object")
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		if p.src[p.pos] != ',' {
			return nil, newError(ErrJSONFormat, "expected ',' or '}' in JSON object")
		}
		p.pos++
	}
}

func (p *jsonParser) parseArray(depth int) ([]any, error) {
	if depth >= p.maxDepth {
		return nil, newError(ErrJSONDepth, fmt.Sprintf("JSON nesting depth exceeds maximum of %d", p.maxDepth))
	}
	p.pos++ // '['
	p.skipWS()
	out := make([]any, 0)
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, newError(ErrJSONFormat, "unterminated JSON array")
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		if p.src[p.pos] != ',' {
			return nil, newError(ErrJSONFormat, "expected ',' or ']' in JSON array")
		}
		p.pos++
	}
}

func (p *jsonParser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.src) {
		return 0, newError(ErrJSONFormat, "truncated \\uXXXX escape in JSON string")
	}
	var v rune
	for i := 0; i < 4; i++ {
		c := p.src[p.pos+i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			v |= rune(c - 'A' + 10)
		default:
			return 0, newError(ErrJSONFormat, "invalid hex digit in \\uXXXX escape")
		}
	}
	p.pos += 4
	return v, nil
}

func (p *jsonParser) parseString() (string, error) {
	p.pos++ // '"'
	var buf strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return buf.String(), nil
		}
		if c < 0x20 {
			return "", newError(ErrJSONFormat, "unescaped control character in JSON string")
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.src) {
				return "", newError(ErrJSONFormat, "unterminated escape sequence in JSON string")
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				buf.WriteByte(esc)
			case 'b':
				buf.WriteByte('\b')
			case 'f':
				buf.WriteByte('\f')
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			case 'u':
				r1, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if r1 >= 0xD800 && r1 <= 0xDBFF {
					if p.pos+2 > len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
						return "", newError(ErrJSONFormat, "lone UTF-16 high surrogate is forbidden")
					}
					p.pos += 2
					r2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", newError(ErrJSONFormat, "invalid UTF-16 surrogate pair")
					}
					buf.WriteRune(utf16.DecodeRune(r1, r2))
				} else if r1 >= 0xDC00 && r1 <= 0xDFFF {
					return "", newError(ErrJSONFormat, "lone UTF-16 low surrogate is forbidden")
				} else {
					buf.WriteRune(r1)
				}
			default:
				return "", newError(ErrJSONFormat, "invalid escape character in JSON string")
			}
			continue
		}
		if c < 0x80 {
			buf.WriteByte(c)
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.src[p.pos:])
		buf.WriteRune(r)
		p.pos += size
	}
	return "", newError(ErrJSONFormat, "unterminated JSON string")
}

func (p *jsonParser) parseNumber() (json.Number, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] == 'I' {
			return "", newError(ErrFloatForbidden, "-Infinity is forbidden in strict JSON")
		}
	}
	if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
		return "", newError(ErrJSONFormat, "invalid JSON number")
	}
	digitStart := p.pos
	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return "", newError(ErrJSONFormat, "leading zero in JSON number")
		}
	} else {
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	intDigits := p.pos - digitStart
	isFloat := false
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		isFloat = true
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return "", newError(ErrJSONFormat, "invalid fractional JSON number")
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		isFloat = true
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return "", newError(ErrJSONFormat, "invalid exponent in JSON number")
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	if isFloat && p.rejectFloats {
		return "", newError(ErrFloatForbidden, fmt.Sprintf("floating-point JSON literal %q is forbidden", string(p.src[start:p.pos])))
	}
	if !isFloat && p.maxIntDigits > 0 && intDigits > p.maxIntDigits {
		return "", newError(ErrJSONFormat, fmt.Sprintf("JSON integer literal exceeds maximum of %d digits", p.maxIntDigits))
	}
	rawNum := string(p.src[start:p.pos])
	if !isFloat && rawNum == "-0" {
		rawNum = "0"
	}
	return json.Number(rawNum), nil
}
