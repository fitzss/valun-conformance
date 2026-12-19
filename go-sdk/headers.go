package valun

import (
	"bytes"
	"fmt"
	"io"
)

// MaxHTTPHeaderBytes is the exact raw wire-byte ceiling for an HTTP/1.1 header
// block, including the terminating CRLF blank line.
const MaxHTTPHeaderBytes = 65536

// ValidateStrictHTTPHeaders strictly validates a raw RFC 9112 HTTP/1.1 header
// block up to MaxHTTPHeaderBytes (65,536 B, including terminating CRLF).
//
// It returns the exact consumed header-block slice without touching any
// trailing request body bytes. It rejects bare CR (including "\r\r" truncation),
// bare LF, obs-fold leading whitespace, NUL/CTL bytes (0x00-0x08, 0x0A-0x1F,
// 0x7F), invalid RFC 9110 field-name characters, missing colons, and EOF before
// the terminating CRLF.
func ValidateStrictHTTPHeaders(raw []byte) ([]byte, error) {
	return ReadStrictHTTPHeaders(bytes.NewReader(raw), MaxHTTPHeaderBytes)
}

// ReadStrictHTTPHeaders reads and validates a raw RFC 9112 HTTP/1.1 header
// block bounded to maxBytes directly from r without over-reading past the
// terminating CRLF line.
func ReadStrictHTTPHeaders(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes < 2 {
		return nil, newError(ErrInvalidConfig, "maxBytes must be at least 2")
	}
	out := make([]byte, 0, 512)
	var line []byte
	var one [1]byte
	br, hasByteReader := r.(io.ByteReader)

	for {
		line = line[:0]
		for {
			if len(out)+len(line) >= maxBytes {
				return nil, newError(ErrHTTPHeaderFraming, fmt.Sprintf("HTTP header block exceeds %d B limit", maxBytes))
			}
			var b byte
			var err error
			if hasByteReader {
				b, err = br.ReadByte()
			} else {
				var n int
				n, err = r.Read(one[:])
				if n == 1 {
					b = one[0]
					err = nil
				} else if err == nil {
					err = io.EOF
				}
			}
			if err != nil {
				if err == io.EOF {
					return nil, newError(ErrHTTPHeaderFraming, "unexpected EOF before end of HTTP header block")
				}
				return nil, wrapError(ErrHTTPHeaderFraming, "failed reading HTTP header stream", err)
			}
			line = append(line, b)
			if b == '\n' {
				break
			}
		}
		if len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			out = append(out, line...)
			return out, nil
		}
		if err := validateRawHTTPHeaderLine(line); err != nil {
			return nil, err
		}
		out = append(out, line...)
	}
}

func validateRawHTTPHeaderLine(line []byte) error {
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return newError(ErrHTTPHeaderFraming, "HTTP header line must terminate with CRLF")
	}
	body := line[:len(line)-2]
	if len(body) == 0 {
		return newError(ErrHTTPHeaderFraming, "empty HTTP header line")
	}
	for _, b := range body {
		if b == '\r' || b == '\n' || b == 0x00 {
			return newError(ErrHTTPHeaderFraming, "bare CR, bare LF, or NUL byte in HTTP header line")
		}
		if (b <= 0x08) || (b >= 0x0a && b <= 0x1f) || b == 0x7f {
			return newError(ErrHTTPHeaderFraming, "forbidden control character in HTTP header line")
		}
	}
	if body[0] == ' ' || body[0] == '\t' {
		return newError(ErrHTTPHeaderFraming, "obs-fold leading whitespace in HTTP header line")
	}
	colon := bytes.IndexByte(body, ':')
	if colon <= 0 {
		return newError(ErrHTTPHeaderFraming, "malformed HTTP header line missing field name or colon")
	}
	for _, b := range body[:colon] {
		if !isTChar(b) {
			return newError(ErrHTTPHeaderFraming, "invalid whitespace or character in HTTP header field name")
		}
	}
	return nil
}

func isTChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}
