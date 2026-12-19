package valun

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxProofBundleBytes is the strict anti-zip-bomb decompressed bundle ceiling (128 KiB).
	MaxProofBundleBytes = 131072
	// MaxProofFragmentChars is the maximum encoded fragment length after `#proof=`.
	MaxProofFragmentChars = 98304
)

func decodeBase64URLStrict(token, errCode string) ([]byte, error) {
	if len(token) == 0 || len(token)%4 == 1 {
		return nil, newError(errCode, "malformed or padded base64url string")
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return nil, newError(errCode, "malformed or padded base64url string")
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return nil, wrapError(errCode, "non-canonical base64url encoding", err)
	}
	if base64.RawURLEncoding.EncodeToString(raw) != token {
		return nil, newError(errCode, "non-canonical base64url trailing bits")
	}
	return raw, nil
}

// EncodeProofFragment canonically serializes bundle and encodes it as
// `v1z.<base64url>` (raw DEFLATE) or `v1j.<base64url>` (uncompressed).
func EncodeProofFragment(bundle map[string]any, compress bool) (string, error) {
	if bundle == nil {
		return "", newError(ErrFragmentFormat, "proof bundle must be a non-nil object")
	}
	jcsBytes, err := CanonicalizeValue(bundle)
	if err != nil {
		return "", err
	}
	if len(jcsBytes) > MaxProofBundleBytes {
		return "", newError(ErrBundleTooLarge, fmt.Sprintf("canonical proof bundle (%d B) exceeds %d B ceiling", len(jcsBytes), MaxProofBundleBytes))
	}
	var frag string
	if compress {
		var buf bytes.Buffer
		fw, err := flate.NewWriter(&buf, flate.BestCompression)
		if err != nil {
			return "", wrapError(ErrFragmentFormat, "failed to initialize raw-DEFLATE writer", err)
		}
		if _, err := fw.Write(jcsBytes); err != nil {
			_ = fw.Close()
			return "", wrapError(ErrFragmentFormat, "failed to compress proof bundle", err)
		}
		if err := fw.Close(); err != nil {
			return "", wrapError(ErrFragmentFormat, "failed to finalize raw-DEFLATE stream", err)
		}
		frag = "v1z." + base64.RawURLEncoding.EncodeToString(buf.Bytes())
	} else {
		frag = "v1j." + base64.RawURLEncoding.EncodeToString(jcsBytes)
	}
	if len(frag) > MaxProofFragmentChars {
		return "", newError(ErrFragmentTooLarge, fmt.Sprintf("encoded proof fragment (%d chars) exceeds %d ceiling", len(frag), MaxProofFragmentChars))
	}
	return frag, nil
}

// VerifyProofFragment decodes and strictly validates a `#proof=v1z.<base64url>`
// or `#proof=v1j.<base64url>` fragment (or full viewer URL carrying `#proof=`).
//
// It rejects query-string leakage (`?proof=` / `&proof=`), raw JSON objects
// lacking a `v1z.`/`v1j.` prefix, padded/non-canonical base64url, trailing
// bytes after the raw-DEFLATE stream, decompressed payloads exceeding 131,072 B
// (via streaming `io.LimitReader(fr, MaxProofBundleBytes+1)`), invalid UTF-8,
// duplicate JSON keys, `NaN`/`Infinity`, lone surrogates, and non-object JSON.
func VerifyProofFragment(fragment string) (map[string]any, error) {
	obj, _, err := DecodeProofFragment(fragment, MaxProofBundleBytes, MaxProofFragmentChars)
	return obj, err
}

// DecodeProofFragment behaves like VerifyProofFragment with optional tighter
// caller ceilings and also returns the verified decompressed raw JSON bytes.
func DecodeProofFragment(fragment string, maxBytes, maxFragmentChars int) (map[string]any, []byte, error) {
	raw := strings.TrimSpace(fragment)
	if raw == "" {
		return nil, nil, newError(ErrFragmentFormat, "empty proof fragment or URL")
	}
	byteCeiling := MaxProofBundleBytes
	if maxBytes > 0 && maxBytes < byteCeiling {
		byteCeiling = maxBytes
	}
	charCeiling := MaxProofFragmentChars
	if maxFragmentChars > 0 && maxFragmentChars < charCeiling {
		charCeiling = maxFragmentChars
	}

	// Reject query-string leakage (`?proof=`) fail-closed.
	if strings.Contains(raw, "://") || strings.Contains(raw, ".html") || strings.HasPrefix(raw, "/") {
		qIdx := strings.IndexByte(raw, '?')
		hIdx := strings.IndexByte(raw, '#')
		if qIdx >= 0 && (hIdx < 0 || qIdx < hIdx) {
			var queryPart string
			if hIdx >= 0 {
				queryPart = raw[qIdx+1 : hIdx]
			} else {
				queryPart = raw[qIdx+1:]
			}
			if strings.Contains(queryPart, "proof=") {
				return nil, nil, newError(ErrQueryLeakForbidden, "proof found in URL query string; use '#proof=' fragment instead")
			}
		}
		if hIdx >= 0 {
			raw = raw[hIdx+1:]
		} else {
			raw = ""
		}
	} else if strings.HasPrefix(raw, "?") {
		return nil, nil, newError(ErrQueryLeakForbidden, "query string '?proof=' is forbidden; use '#proof=' fragment")
	}

	raw = strings.TrimPrefix(raw, "#")
	raw = strings.TrimPrefix(raw, "proof=")
	if len(raw) > charCeiling {
		return nil, nil, newError(ErrFragmentTooLarge, fmt.Sprintf("proof fragment length %d exceeds %d ceiling", len(raw), charCeiling))
	}

	var jsonBytes []byte
	switch {
	case strings.HasPrefix(raw, "v1z."):
		compressed, err := decodeBase64URLStrict(raw[4:], ErrFragmentFormat)
		if err != nil {
			return nil, nil, err
		}
		br := bytes.NewReader(compressed)
		fr := flate.NewReader(br)
		defer fr.Close()

		limited := io.LimitReader(fr, int64(byteCeiling)+1)
		out, readErr := io.ReadAll(limited)
		if len(out) > byteCeiling {
			return nil, nil, newError(ErrBundleTooLarge, fmt.Sprintf("decompressed proof bundle exceeds %d B ceiling", byteCeiling))
		}
		if readErr != nil {
			return nil, nil, wrapError(ErrFragmentFormat, "corrupt or incomplete raw-DEFLATE proof stream", readErr)
		}
		if br.Len() != 0 {
			return nil, nil, newError(ErrFragmentFormat, "trailing bytes after raw-DEFLATE proof stream")
		}
		jsonBytes = out
	case strings.HasPrefix(raw, "v1j."):
		decoded, err := decodeBase64URLStrict(raw[4:], ErrFragmentFormat)
		if err != nil {
			return nil, nil, err
		}
		if len(decoded) > byteCeiling {
			return nil, nil, newError(ErrBundleTooLarge, fmt.Sprintf("decoded proof bundle exceeds %d B ceiling", byteCeiling))
		}
		jsonBytes = decoded
	default:
		return nil, nil, newError(ErrFragmentFormat, "proof fragment must start with 'v1z.' or 'v1j.'")
	}

	parsed, err := ParseStrictJSON(jsonBytes, JSONOptions{
		MaxBytes:      byteCeiling,
		MaxDepth:      DefaultMaxJSONDepth,
		RejectFloats:  false,
		RequireObject: true,
	})
	if err != nil {
		return nil, nil, err
	}
	obj := parsed.(map[string]any)
	return obj, jsonBytes, nil
}
