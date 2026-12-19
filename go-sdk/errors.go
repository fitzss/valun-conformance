// Package valun implements a zero-dependency Go runtime spend firewall and
// cryptographic wire-format verifier for the Valun v1.2.1 open protocol.
//
// It uses strictly the Go standard library (zero external module dependencies).
package valun

import "fmt"

// Canonical protocol error codes aligned with Valun v1.2.1.
const (
	ErrZeroCap                = "E_ZERO_CAP"
	ErrPerTxCap               = "E_PER_TX_CAP"
	ErrCapExceeded            = "E_CAP_EXCEEDED"
	ErrDomainDenied           = "E_DOMAIN_DENIED"
	ErrCrossHostRedirect      = "E_CROSS_HOST_REDIRECT"
	ErrInvalidDomain          = "E_INVALID_DOMAIN"
	ErrInvalidURL             = "E_INVALID_URL"
	ErrInvalidAmount          = "E_INVALID_AMOUNT"
	ErrAmountRange            = "E_AMOUNT_RANGE"
	ErrInvalidHeader          = "E_INVALID_HEADER"
	ErrHeaderTooLarge         = "E_HEADER_TOO_LARGE"
	ErrHTTPHeaderFraming      = "E_HTTP_HEADER_FRAMING"
	ErrInvalidBase64          = "E_INVALID_BASE64"
	ErrFragmentFormat         = "E_FRAGMENT_FORMAT"
	ErrFragmentTooLarge       = "E_FRAGMENT_TOO_LARGE"
	ErrBundleTooLarge         = "E_BUNDLE_TOO_LARGE"
	ErrQueryLeakForbidden     = "E_QUERY_LEAK_FORBIDDEN"
	ErrJSONFormat             = "E_JSON_FORMAT"
	ErrJSONDepth              = "E_JSON_DEPTH"
	ErrDuplicateJSONKey       = "E_DUPLICATE_JSON_KEY"
	ErrFloatForbidden         = "E_FLOAT_FORBIDDEN"
	ErrInvalidUTF8            = "E_INVALID_UTF8"
	ErrMandateSeqBounds       = "E_MANDATE_SEQ_BOUNDS"
	ErrUnsupportedVersion     = "E_UNSUPPORTED_VERSION"
	ErrUnsupportedScheme      = "E_UNSUPPORTED_SCHEME"
	ErrUnsupportedNetwork     = "E_UNSUPPORTED_NETWORK"
	ErrMainnetBlocked         = "E_MAINNET_BLOCKED"
	ErrAssetMismatch          = "E_ASSET_MISMATCH"
	ErrURLMismatch            = "E_URL_MISMATCH"
	ErrPayToMismatch          = "E_PAYTO_MISMATCH"
	ErrVaultMismatch          = "E_VAULT_MISMATCH"
	ErrMethodMismatch         = "E_METHOD_MISMATCH"
	ErrQuoteExpired           = "E_QUOTE_EXPIRED"
	ErrLatticeScaleMismatch   = "E_LATTICE_SCALE_MISMATCH"
	ErrNoPaymentSigner        = "E_NO_PAYMENT_SIGNER"
	ErrSigningFailed          = "E_SIGNING_FAILED"
	ErrMissingPaymentResponse = "E_MISSING_PAYMENT_RESPONSE"
	ErrPaymentRejected        = "E_PAYMENT_REJECTED"
	ErrInvalidSignature       = "E_INVALID_SIGNATURE"
	ErrInvalidReceipt         = "E_INVALID_RECEIPT"
	ErrInvalidConfig          = "E_INVALID_CONFIG"
)

// Error is a structured Valun protocol error carrying a canonical Code.
type Error struct {
	Code    string
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error {
	return e.Cause
}

func newError(code, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

func wrapError(code, msg string, cause error) *Error {
	return &Error{Code: code, Message: msg, Cause: cause}
}

// ErrorCode extracts the canonical Valun error code, or "" if err is not a *Error.
func ErrorCode(err error) string {
	if ve, ok := err.(*Error); ok && ve != nil {
		return ve.Code
	}
	return ""
}
