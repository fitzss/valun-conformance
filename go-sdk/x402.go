package valun

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	X402Version           = 2
	X402Scheme            = "valun-netted"
	X402AssetBTCSat       = "BTC-SAT"
	DefaultOfflineNetwork = "valun:v20-offline"

	HeaderPaymentRequired  = "PAYMENT-REQUIRED"
	HeaderPaymentSignature = "PAYMENT-SIGNATURE"
	HeaderPaymentResponse  = "PAYMENT-RESPONSE"
	HeaderValunWarranty    = "X-Valun-Warranty"

	MaxX402HeaderBytes               = 65536
	MaxX402HeaderEncodedChars        = 131072
	MaxReceiptAmount          uint64 = 9900000000000000
	MaxRedirectHops                  = 5

	voucherDomain       = "valun/x402-netted/voucher/2:"
	voucherTxDomain     = "valun/x402-netted/tx/2:"
	merchantID16Domain  = "valun/x402/merchant/1:"
	bitcoinMainnetBIP22 = "bip122:000000000019d6689c085ae165831e93"
)

// ParseAmountString parses a canonical positive base-10 integer string in [1, 2^63 - 1].
func ParseAmountString(s string) (uint64, error) {
	if len(s) == 0 || len(s) > 20 || s[0] < '1' || s[0] > '9' {
		return 0, newError(ErrInvalidAmount, "amount must be a canonical positive base-10 integer string")
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, newError(ErrInvalidAmount, "amount must be a canonical positive base-10 integer string")
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v < 1 || v > MaxI63 {
		return 0, newError(ErrAmountRange, "amount exceeds supported 63-bit integer bounds")
	}
	return v, nil
}

// ParseAmount strictly requires a JSON string and parses it with ParseAmountString.
func ParseAmount(raw any) (uint64, error) {
	s, ok := raw.(string)
	if !ok {
		return 0, newError(ErrInvalidAmount, "amount must be a canonical base-10 integer string")
	}
	return ParseAmountString(s)
}

func decodeBase64Strict(token, errCode string) ([]byte, error) {
	if len(token) == 0 || len(token)%4 != 0 {
		return nil, newError(errCode, "malformed padded base64 encoding")
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if !ok {
			return nil, newError(errCode, "malformed padded base64 encoding")
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(token)
	if err != nil {
		return nil, wrapError(errCode, "malformed or non-canonical base64 encoding", err)
	}
	if base64.StdEncoding.EncodeToString(raw) != token {
		return nil, newError(errCode, "non-canonical base64 trailing bits")
	}
	return raw, nil
}

// EncodeX402Header encodes payload as canonical UTF-8 JSON wrapped in padded standard base64.
func EncodeX402Header(payload map[string]any) (string, error) {
	if payload == nil {
		return "", newError(ErrInvalidHeader, "x402 header payload must be a non-nil object")
	}
	raw, err := CanonicalizeValueAllowFloats(payload)
	if err != nil {
		return "", err
	}
	if len(raw) > MaxX402HeaderBytes {
		return "", newError(ErrHeaderTooLarge, fmt.Sprintf("x402 header exceeds maximum %d byte size", MaxX402HeaderBytes))
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	if len(encoded) > MaxX402HeaderEncodedChars {
		return "", newError(ErrHeaderTooLarge, fmt.Sprintf("encoded x402 header exceeds %d chars", MaxX402HeaderEncodedChars))
	}
	return encoded, nil
}

// DecodeX402Header strictly decodes a padded standard-base64 x402 V2 header JSON object.
func DecodeX402Header(headerValue string) (map[string]any, error) {
	stripped := strings.TrimSpace(headerValue)
	if stripped == "" || len(stripped) > MaxX402HeaderEncodedChars {
		return nil, newError(ErrHeaderTooLarge, "x402 header is empty or exceeds maximum encoded size")
	}
	raw, err := decodeBase64Strict(stripped, ErrInvalidBase64)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxX402HeaderBytes {
		return nil, newError(ErrHeaderTooLarge, fmt.Sprintf("decoded x402 header exceeds maximum %d bytes", MaxX402HeaderBytes))
	}
	val, err := ParseStrictJSON(raw, JSONOptions{
		MaxBytes:      MaxX402HeaderBytes,
		MaxDepth:      DefaultMaxJSONDepth,
		RejectFloats:  false,
		RequireObject: true,
	})
	if err != nil {
		return nil, err
	}
	return val.(map[string]any), nil
}

func jsonInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := string(n)
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		iv, err := strconv.ParseInt(s, 10, 64)
		return iv, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		if n > MaxI63 {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

// DecodePaymentRequired decodes and validates an x402 V2 PAYMENT-REQUIRED header.
func DecodePaymentRequired(headerValue string) (map[string]any, error) {
	obj, err := DecodeX402Header(headerValue)
	if err != nil {
		return nil, err
	}
	ver, ok := jsonInt64(obj["x402Version"])
	if !ok || ver != X402Version {
		return nil, newError(ErrUnsupportedVersion, "unsupported x402Version; expected 2")
	}
	resObj, ok := obj["resource"].(map[string]any)
	if !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-REQUIRED is missing resource object")
	}
	resURL, ok := resObj["url"].(string)
	if !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-REQUIRED is missing resource.url")
	}
	if _, err := NormalizeRequestURL(resURL); err != nil {
		return nil, err
	}
	accepts, ok := obj["accepts"].([]any)
	if !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-REQUIRED is missing accepts array")
	}
	for _, item := range accepts {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, newError(ErrInvalidHeader, "PAYMENT-REQUIRED accepts entry must be an object")
		}
		if amt, exists := m["amount"]; exists {
			if _, err := ParseAmount(amt); err != nil {
				return nil, err
			}
		}
	}
	return obj, nil
}

// DecodePaymentSignature decodes and validates the outer x402 V2 PAYMENT-SIGNATURE header.
func DecodePaymentSignature(headerValue string) (map[string]any, error) {
	obj, err := DecodeX402Header(headerValue)
	if err != nil {
		return nil, err
	}
	ver, ok := jsonInt64(obj["x402Version"])
	if !ok || ver != X402Version {
		return nil, newError(ErrUnsupportedVersion, "unsupported x402Version; expected 2")
	}
	payload, ok := obj["payload"].(map[string]any)
	if !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-SIGNATURE is missing payload object")
	}
	if _, ok := payload["voucher"].(map[string]any); !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-SIGNATURE is missing payload.voucher")
	}
	return obj, nil
}

// DecodePaymentResponse decodes and validates an x402 V2 PAYMENT-RESPONSE header.
func DecodePaymentResponse(headerValue string) (map[string]any, error) {
	obj, err := DecodeX402Header(headerValue)
	if err != nil {
		return nil, err
	}
	ver, ok := jsonInt64(obj["x402Version"])
	if !ok || ver != X402Version {
		return nil, newError(ErrUnsupportedVersion, "unsupported x402Version in PAYMENT-RESPONSE")
	}
	if _, ok := obj["success"].(bool); !ok {
		return nil, newError(ErrInvalidHeader, "PAYMENT-RESPONSE is missing boolean success flag")
	}
	return obj, nil
}

// ComputeMerchantID16 computes the first 16 bytes of BLAKE2b256("valun/x402/merchant/1:" || payTo).
func ComputeMerchantID16(payTo string) ([16]byte, error) {
	if strings.TrimSpace(payTo) == "" {
		return [16]byte{}, newError(ErrInvalidHeader, "payTo must be a non-empty string")
	}
	buf := append([]byte(merchantID16Domain), []byte(payTo)...)
	sum := SumBLAKE2b256(buf)
	var out [16]byte
	copy(out[:], sum[:16])
	return out, nil
}

// ReceiptSigningMessage computes the 32-byte BLAKE2b-256 digest signed by a 97-byte mandate receipt.
func ReceiptSigningMessage(vaultID, agentPubkey, mandateID16 []byte, seq, amount uint64, merchantID16 []byte) ([32]byte, error) {
	if len(vaultID) != 32 || len(agentPubkey) != 33 || len(mandateID16) != 16 || len(merchantID16) != 16 {
		return [32]byte{}, newError(ErrInvalidReceipt, "invalid mandate receipt field lengths")
	}
	buf := make([]byte, 0, 1+32+33+16+8+8+16)
	buf = append(buf, 0x01)
	buf = append(buf, vaultID...)
	buf = append(buf, agentPubkey...)
	buf = append(buf, mandateID16...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], seq)
	buf = append(buf, u64[:]...)
	binary.BigEndian.PutUint64(u64[:], amount)
	buf = append(buf, u64[:]...)
	buf = append(buf, merchantID16...)
	return SumBLAKE2b256(buf), nil
}

// MandateReceipt holds the decoded fields of a verified 97-byte mandate receipt.
type MandateReceipt struct {
	Seq          uint64
	Amount       uint64
	MerchantID16 [16]byte
	Signature65  [65]byte
}

// VerifyMandateReceipt verifies a 97-byte mandate spend receipt and its Schnorr signature.
func VerifyMandateReceipt(receipt97, vaultID, agentPubkey, mandateID16, expectedMerchantID16 []byte) (*MandateReceipt, error) {
	if len(receipt97) != 97 {
		return nil, newError(ErrInvalidReceipt, "expected 97-byte mandate spend receipt")
	}
	seq := binary.BigEndian.Uint64(receipt97[0:8])
	amount := binary.BigEndian.Uint64(receipt97[8:16])
	merch := receipt97[16:32]
	sig := receipt97[32:97]
	if seq > MaxI63 {
		return nil, newError(ErrInvalidReceipt, "receipt seq exceeds 63-bit integer bound")
	}
	if amount < 1 || amount > MaxReceiptAmount {
		return nil, newError(ErrInvalidReceipt, "receipt amount outside permitted bounds")
	}
	if len(expectedMerchantID16) == 16 && subtle.ConstantTimeCompare(merch, expectedMerchantID16) != 1 {
		return nil, newError(ErrInvalidReceipt, "receipt merchant identifier mismatch")
	}
	msg, err := ReceiptSigningMessage(vaultID, agentPubkey, mandateID16, seq, amount, merch)
	if err != nil {
		return nil, err
	}
	if !VerifySchnorr(sig, msg[:], agentPubkey) {
		return nil, newError(ErrInvalidReceipt, "invalid Schnorr signature on mandate spend receipt")
	}
	out := &MandateReceipt{Seq: seq, Amount: amount}
	copy(out.MerchantID16[:], merch)
	copy(out.Signature65[:], sig)
	return out, nil
}

func appendLenFrame(dst, item []byte) []byte {
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(item)))
	dst = append(dst, u32[:]...)
	return append(dst, item...)
}

func voucherStrField(voucher map[string]any, key string) (string, error) {
	v, ok := voucher[key]
	if !ok {
		return "", newError(ErrInvalidHeader, fmt.Sprintf("missing voucher field %q", key))
	}
	switch t := v.(type) {
	case string:
		return t, nil
	case json.Number:
		return string(t), nil
	case int:
		return strconv.Itoa(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case uint64:
		return strconv.FormatUint(t, 10), nil
	default:
		return "", newError(ErrInvalidHeader, fmt.Sprintf("invalid voucher field %q", key))
	}
}

// VoucherSigningMessage computes the canonical 32-byte BLAKE2b-256 voucher signing digest.
func VoucherSigningMessage(voucher map[string]any, warrantyHeader, ap2Mandate, creditProofB64 string) ([32]byte, error) {
	wHash := sha256.Sum256([]byte(warrantyHeader))
	aHash := sha256.Sum256([]byte(ap2Mandate))
	cHash := sha256.Sum256([]byte(creditProofB64))

	rawURL, err := voucherStrField(voucher, "url")
	if err != nil {
		return [32]byte{}, err
	}
	normURL, err := NormalizeRequestURL(rawURL)
	if err != nil {
		return [32]byte{}, err
	}
	keys := []string{
		"version", "quoteId", "method", "url", "amount", "asset", "payTo",
		"payer", "nonce", "seq", "issuedAt", "expiresAt",
		"vaultId", "mandateId", "merchantId16", "receipt97Hex",
	}
	buf := make([]byte, 0, 512)
	buf = append(buf, voucherDomain...)
	for _, k := range keys {
		var val string
		if k == "url" {
			val = normURL
		} else {
			val, err = voucherStrField(voucher, k)
			if err != nil {
				return [32]byte{}, err
			}
			switch k {
			case "method":
				val = strings.ToUpper(val)
			case "payer", "vaultId", "mandateId", "merchantId16", "receipt97Hex":
				val = strings.ToLower(val)
			}
		}
		buf = appendLenFrame(buf, []byte(val))
	}
	buf = append(buf, wHash[:]...)
	buf = append(buf, aHash[:]...)
	buf = append(buf, cHash[:]...)
	return SumBLAKE2b256(buf), nil
}

// ComputeVoucherTxID returns the lowercase hex BLAKE2b-256 transaction ID of a voucher map
// with empty optional attachments, aligned with valun_core.x402_netted.compute_voucher_tx_id
// and @valun/x402 computeVoucherTxId (Drop-50 X402TX-01).
func ComputeVoucherTxID(voucher map[string]any) (string, error) {
	return ComputeVoucherTxIDWithAttachments(voucher, "", "", "")
}

// ComputeVoucherTxIDWithAttachments returns the deterministic 64-hex off-chain transaction ID
// bound strictly to BLAKE2b-256("valun/x402-netted/tx/2:" || VoucherSigningMessage(...)).
func ComputeVoucherTxIDWithAttachments(voucher map[string]any, warrantyHeader, ap2Mandate, creditProofB64 string) (string, error) {
	canonicalMsg, err := VoucherSigningMessage(voucher, warrantyHeader, ap2Mandate, creditProofB64)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 0, len(voucherTxDomain)+len(canonicalMsg))
	buf = append(buf, voucherTxDomain...)
	buf = append(buf, canonicalMsg[:]...)
	sum := SumBLAKE2b256(buf)
	return hex.EncodeToString(sum[:]), nil
}

// PaymentSignRequest supplies verified 402 quote metadata to a caller's signer callback.
type PaymentSignRequest struct {
	Requirement           map[string]any
	Resource              map[string]any
	PaymentRequired       map[string]any
	PaymentRequiredHeader string
	URL                   string
	Method                string
	AmountSats            uint64
	LatticeScale          uint64
}

// PaymentSignResult is returned by SpendConfig.SignPayment.
type PaymentSignResult struct {
	PaymentSignatureHeader string
	WarrantyHeader         string
}

// SpendConfig configures NewSpendRoundTripper.
// Zero value fails closed: MaxSpendSats == 0 blocks all requests with E_ZERO_CAP
// before touching any upstream network wire.
type SpendConfig struct {
	Base                   http.RoundTripper
	MaxSpendSats           uint64
	PerTxMaxSats           uint64
	AllowedDomains         []string
	AllowedRedirectHosts   []string
	AllowedNetworks        []string
	ExpectedAsset          string
	ExpectedLatticeScale   uint64
	ExpectedPayTo          string
	ExpectedVaultID        string
	RequirePaymentResponse bool
	SignPayment            func(PaymentSignRequest) (*PaymentSignResult, error)
	Now                    func() int64
}

// SpendRoundTripper is a fail-closed, concurrency-safe http.RoundTripper spend firewall.
type SpendRoundTripper struct {
	base                 http.RoundTripper
	maxSpendSats         uint64
	perTxMaxSats         uint64
	hasDomainAllowlist   bool
	allowedDomains       map[string]struct{}
	allowedRedirectHosts map[string]struct{}
	allowedNetworks      map[string]struct{}
	expectedAsset        string
	expectedLatticeScale uint64
	expectedPayTo        string
	expectedVaultID      string
	requirePayResp       bool
	signPayment          func(PaymentSignRequest) (*PaymentSignResult, error)
	now                  func() int64
	configErr            error

	mu        sync.Mutex
	spentSats uint64
}

// NewSpendRoundTripper constructs a fail-closed SpendRoundTripper wrapping cfg.Base
// (defaulting to http.DefaultTransport). A zero MaxSpendSats fails closed with
// E_ZERO_CAP before touching any upstream wire.
func NewSpendRoundTripper(cfg SpendConfig) *SpendRoundTripper {
	base := cfg.Base
	if base == nil {
		base = http.DefaultTransport
	}
	effPerTx := cfg.PerTxMaxSats
	if effPerTx == 0 || effPerTx > cfg.MaxSpendSats {
		effPerTx = cfg.MaxSpendSats
	}
	asset := cfg.ExpectedAsset
	if strings.TrimSpace(asset) == "" {
		asset = X402AssetBTCSat
	}
	scale := cfg.ExpectedLatticeScale
	if scale == 0 {
		scale = 1
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().Unix() }
	}
	rt := &SpendRoundTripper{
		base:                 base,
		maxSpendSats:         cfg.MaxSpendSats,
		perTxMaxSats:         effPerTx,
		expectedAsset:        asset,
		expectedLatticeScale: scale,
		expectedPayTo:        cfg.ExpectedPayTo,
		expectedVaultID:      strings.ToLower(strings.TrimSpace(cfg.ExpectedVaultID)),
		requirePayResp:       cfg.RequirePaymentResponse,
		signPayment:          cfg.SignPayment,
		now:                  nowFn,
		allowedRedirectHosts: make(map[string]struct{}),
		allowedNetworks:      make(map[string]struct{}),
	}
	if cfg.MaxSpendSats > MaxI63 || effPerTx > MaxI63 || scale > MaxI63 {
		rt.configErr = newError(ErrInvalidConfig, "configured cap or latticeScale exceeds 63-bit integer bound")
	}
	if len(cfg.AllowedDomains) > 0 {
		rt.hasDomainAllowlist = true
		rt.allowedDomains = make(map[string]struct{}, len(cfg.AllowedDomains))
		for _, d := range cfg.AllowedDomains {
			norm, err := NormalizeDomain(d)
			if err != nil {
				rt.configErr = err
				break
			}
			rt.allowedDomains[norm] = struct{}{}
		}
	}
	for _, h := range cfg.AllowedRedirectHosts {
		rt.allowedRedirectHosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	if len(cfg.AllowedNetworks) > 0 {
		for _, n := range cfg.AllowedNetworks {
			rt.allowedNetworks[n] = struct{}{}
		}
	} else {
		rt.allowedNetworks[DefaultOfflineNetwork] = struct{}{}
	}
	return rt
}

// MaxSpendSats returns the configured total spend ceiling in satoshis.
func (rt *SpendRoundTripper) MaxSpendSats() uint64 { return rt.maxSpendSats }

// PerTxMaxSats returns the effective per-transaction spend ceiling in satoshis.
func (rt *SpendRoundTripper) PerTxMaxSats() uint64 { return rt.perTxMaxSats }

// SpentSats returns total satoshis committed (irrevocable once signed retries hit the wire).
func (rt *SpendRoundTripper) SpentSats() uint64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.spentSats
}

// RemainingSats returns MaxSpendSats - SpentSats.
func (rt *SpendRoundTripper) RemainingSats() uint64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.maxSpendSats - rt.spentSats
}

func (rt *SpendRoundTripper) assertNetworkAllowed(network string) error {
	trimmed := strings.TrimSpace(network)
	if trimmed == "" {
		return newError(ErrMainnetBlocked, "missing settlement network identifier")
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "mainnet") || strings.HasPrefix(low, bitcoinMainnetBIP22) {
		return newError(ErrMainnetBlocked, "mainnet settlement network is blocked by default")
	}
	if _, ok := rt.allowedNetworks[trimmed]; !ok {
		return newError(ErrUnsupportedNetwork, "unsupported or unpinned settlement network")
	}
	return nil
}

func isRedirectStatus(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

// CheckRedirect can be assigned to http.Client.CheckRedirect to enforce the same
// redirect-pinning policy outside RoundTrip.
func (rt *SpendRoundTripper) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) > MaxRedirectHops {
		return newError(ErrCrossHostRedirect, "maximum redirect hop count exceeded")
	}
	prev := via[len(via)-1]
	curNorm, err := NormalizeRequestURL(prev.URL.String())
	if err != nil {
		return err
	}
	carrying := prev.Header.Get(HeaderPaymentSignature) != "" || req.Header.Get(HeaderPaymentSignature) != ""
	_, sameOrigin, err := CheckRedirectOrigin(curNorm, req.URL.String(), rt.allowedRedirectHosts, carrying)
	if err != nil {
		return err
	}
	if !sameOrigin {
		req.Header.Del(HeaderPaymentSignature)
		req.Header.Del(HeaderValunWarranty)
	}
	return nil
}

// RoundTrip executes req under fail-closed $0 default cap, domain allowlist,
// redirect-pinning, and exact uint64 x402 V2 spend enforcement.
func (rt *SpendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, newError(ErrInvalidURL, "request and request URL are required")
	}
	if rt.maxSpendSats == 0 || rt.perTxMaxSats == 0 {
		return nil, newError(ErrZeroCap, "request blocked by fail-closed 0-sat spend cap; set MaxSpendSats > 0 explicitly")
	}
	if rt.configErr != nil {
		return nil, rt.configErr
	}

	currentURL, err := NormalizeRequestURL(req.URL.String())
	if err != nil {
		return nil, err
	}
	parsedCur, _ := url.Parse(currentURL)
	if rt.hasDomainAllowlist {
		normHost, err := NormalizeDomain(parsedCur.Hostname())
		if err != nil {
			return nil, err
		}
		if _, ok := rt.allowedDomains[normHost]; !ok {
			return nil, newError(ErrDomainDenied, fmt.Sprintf("target host %q is not in AllowedDomains", normHost))
		}
	}

	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}

	method := strings.ToUpper(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	carryingInit := req.Header.Get(HeaderPaymentSignature) != ""
	headers := req.Header.Clone()

	var resp *http.Response
	for hop := 0; hop <= MaxRedirectHops; hop++ {
		outReq := req.Clone(req.Context())
		u, err := url.Parse(currentURL)
		if err != nil {
			return nil, err
		}
		outReq.URL = u
		outReq.Host = u.Host
		outReq.Method = method
		outReq.Header = headers.Clone()
		if method != http.MethodGet && method != http.MethodHead && bodyBytes != nil {
			outReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			outReq.ContentLength = int64(len(bodyBytes))
		} else {
			outReq.Body = nil
			outReq.ContentLength = 0
		}

		resp, err = rt.base.RoundTrip(outReq)
		if err != nil {
			return nil, err
		}
		if !isRedirectStatus(resp.StatusCode) {
			break
		}
		_ = resp.Body.Close()
		if hop == MaxRedirectHops {
			return nil, newError(ErrCrossHostRedirect, "maximum redirect hop count exceeded")
		}
		carrying := carryingInit || headers.Get(HeaderPaymentSignature) != ""
		targetNorm, sameOrigin, rErr := CheckRedirectOrigin(currentURL, resp.Header.Get("Location"), rt.allowedRedirectHosts, carrying)
		if rErr != nil {
			return nil, rErr
		}
		if !sameOrigin || targetNorm != currentURL {
			headers.Del(HeaderPaymentSignature)
			headers.Del(HeaderValunWarranty)
		}
		currentURL = targetNorm
		if resp.StatusCode == http.StatusSeeOther && method != http.MethodGet && method != http.MethodHead {
			method = http.MethodGet
			bodyBytes = nil
		}
	}

	if resp.StatusCode != http.StatusPaymentRequired {
		return resp, nil
	}
	prHeader := resp.Header.Get(HeaderPaymentRequired)
	if prHeader == "" {
		return resp, nil
	}

	prObj, err := DecodePaymentRequired(prHeader)
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	resObj := prObj["resource"].(map[string]any)
	quotedURL, err := NormalizeRequestURL(resObj["url"].(string))
	if err != nil || quotedURL != currentURL {
		_ = resp.Body.Close()
		return nil, newError(ErrURLMismatch, "PAYMENT-REQUIRED resource.url does not match requested URL")
	}

	var chosen map[string]any
	for _, item := range prObj["accepts"].([]any) {
		m := item.(map[string]any)
		if s, ok := m["scheme"].(string); ok && s == X402Scheme {
			chosen = m
			break
		}
	}
	if chosen == nil {
		_ = resp.Body.Close()
		return nil, newError(ErrUnsupportedScheme, "server does not accept valun-netted payment scheme")
	}
	netStr, _ := chosen["network"].(string)
	if err := rt.assertNetworkAllowed(netStr); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	amount, err := ParseAmount(chosen["amount"])
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	assetStr, _ := chosen["asset"].(string)
	if assetStr != rt.expectedAsset {
		_ = resp.Body.Close()
		return nil, newError(ErrAssetMismatch, "quoted asset does not match pinned ExpectedAsset")
	}
	payToStr, _ := chosen["payTo"].(string)
	if rt.expectedPayTo != "" && payToStr != rt.expectedPayTo {
		_ = resp.Body.Close()
		return nil, newError(ErrPayToMismatch, "quoted payTo does not match pinned ExpectedPayTo")
	}
	extra, _ := chosen["extra"].(map[string]any)
	if extra != nil {
		if qMeth, ok := extra["method"].(string); ok && !strings.EqualFold(qMeth, method) {
			_ = resp.Body.Close()
			return nil, newError(ErrMethodMismatch, "quoted HTTP method does not match request method")
		}
		if rawExp, exists := extra["expiresAt"]; exists {
			exp, ok := jsonInt64(rawExp)
			if !ok || rt.now() > exp {
				_ = resp.Body.Close()
				return nil, newError(ErrQuoteExpired, "payment quote has expired")
			}
		}
		if rt.expectedVaultID != "" {
			qVault, _ := extra["vaultId"].(string)
			if !strings.EqualFold(qVault, rt.expectedVaultID) {
				_ = resp.Body.Close()
				return nil, newError(ErrVaultMismatch, "quoted vaultId does not match pinned ExpectedVaultID")
			}
		}
		if rawScale, exists := extra["latticeScale"]; exists {
			var quotedScale uint64
			if s, ok := rawScale.(string); ok {
				quotedScale, err = ParseAmountString(s)
				if err != nil {
					_ = resp.Body.Close()
					return nil, newError(ErrLatticeScaleMismatch, "invalid quoted latticeScale")
				}
			} else if iv, ok := jsonInt64(rawScale); ok && iv >= 1 {
				quotedScale = uint64(iv)
			} else {
				_ = resp.Body.Close()
				return nil, newError(ErrLatticeScaleMismatch, "invalid quoted latticeScale")
			}
			if quotedScale != rt.expectedLatticeScale {
				_ = resp.Body.Close()
				return nil, newError(ErrLatticeScaleMismatch, "quoted latticeScale does not match pinned ExpectedLatticeScale")
			}
		}
	}
	if amount > MaxI63/rt.expectedLatticeScale {
		_ = resp.Body.Close()
		return nil, newError(ErrAmountRange, "scaled payment amount exceeds 63-bit integer bound")
	}

	// Atomically reserve exact uint64 spend before invoking SignPayment.
	rt.mu.Lock()
	if amount > rt.perTxMaxSats {
		rt.mu.Unlock()
		_ = resp.Body.Close()
		return nil, newError(ErrPerTxCap, fmt.Sprintf("quoted amount %d exceeds per-transaction cap %d", amount, rt.perTxMaxSats))
	}
	if amount > rt.maxSpendSats-rt.spentSats {
		rt.mu.Unlock()
		_ = resp.Body.Close()
		return nil, newError(ErrCapExceeded, fmt.Sprintf("quoted amount %d exceeds remaining spend cap %d", amount, rt.maxSpendSats-rt.spentSats))
	}
	rt.spentSats += amount
	rt.mu.Unlock()

	rollback := func() {
		rt.mu.Lock()
		rt.spentSats -= amount
		rt.mu.Unlock()
	}

	if rt.signPayment == nil {
		rollback()
		_ = resp.Body.Close()
		return nil, newError(ErrNoPaymentSigner, "payment authorized by cap policy, but SignPayment callback is nil")
	}
	signed, err := rt.signPayment(PaymentSignRequest{
		Requirement:           chosen,
		Resource:              resObj,
		PaymentRequired:       prObj,
		PaymentRequiredHeader: prHeader,
		URL:                   currentURL,
		Method:                method,
		AmountSats:            amount,
		LatticeScale:          rt.expectedLatticeScale,
	})
	if err != nil || signed == nil || strings.TrimSpace(signed.PaymentSignatureHeader) == "" {
		rollback()
		_ = resp.Body.Close()
		if err != nil {
			return nil, wrapError(ErrSigningFailed, "SignPayment callback failed", err)
		}
		return nil, newError(ErrSigningFailed, "SignPayment returned empty PaymentSignatureHeader")
	}
	_ = resp.Body.Close()

	// Point of no return: signed voucher hits the wire; spend remains committed
	// even if the upstream returns 5xx, times out, or emits a redirect.
	retryReq := req.Clone(req.Context())
	retryU, _ := url.Parse(currentURL)
	retryReq.URL = retryU
	retryReq.Host = retryU.Host
	retryReq.Method = method
	retryHeaders := headers.Clone()
	retryHeaders.Set(HeaderPaymentSignature, signed.PaymentSignatureHeader)
	if signed.WarrantyHeader != "" {
		retryHeaders.Set(HeaderValunWarranty, signed.WarrantyHeader)
	}
	retryReq.Header = retryHeaders
	if method != http.MethodGet && method != http.MethodHead && bodyBytes != nil {
		retryReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		retryReq.ContentLength = int64(len(bodyBytes))
	} else {
		retryReq.Body = nil
		retryReq.ContentLength = 0
	}

	retryResp, err := rt.base.RoundTrip(retryReq)
	if err != nil {
		return nil, err
	}
	if isRedirectStatus(retryResp.StatusCode) {
		_ = retryResp.Body.Close()
		return nil, newError(ErrCrossHostRedirect, "blocked redirect while carrying PAYMENT-SIGNATURE")
	}
	if prResp := retryResp.Header.Get(HeaderPaymentResponse); prResp != "" {
		prRespObj, err := DecodePaymentResponse(prResp)
		if err != nil {
			_ = retryResp.Body.Close()
			return nil, err
		}
		if retryResp.StatusCode >= 200 && retryResp.StatusCode < 300 {
			if ok, _ := prRespObj["success"].(bool); !ok {
				_ = retryResp.Body.Close()
				return nil, newError(ErrPaymentRejected, "server reported payment failure inside 2xx PAYMENT-RESPONSE")
			}
		}
	} else if rt.requirePayResp && retryResp.StatusCode >= 200 && retryResp.StatusCode < 300 {
		_ = retryResp.Body.Close()
		return nil, newError(ErrMissingPaymentResponse, "server returned 2xx without mandatory PAYMENT-RESPONSE header")
	}
	return retryResp, nil
}
