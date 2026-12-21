package valun_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	valun "github.com/fitzss/valun-go"
)

type vectorDoc struct {
	Schema          string         `json:"schema"`
	ProtocolVersion string         `json:"protocol_version"`
	Constants       map[string]any `json:"constants"`
	Summary         map[string]any `json:"summary"`
	Suites          vectorSuites   `json:"suites"`
}

type vectorSuites struct {
	JCS           []jcsVector    `json:"jcs_canonicalization"`
	HTTPHeaders   []httpVector   `json:"http_strict_headers"`
	DomainURLRed  []netVector    `json:"domain_url_redirect"`
	DenialReceipt []denialVector `json:"denial_receipt_schnorr"`
	ProofFragment []proofVector  `json:"proof_fragment_v1z"`
	X402          []x402Vector   `json:"x402_v2_wire"`
}

type jcsVector struct {
	ID                     string `json:"id"`
	Parity                 string `json:"parity"`
	Expected               string `json:"expected"`
	GoExpected             string `json:"go_expected"`
	InputJSON              string `json:"input_json"`
	ExpectedCanonical      string `json:"expected_canonical"`
	ExpectedSHA256         string `json:"expected_sha256"`
	RFC8785Delta           bool   `json:"rfc8785_delta"`
	ExpectedRFC8785UTF16BE string `json:"expected_rfc8785_utf16be"`
}

type httpVector struct {
	ID                    string `json:"id"`
	Expected              string `json:"expected"`
	RawLen                int    `json:"raw_len"`
	RawSHA256             string `json:"raw_sha256"`
	RawBase64             string `json:"raw_base64"`
	ExpectedConsumedBytes int    `json:"expected_consumed_bytes"`
}

type netVector struct {
	ID                   string   `json:"id"`
	Kind                 string   `json:"kind"`
	Parity               string   `json:"parity"`
	Input                string   `json:"input"`
	Expected             any      `json:"expected"`
	GoExpected           any      `json:"go_expected"`
	ExpectedNormalized   string   `json:"expected_normalized"`
	Status               int      `json:"status"`
	OriginURL            string   `json:"origin_url"`
	Location             string   `json:"location"`
	AllowedRedirectHosts []string `json:"allowed_redirect_hosts"`
	CarryingPayment      bool     `json:"carrying_payment"`
}

type denialVector struct {
	ID                   string         `json:"id"`
	Parity               string         `json:"parity"`
	Expected             string         `json:"expected"`
	GoExpected           string         `json:"go_expected"`
	PubkeyHex            string         `json:"pubkey_hex"`
	ExpectedCanonicalJCS string         `json:"expected_canonical_jcs"`
	ExpectedDigestHex    string         `json:"expected_digest_hex"`
	Receipt              map[string]any `json:"receipt"`
}

type proofVector struct {
	ID                      string `json:"id"`
	Parity                  string `json:"parity"`
	Expected                string `json:"expected"`
	GoExpected              string `json:"go_expected"`
	ExpectedCode            string `json:"expected_code"`
	Input                   string `json:"input"`
	ExpectedCanonicalLen    int    `json:"expected_canonical_len"`
	ExpectedCanonicalSHA256 string `json:"expected_canonical_sha256"`
}

type x402Vector struct {
	ID                    string         `json:"id"`
	Kind                  string         `json:"kind"`
	Parity                string         `json:"parity"`
	Expected              string         `json:"expected"`
	GoExpected            string         `json:"go_expected"`
	Input                 any            `json:"input"`
	HeaderB64             string         `json:"header_b64"`
	ExpectedAmount        string         `json:"expected_amount"`
	ExpectedURL           string         `json:"expected_url"`
	ExpectedReceiptMsgHex string         `json:"expected_receipt_msg_hex"`
	ExpectedVoucherMsgHex string         `json:"expected_voucher_msg_hex"`
	ExpectedTxIDHex       string         `json:"expected_tx_id_hex"`
	PayerPubkeyHex        string         `json:"payer_pubkey_hex"`
	VaultIDHex            string         `json:"vault_id_hex"`
	MandateIDHex          string         `json:"mandate_id_hex"`
	MerchantID16Hex       string         `json:"merchant_id16_hex"`
	Payload               map[string]any `json:"payload"`
	GoExpectedB64         string         `json:"go_expected_b64"`
	Seq                   int64          `json:"seq"`
	PredicateHash         string         `json:"predicate_hash"`
}

func loadVectors(t *testing.T) vectorDoc {
	t.Helper()
	candidates := []string{}
	if envPath := os.Getenv("VALUN_CONFORMANCE_VECTORS"); envPath != "" {
		candidates = append(candidates, envPath)
	}
	candidates = append(
		candidates,
		filepath.Join("testdata", "valun_v1_conformance_vectors.json"),
		filepath.Join("..", "vectors", "valun_v1_conformance_vectors.json"),
	)
	var raw []byte
	var lastErr error
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			raw = b
			break
		}
		lastErr = err
	}
	if raw == nil {
		if os.IsNotExist(lastErr) {
			t.Skipf("conformance vector fixture not bundled in standalone copy (%v); set VALUN_CONFORMANCE_VECTORS or copy vectors/ into testdata/", lastErr)
		}
		t.Fatalf("read vectors: %v", lastErr)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc vectorDoc
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc
}

func TestConformanceJCS(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.JCS {
		t.Run(v.ID, func(t *testing.T) {
			exp := v.GoExpected
			if exp == "" {
				exp = v.Expected
			}
			got, err := valun.CanonicalizeJSON([]byte(v.InputJSON))
			if exp == "accept" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if string(got) != v.ExpectedCanonical {
					t.Fatalf("canonical mismatch: got %q want %q", string(got), v.ExpectedCanonical)
				}
				sum := sha256.Sum256(got)
				if hex.EncodeToString(sum[:]) != v.ExpectedSHA256 {
					t.Fatalf("sha256 mismatch: got %x want %s", sum, v.ExpectedSHA256)
				}
				if v.RFC8785Delta {
					strict, sErr := valun.CanonicalizeJSONStrictRFC8785([]byte(v.InputJSON))
					if sErr != nil {
						t.Fatalf("strict RFC8785 error: %v", sErr)
					}
					if string(strict) != v.ExpectedRFC8785UTF16BE {
						t.Fatalf("strict RFC8785 mismatch: got %q want %q", string(strict), v.ExpectedRFC8785UTF16BE)
					}
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection, got %q", string(got))
				}
			}
		})
	}
}

func TestConformanceStrictHTTPHeaders(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.HTTPHeaders {
		t.Run(v.ID, func(t *testing.T) {
			raw, err := base64.StdEncoding.DecodeString(v.RawBase64)
			if err != nil {
				t.Fatalf("base64 decode: %v", err)
			}
			if len(raw) != v.RawLen {
				t.Fatalf("raw_len mismatch: %d != %d", len(raw), v.RawLen)
			}
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != v.RawSHA256 {
				t.Fatalf("raw_sha256 mismatch")
			}
			consumed, vErr := valun.ValidateStrictHTTPHeaders(raw)
			if v.Expected == "accept" {
				if vErr != nil {
					t.Fatalf("unexpected error: %v", vErr)
				}
				if len(consumed) != v.ExpectedConsumedBytes {
					t.Fatalf("consumed bytes mismatch: got %d want %d", len(consumed), v.ExpectedConsumedBytes)
				}
			} else {
				if vErr == nil {
					t.Fatalf("expected rejection, got %d consumed bytes", len(consumed))
				}
			}
		})
	}
}

func TestConformanceDomainURLRedirect(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.DomainURLRed {
		t.Run(v.ID, func(t *testing.T) {
			switch v.Kind {
			case "domain":
				exp, _ := v.Expected.(string)
				got, err := valun.NormalizeDomain(v.Input)
				if exp == "accept" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if got != v.ExpectedNormalized {
						t.Fatalf("got %q want %q", got, v.ExpectedNormalized)
					}
				} else if err == nil {
					t.Fatalf("expected domain rejection, got %q", got)
				}
			case "loopback":
				want, _ := v.GoExpected.(bool)
				got := valun.IsLoopbackHost(v.Input)
				if got != want {
					t.Fatalf("IsLoopbackHost(%q) = %v want %v", v.Input, got, want)
				}
			case "url":
				exp, _ := v.GoExpected.(string)
				got, err := valun.NormalizeRequestURL(v.Input)
				if exp == "accept" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if v.ExpectedNormalized != "" && got != v.ExpectedNormalized {
						t.Fatalf("got %q want %q", got, v.ExpectedNormalized)
					}
				} else if err == nil {
					t.Fatalf("expected URL rejection, got %q", got)
				}
			case "redirect":
				pinned := make(map[string]struct{}, len(v.AllowedRedirectHosts))
				for _, h := range v.AllowedRedirectHosts {
					pinned[strings.ToLower(h)] = struct{}{}
				}
				_, _, err := valun.CheckRedirectOrigin(v.OriginURL, v.Location, pinned, v.CarryingPayment)
				if err == nil || valun.ErrorCode(err) != valun.ErrCrossHostRedirect {
					t.Fatalf("expected E_CROSS_HOST_REDIRECT, got %v", err)
				}
			default:
				t.Fatalf("unknown kind %q", v.Kind)
			}
		})
	}
}

func TestConformanceDenialReceipts(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.DenialReceipt {
		t.Run(v.ID, func(t *testing.T) {
			exp := v.GoExpected
			if exp == "" {
				exp = v.Expected
			}
			ok := valun.VerifyDenialReceipt(v.Receipt, v.PubkeyHex)
			if exp == "accept" {
				if !ok {
					t.Fatalf("expected valid denial receipt")
				}
				if v.ExpectedCanonicalJCS != "" {
					unsigned := make(map[string]any, len(v.Receipt)-1)
					for k, val := range v.Receipt {
						if k != "signature" {
							unsigned[k] = val
						}
					}
					canon, err := valun.CanonicalizeValue(unsigned)
					if err != nil {
						t.Fatalf("canonicalize: %v", err)
					}
					if string(canon) != v.ExpectedCanonicalJCS {
						t.Fatalf("jcs mismatch: got %q want %q", string(canon), v.ExpectedCanonicalJCS)
					}
					dig, err := valun.DomainDigest(valun.DenialReceiptSchema, canon)
					if err != nil || hex.EncodeToString(dig[:]) != v.ExpectedDigestHex {
						t.Fatalf("digest mismatch: got %x want %s err=%v", dig, v.ExpectedDigestHex, err)
					}
				}
			} else if ok {
				t.Fatalf("expected invalid denial receipt")
			}
		})
	}
}

func TestConformanceProofFragments(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.ProofFragment {
		t.Run(v.ID, func(t *testing.T) {
			exp := v.GoExpected
			if exp == "" {
				exp = v.Expected
			}
			obj, err := valun.VerifyProofFragment(v.Input)
			if exp == "accept" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				canon, cErr := valun.CanonicalizeValue(obj)
				if cErr != nil {
					t.Fatalf("canonicalize: %v", cErr)
				}
				if len(canon) != v.ExpectedCanonicalLen {
					t.Fatalf("len mismatch: got %d want %d", len(canon), v.ExpectedCanonicalLen)
				}
				sum := sha256.Sum256(canon)
				if hex.EncodeToString(sum[:]) != v.ExpectedCanonicalSHA256 {
					t.Fatalf("sha256 mismatch: got %x want %s", sum, v.ExpectedCanonicalSHA256)
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection, got object %v", obj)
				}
				if v.ExpectedCode == valun.ErrBundleTooLarge && valun.ErrorCode(err) != valun.ErrBundleTooLarge {
					t.Fatalf("expected E_BUNDLE_TOO_LARGE, got %v", err)
				}
				if v.ExpectedCode == valun.ErrQueryLeakForbidden && valun.ErrorCode(err) != valun.ErrQueryLeakForbidden {
					t.Fatalf("expected E_QUERY_LEAK_FORBIDDEN, got %v", err)
				}
			}
		})
	}
}

func TestConformanceX402(t *testing.T) {
	doc := loadVectors(t)
	for _, v := range doc.Suites.X402 {
		t.Run(v.ID, func(t *testing.T) {
			exp := v.GoExpected
			if exp == "" {
				exp = v.Expected
			}
			switch v.Kind {
			case "amount":
				got, err := valun.ParseAmount(v.Input)
				if exp == "accept" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if want, ok := v.Input.(string); ok {
						if got == 0 || want == "" {
							t.Fatalf("bad parsed amount %d", got)
						}
					}
				} else if err == nil {
					t.Fatalf("expected amount rejection, got %d", got)
				}
			case "payment_required":
				obj, err := valun.DecodePaymentRequired(v.HeaderB64)
				if exp == "accept" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					acc := obj["accepts"].([]any)[0].(map[string]any)
					if acc["amount"] != v.ExpectedAmount {
						t.Fatalf("amount mismatch: got %v want %s", acc["amount"], v.ExpectedAmount)
					}
				} else if err == nil {
					t.Fatalf("expected PAYMENT-REQUIRED rejection")
				}
			case "payment_signature":
				env, err := valun.DecodePaymentSignature(v.HeaderB64)
				if exp == "accept" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					voucher := env["payload"].(map[string]any)["voucher"].(map[string]any)
					pk, _ := hex.DecodeString(v.PayerPubkeyHex)
					vaultID, _ := hex.DecodeString(v.VaultIDHex)
					mid, _ := hex.DecodeString(v.MandateIDHex)
					merch, _ := hex.DecodeString(v.MerchantID16Hex)
					vMsg, err := valun.VoucherSigningMessage(voucher, "", "", "")
					if err != nil || hex.EncodeToString(vMsg[:]) != v.ExpectedVoucherMsgHex {
						t.Fatalf("voucher msg mismatch: got %x want %s err=%v", vMsg, v.ExpectedVoucherMsgHex, err)
					}
					vSig, _ := hex.DecodeString(voucher["signatureHex"].(string))
					if !valun.VerifySchnorr(vSig, vMsg[:], pk) {
						t.Fatalf("voucher signature failed")
					}
					r97, _ := hex.DecodeString(voucher["receipt97Hex"].(string))
					rcpt, err := valun.VerifyMandateReceipt(r97, vaultID, pk, mid, merch)
					if err != nil || rcpt.Seq != 1 || rcpt.Amount != 100 {
						t.Fatalf("receipt verification failed: %+v err=%v", rcpt, err)
					}
					rMsg, err := valun.ReceiptSigningMessage(vaultID, pk, mid, rcpt.Seq, rcpt.Amount, merch)
					if err != nil || hex.EncodeToString(rMsg[:]) != v.ExpectedReceiptMsgHex {
						t.Fatalf("receipt msg mismatch: got %x want %s err=%v", rMsg, v.ExpectedReceiptMsgHex, err)
					}
					txID, err := valun.ComputeVoucherTxID(voucher)
					if err != nil || txID != v.ExpectedTxIDHex {
						t.Fatalf("txId mismatch: got %s want %s err=%v", txID, v.ExpectedTxIDHex, err)
					}
				} else {
					rejected := err != nil
					if !rejected {
						voucher := env["payload"].(map[string]any)["voucher"].(map[string]any)
						pk, _ := hex.DecodeString(v.PayerPubkeyHex)
						vaultID, _ := hex.DecodeString(v.VaultIDHex)
						mid, _ := hex.DecodeString(v.MandateIDHex)
						merch, _ := hex.DecodeString(v.MerchantID16Hex)
						vMsg, mErr := valun.VoucherSigningMessage(voucher, "", "", "")
						vSig, sErr := hex.DecodeString(voucher["signatureHex"].(string))
						if mErr != nil || sErr != nil || !valun.VerifySchnorr(vSig, vMsg[:], pk) {
							rejected = true
						} else {
							r97, rErr := hex.DecodeString(voucher["receipt97Hex"].(string))
							if rErr != nil {
								rejected = true
							} else if _, vrErr := valun.VerifyMandateReceipt(r97, vaultID, pk, mid, merch); vrErr != nil {
								rejected = true
							}
						}
					}
					if !rejected {
						t.Fatalf("expected PAYMENT-SIGNATURE tamper rejection")
					}
				}
			case "x402_header_encoding":
				got, err := valun.EncodeX402Header(v.Payload)
				if err != nil || got != v.GoExpectedB64 {
					t.Fatalf("got %q want %q err=%v", got, v.GoExpectedB64, err)
				}
			case "mandate_seq":
				err := valun.CheckMandateSeq(v.Seq, v.PredicateHash)
				if exp == "accept" && err != nil {
					t.Fatalf("expected seq=%d accepted, got %v", v.Seq, err)
				}
				if exp == "reject" && (err == nil || valun.ErrorCode(err) != valun.ErrMandateSeqBounds) {
					t.Fatalf("expected E_MANDATE_SEQ_BOUNDS for seq=%d, got %v", v.Seq, err)
				}
			default:
				t.Fatalf("unknown x402 kind %q", v.Kind)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func make402Response(t *testing.T, urlStr, amount, network string, latticeScale int64) *http.Response {
	t.Helper()
	pr, err := valun.EncodeX402Header(map[string]any{
		"x402Version": 2,
		"resource":    map[string]any{"url": urlStr},
		"accepts": []any{
			map[string]any{
				"scheme":  valun.X402Scheme,
				"network": network,
				"amount":  amount,
				"asset":   valun.X402AssetBTCSat,
				"payTo":   "merchant:test",
				"extra": map[string]any{
					"quoteId":      strings.Repeat("cc", 32),
					"vaultId":      strings.Repeat("aa", 32),
					"latticeScale": latticeScale,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("encode 402: %v", err)
	}
	h := make(http.Header)
	h.Set(valun.HeaderPaymentRequired, pr)
	return &http.Response{StatusCode: http.StatusPaymentRequired, Header: h, Body: io.NopCloser(strings.NewReader(""))}
}

func TestSpendRoundTripperFirewall(t *testing.T) {
	t.Run("zero_cap_fails_closed_before_wire", func(t *testing.T) {
		var wireCalls atomic.Int32
		rt := valun.NewSpendRoundTripper(valun.SpendConfig{
			Base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				wireCalls.Add(1)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			}),
		})
		req, _ := http.NewRequest(http.MethodGet, "https://merchant.example/data", nil)
		_, err := rt.RoundTrip(req)
		if valun.ErrorCode(err) != valun.ErrZeroCap {
			t.Fatalf("expected E_ZERO_CAP, got %v", err)
		}
		if wireCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream wire calls, got %d", wireCalls.Load())
		}
	})

	t.Run("allowed_domains_and_homoglyph_blocked_before_wire", func(t *testing.T) {
		var wireCalls atomic.Int32
		rt := valun.NewSpendRoundTripper(valun.SpendConfig{
			MaxSpendSats:   500,
			AllowedDomains: []string{"api.merchant.example"},
			Base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				wireCalls.Add(1)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			}),
		})
		for _, badURL := range []string{"https://evil.example/pay", "https://api.merchant.example./pay"} {
			req, _ := http.NewRequest(http.MethodPost, badURL, nil)
			if _, err := rt.RoundTrip(req); err == nil {
				t.Fatalf("expected block for %s", badURL)
			}
		}
		if wireCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream wire calls, got %d", wireCalls.Load())
		}
	})

	t.Run("per_tx_cap_total_cap_and_irrevocable_5xx", func(t *testing.T) {
		var retryCalls atomic.Int32
		rt := valun.NewSpendRoundTripper(valun.SpendConfig{
			MaxSpendSats:   100,
			PerTxMaxSats:   60,
			AllowedDomains: []string{"merchant.example"},
			SignPayment: func(r valun.PaymentSignRequest) (*valun.PaymentSignResult, error) {
				if r.AmountSats == 13 {
					return nil, errors.New("pre-wire sign abort")
				}
				return &valun.PaymentSignResult{PaymentSignatureHeader: "e30="}, nil
			},
			Base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get(valun.HeaderPaymentSignature) == "" {
					amt := req.Header.Get("X-Test-Amount")
					return make402Response(t, "https://merchant.example/pay", amt, valun.DefaultOfflineNetwork, 1), nil
				}
				retryCalls.Add(1)
				if req.Header.Get("X-Test-503") == "1" {
					return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("err"))}, nil
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("paid"))}, nil
			}),
		})

		// Pre-wire signer error rolls back spend cleanly.
		reqFailSign, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", strings.NewReader("{}"))
		reqFailSign.Header.Set("X-Test-Amount", "13")
		if _, err := rt.RoundTrip(reqFailSign); valun.ErrorCode(err) != valun.ErrSigningFailed {
			t.Fatalf("expected E_SIGNING_FAILED, got %v", err)
		}
		if rt.SpentSats() != 0 {
			t.Fatalf("expected rollback to 0, got %d", rt.SpentSats())
		}

		// Per-tx cap violation (61 > 60).
		reqBig, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		reqBig.Header.Set("X-Test-Amount", "61")
		if _, err := rt.RoundTrip(reqBig); valun.ErrorCode(err) != valun.ErrPerTxCap {
			t.Fatalf("expected E_PER_TX_CAP, got %v", err)
		}

		// 60 sats succeeds.
		reqOK, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		reqOK.Header.Set("X-Test-Amount", "60")
		resp, err := rt.RoundTrip(reqOK)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("expected 200, got %v err=%v", resp, err)
		}
		_ = resp.Body.Close()

		// 30 sats hits 503 after wire send -> stays irrevocably committed (90 spent).
		req503, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		req503.Header.Set("X-Test-Amount", "30")
		req503.Header.Set("X-Test-503", "1")
		resp503, err := rt.RoundTrip(req503)
		if err != nil || resp503.StatusCode != 503 {
			t.Fatalf("expected 503, got %v err=%v", resp503, err)
		}
		_ = resp503.Body.Close()
		if rt.SpentSats() != 90 || rt.RemainingSats() != 10 {
			t.Fatalf("expected spent=90 rem=10, got %d / %d", rt.SpentSats(), rt.RemainingSats())
		}

		// 11 sats exceeds remaining 10 -> E_CAP_EXCEEDED.
		reqOver, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		reqOver.Header.Set("X-Test-Amount", "11")
		if _, err := rt.RoundTrip(reqOver); valun.ErrorCode(err) != valun.ErrCapExceeded {
			t.Fatalf("expected E_CAP_EXCEEDED, got %v", err)
		}
		if retryCalls.Load() != 2 {
			t.Fatalf("expected exactly 2 signed wire retries, got %d", retryCalls.Load())
		}
	})

	t.Run("cross_host_307_and_308_redirects_blocked", func(t *testing.T) {
		for _, code := range []int{307, 308} {
			rt := valun.NewSpendRoundTripper(valun.SpendConfig{
				MaxSpendSats: 100,
				Base: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					h := make(http.Header)
					h.Set("Location", "https://evil.example/pay")
					return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
				}),
			})
			req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
			if _, err := rt.RoundTrip(req); valun.ErrorCode(err) != valun.ErrCrossHostRedirect {
				t.Fatalf("status %d: expected E_CROSS_HOST_REDIRECT, got %v", code, err)
			}
		}
	})

	t.Run("lattice_scale_inflation_and_mainnet_blocked", func(t *testing.T) {
		rt := valun.NewSpendRoundTripper(valun.SpendConfig{
			MaxSpendSats:         100,
			ExpectedLatticeScale: 1,
			Base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("X-Mainnet") == "1" {
					return make402Response(t, "https://merchant.example/pay", "10", "valun:btc-mainnet", 1), nil
				}
				return make402Response(t, "https://merchant.example/pay", "10", valun.DefaultOfflineNetwork, 100), nil
			}),
		})
		rScale, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		if _, err := rt.RoundTrip(rScale); valun.ErrorCode(err) != valun.ErrLatticeScaleMismatch {
			t.Fatalf("expected E_LATTICE_SCALE_MISMATCH, got %v", err)
		}
		rMain, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
		rMain.Header.Set("X-Mainnet", "1")
		if _, err := rt.RoundTrip(rMain); valun.ErrorCode(err) != valun.ErrMainnetBlocked {
			t.Fatalf("expected E_MAINNET_BLOCKED, got %v", err)
		}
	})

	t.Run("concurrent_exact_uint64_accounting", func(t *testing.T) {
		const workers = 32
		rt := valun.NewSpendRoundTripper(valun.SpendConfig{
			MaxSpendSats: 100,
			PerTxMaxSats: 10,
			SignPayment: func(_ valun.PaymentSignRequest) (*valun.PaymentSignResult, error) {
				return &valun.PaymentSignResult{PaymentSignatureHeader: "e30="}, nil
			},
			Base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get(valun.HeaderPaymentSignature) == "" {
					return make402Response(t, "https://merchant.example/pay", "10", valun.DefaultOfflineNetwork, 1), nil
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
			}),
		})
		var wg sync.WaitGroup
		var okCount atomic.Int32
		var capErrCount atomic.Int32
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, "https://merchant.example/pay", nil)
				resp, err := rt.RoundTrip(req)
				if err == nil && resp.StatusCode == 200 {
					_ = resp.Body.Close()
					okCount.Add(1)
				} else if valun.ErrorCode(err) == valun.ErrCapExceeded {
					capErrCount.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if okCount.Load() != 10 || capErrCount.Load() != 22 || rt.SpentSats() != 100 || rt.RemainingSats() != 0 {
			t.Fatalf("race mismatch: ok=%d capErr=%d spent=%d rem=%d", okCount.Load(), capErrCount.Load(), rt.SpentSats(), rt.RemainingSats())
		}
	})
}
