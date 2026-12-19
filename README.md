# Valun v1.2.1 Polyglot Protocol Conformance Suite & Go SDK

Canonical, deterministic cross-language wire-format conformance vectors for the **Valun v1.2.1** open protocol, paired with the zero-dependency pure-Go firewall and verifier module (`github.com/fitzss/valun-go`).

Verified live against:
- **Python (`valun-core` v1.2.1):** sealed commit `65301f21f631493df76898a44bc174eafb802288` (Python `3.14.7`, read-only `git archive` snapshot)
- **TypeScript (`@valun/x402` v1.2.1):** sealed commit `9ad7729` (Node `v24.21.0`, zero runtime dependencies)
- **Go (`github.com/fitzss/valun-go`):** Go `1.23.6` (WSL2 Ubuntu `linux/amd64`, cross-compiled to `windows/amd64`, zero external `require` entries)

---

## Repository Layout

| Path | Purpose | Runtime Dependencies |
|---|---|---|
| `vectors/valun_v1_conformance_vectors.json` | Deterministic `140`-vector suite (`129` core: `42` positive / `87` negative; `11` documented cross-impl deltas) | None (static JSON, `425,777 B`) |
| `scripts/gen_and_verify_vectors.py` | Generates & verifies vectors against sealed `65301f2`; runs AST stdlib & zero-jargon checks | Python `3.12+` stdlib only |
| `scripts/verify_node_vectors.mjs` | Verifies vectors against sealed `@valun/x402` @ `9ad7729` + Node built-in strict `llhttp` framing | Node `20+` built-ins only |
| `go-sdk/` | `module github.com/fitzss/valun-go` — `SpendRoundTripper`, `VerifyProofFragment`, JCS, strict HTTP framing, pure-Go BLAKE2b-256 & secp256k1 Schnorr | Go `1.23` stdlib only (`0` `require`) |
| `CONFORMANCE_DIGEST.md` | Full verification report, per-suite counts, SHA-256 digests, and wire-parity delta catalog | Markdown |

---

## Polyglot Conformance Matrix (`v1.2.1`)

| Wire Surface | Vectors (Core `+`/`-` + Deltas) | Python (`65301f2`) | TypeScript / Node (`9ad7729`) | Go (`valun-go`) | Notes |
|---|---:|---|---|---|---|
| **Canonical JSON (Valun v1 JCS)** | `19` (`8`/`10` + `1`) | **19/19** | **19/19** | **19/19** | All 3 sort keys by Unicode scalar value (code point). `JCS-P05` also checks strict RFC 8785 §3.2.3 UTF-16BE order via `CanonicalizeJSONStrictRFC8785`. `JCS-D01` tracks lone UTF-16 surrogate handling. |
| **Strict HTTP/1.1 Header Framing** | `18` (`5`/`13` + `0`) | **18/18** | **18/18** *(via `llhttp`)* | **18/18** | Python `read_strict_http_headers` & Go `ValidateStrictHTTPHeaders` enforce exact `65,536 B` raw wire ceiling (pass) vs `65,537 B` (fail), `\r\r`, bare `\n`, obs-fold, NUL/CTL, and RFC 9110 `tchar`. `@valun/x402` delegates raw TCP framing to Node `node:http` (`llhttp`), which rejects all smuggling vectors but requires `Host` (`HTTP-P02`) and counts parsed bytes rather than raw wire bytes (`HTTP-N13`). |
| **Domain, Loopback, URL & Redirects** | `40` (`11`/`24` + `5`) | **40/40** *(+4 `passport` URL checks)* | **40/40** | **40/40** | `100%` agreement on Cyrillic homoglyphs, trailing/leading/double dots, bracketed IPv6 rejection in domain fields, and cross-host `307`/`308` / HTTPS-to-HTTP redirect blocking. `LOOP-D01` and `URL-D01..D04` isolate parser-layer deltas. |
| **`valun-denial-receipt/1` Schnorr** | `12` (`3`/`8` + `1`) | **12/12** *(+1 live hedged smoke)* | **12/12** | **12/12** | Exact byte-for-byte parity on `BLAKE2b-256(tag \|\| 0x00 \|\| JCS(unsigned))`, 65 B `A33 \|\| z32` verification, `z[0] < 0x80` / `e[0] < 0x80`, and 1-bit tamper rejection. `DEN-D01` records uppercase-hex signature strictness. |
| **`#proof=v1z.` Proof Fragments** | `20` (`5`/`13` + `2`) | **20/20** | **20/20** | **20/20** | Exact `131,072 B` raw-DEFLATE pass vs `131,073 B` / `1 MiB` zip-bomb fail (`E_BUNDLE_TOO_LARGE`), `?proof=` / `&proof=` leak rejection (`E_QUERY_LEAK_FORBIDDEN`), trailing DEFLATE bytes, zlib wrapper, padded base64url, dup keys, non-object JSON, bad UTF-8. `PRF-D01` & `PRF-D02` record raw-JSON & `NaN` deltas. |
| **`x402` V2 Wire & Mandate Seq `[1, 4]`** | `31` (`10`/`19` + `2`) | **31/31** | **31/31** | **31/31** | Strict integer-string amounts (`1..2^63-1`), padded base64, exact `65,536 B` vs `65,537 B` decoded JSON ceiling, signed `PAYMENT-SIGNATURE` + 97 B receipt + `txId`, and `1 <= seq <= 4` mandate bounds. `AMT-D01` & `X402-D01` record helper upper-bound & `ensure_ascii` deltas. |
| **Go `SpendRoundTripper` Firewall** | `6` subtests | — | — | **6/6** *(incl. `-race`)* | `E_ZERO_CAP` fail-closed before touching upstream wire, `AllowedDomains` pre-wire block, `PerTxMaxSats` & total cap, pre-wire signer rollback vs irrevocable post-wire `503`, cross-host `307`/`308`, `latticeScale` pinning, mainnet gate, and 32-goroutine race-free `uint64` accounting. |
| **Total** | **`140` vectors** | **`145/145` (`EXIT 0`)** | **`140/140` (`EXIT 0`)** | **`153/153` (`EXIT 0`)** | Go total = `7` top-level tests + `146` subtests (`140` vectors + `6` firewall tests). |

---

## Go SDK Quick Start (`github.com/fitzss/valun-go`)

```go
package main

import (
	"fmt"
	"net/http"

	valun "github.com/fitzss/valun-go"
)

func main() {
	// Zero-value SpendConfig fails closed with E_ZERO_CAP before touching any wire.
	rt := valun.NewSpendRoundTripper(valun.SpendConfig{
		MaxSpendSats:   1000,
		PerTxMaxSats:   100,
		AllowedDomains: []string{"api.merchant.example"},
		SignPayment: func(req valun.PaymentSignRequest) (*valun.PaymentSignResult, error) {
			// Delegate signing to your local valun-proxy or isolated key signer.
			return nil, fmt.Errorf("wire signer here for %d sats", req.AmountSats)
		},
	})
	client := &http.Client{
		Transport:     rt,
		CheckRedirect: rt.CheckRedirect,
	}
	_ = client

	// Streaming anti-zip-bomb #proof=v1z. decoder (131,072 B cap).
	obj, err := valun.VerifyProofFragment("#proof=v1j.eyJvayI6dHJ1ZX0")
	fmt.Println(obj, err)

	// Strict RFC 9112 raw HTTP/1.1 header validator (65,536 B cap).
	_, err = valun.ValidateStrictHTTPHeaders([]byte("Host: localhost\r\n\r\n"))
	fmt.Println(err)
}
```

### Packaging Readiness (`github.com/fitzss/valun-go`)

- `go.mod`: `module github.com/fitzss/valun-go`, `go 1.23`, **0 `require` entries** (`go list -m all` prints only `github.com/fitzss/valun-go`).
- Imports (`22` stdlib packages): `bytes`, `compress/flate`, `crypto/sha256`, `crypto/subtle`, `encoding/base64`, `encoding/binary`, `encoding/hex`, `encoding/json`, `fmt`, `io`, `math/big`, `math/bits`, `net/http`, `net/netip`, `net/url`, `sort`, `strconv`, `strings`, `sync`, `time`, `unicode/utf16`, `unicode/utf8`.
- `gofmt -l .` clean, `go vet ./...` (`EXIT 0`), `go build ./...` (`linux/amd64`, `EXIT 0`), `GOOS=windows GOARCH=amd64 go build ./...` (`EXIT 0`), `go test -v -count=1 -race ./...` (`EXIT 0`).
- Local-only repository (`git init`, **zero remote pushes or tags**). Publish-ready as `v0.1.0` / `v1.2.1` upon explicit owner release approval (if placed in a dedicated `fitzss/valun-go` repo, move `go-sdk/*` to repo root and keep `vectors/` mirrored or referenced via `testdata/`).

---

## Reproduce Locally

```powershell
# 1. Extract read-only Python snapshot of sealed 65301f2 (never edit valun-core)
New-Item -ItemType Directory -Force .tmp-valun-snap | Out-Null
git -C C:\Users\fitzd\valun-core archive --format=tar 65301f21f631493df76898a44bc174eafb802288 | tar -xf - -C .tmp-valun-snap

# 2. Verify Python (65301f2) + determinism + AST/zero-jargon hygiene
python -B scripts/gen_and_verify_vectors.py --verify --check-hygiene

# 3. Verify Node (@valun/x402 @ 9ad7729)
node scripts/verify_node_vectors.mjs

# 4. Verify Go SDK (WSL2 Ubuntu go1.23.6; use `go` directly on hosts with native Go)
wsl -d Ubuntu -- /home/fitzd/.local/bin/go -C /mnt/c/Users/fitzd/valun-conformance/go-sdk test -v -count=1 -race ./...

# 5. Remove temporary snapshot
Remove-Item -Recurse -Force .tmp-valun-snap
```

## License

MIT — Copyright (c) 2026 Fitz Doud.
