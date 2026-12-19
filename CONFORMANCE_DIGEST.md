# Polyglot Protocol Conformance & Zero-Dep Go SDK Digest (`valun-conformance`)

- **Date / UTC:** `2026-12-18` (`2026-12-19T03:48Z`)
- **Protocol Target:** Valun `v1.2.1` wire formats
- **Local Standalone Repository:** `C:\Users\fitzd\valun-conformance\` (`git init -b main`, **zero pushes**, **zero tags**)
- **Read-Only Reference Targets (Zero Edits Verified):**
  - Python `valun-core` `v1.2.1` @ `65301f21f631493df76898a44bc174eafb802288` (extracted strictly via `git archive` into `.tmp-valun-snap\`, deleted after verification)
  - TypeScript `@valun/x402` `v1.2.1` @ `9ad7729` (`C:\Users\fitzd\valun-sdk-ts\src\*.mjs`)
  - Untouched sibling repositories: `valun-core`, `wt-v120-runtime`, `valun-sdk-ts`, `valun-gtm`
- **Toolchains Executed:**
  - Python `3.14.7` (`C:\Python314\python.exe`, stdlib only)
  - Node.js `v24.21.0` (`C:\Program Files\nodejs\node.exe`, built-ins only)
  - Go `1.23.6 linux/amd64` (WSL2 Ubuntu `/home/fitzd/.local/bin/go`; absent on native Windows host; cross-compiled to `windows/amd64` cleanly)
- **Canonical Artifact Digests:**
  - `vectors/valun_v1_conformance_vectors.json`: **`425,777 B`**, SHA-256 `490f025ee861a44eea0de218e8aea9d63579db2b52b52e245fe5c5b20a19e368` (two consecutive `--generate` runs produced byte-identical hashes: `DETERMINISTIC=True`)
  - Byte-identical Drive sync: `C:\Users\fitzd\valun-conformance\CONFORMANCE_DIGEST.md` == `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\33_POLYGLOT_CONFORMANCE_AND_GO_SDK.md`

---

## 1. Executive Conformance Summary

- **Vector Inventory:** **`140` total deterministic vectors** = **`129` core conformance vectors** (**`42` positive** / **`87` negative**) + **`11` documented cross-implementation delta vectors** (`2` accept / `9` reject; overall `44` positive / `96` negative).
- **Python (`valun-core` @ `65301f2`):** **`145/145` passed (`0` failed, `EXIT 0`)** — all `140` vectors + `4` strict `passport.parse_target_url` cross-checks (`URL-D01..D04`) + `1` live fresh-entropy hedged-Schnorr distinct-nonce check (`s_a != s_b`, both verify).
- **Node (`@valun/x402` @ `9ad7729`):** **`140/140` passed (`0` failed, `EXIT 0`)** — `122` direct `@valun/x402` checks + `18` Node `node:http` strict `llhttp` framing checks (`node --check` `EXIT 0`).
- **Go (`github.com/fitzss/valun-go` @ `go1.23.6`):** **`7/7` top-level tests / `146/146` subtests passed (`153` `PASS` lines, `0` failed, `EXIT 0`)** — `140` conformance vectors + `6` `SpendRoundTripper` firewall tests (including 32-goroutine race test). Ran `0.061 s` plain and `1.302 s` under `-race`. `gofmt -l .` clean, `go vet ./...` `EXIT 0`, `go build ./...` (`linux/amd64`) `EXIT 0`, `GOOS=windows GOARCH=amd64 go build ./...` `EXIT 0`.

---

## 2. Per-Suite Breakdown

| Suite | Total | Core (`+` / `-`) | Deltas | Python (`65301f2`) | Node (`9ad7729`) | Go (`valun-go`) |
|---|---:|---:|---:|---|---|---|
| `jcs_canonicalization` | 19 | 18 (`8` / `10`) | 1 | `19/19` | `19/19` | `19/19` |
| `http_strict_headers` | 18 | 18 (`5` / `13`) | 0 | `18/18` | `18/18` *(host `llhttp`)* | `18/18` |
| `domain_url_redirect` | 40 | 35 (`11` / `24`) | 5 | `40/40` *(+4 `passport`)* | `40/40` | `40/40` |
| `denial_receipt_schnorr` | 12 | 11 (`3` / `8`) | 1 | `12/12` *(+1 live smoke)* | `12/12` | `12/12` |
| `proof_fragment_v1z` | 20 | 18 (`5` / `13`) | 2 | `20/20` | `20/20` | `20/20` |
| `x402_v2_wire` | 31 | 29 (`10` / `19`) | 2 | `31/31` | `31/31` | `31/31` |
| **Total Vectors** | **140** | **129 (`42` / `87`)** | **11** | **145/145** | **140/140** | **140/140** *(+6 firewall)* |

---

## 3. Zero-Dependency Go SDK (`go-sdk/` — `github.com/fitzss/valun-go`)

`go.mod` declares `module github.com/fitzss/valun-go` and `go 1.23` with **0 external `require` entries** (`go list -m all` emits only `github.com/fitzss/valun-go`; `go list -f '{{.Imports}}' .` lists strictly `22` Go stdlib packages).

| File | Key Exports / Responsibilities |
|---|---|
| `go.mod` | `module github.com/fitzss/valun-go`, `go 1.23`, zero external dependencies |
| `errors.go` | Structured `*Error` with canonical `E_*` codes (`E_ZERO_CAP`, `E_PER_TX_CAP`, `E_CAP_EXCEEDED`, `E_DOMAIN_DENIED`, `E_CROSS_HOST_REDIRECT`, `E_BUNDLE_TOO_LARGE`, `E_QUERY_LEAK_FORBIDDEN`, etc.) |
| `jcs.go` | Strict RFC 8259 recursive-descent JSON parser (duplicate keys incl. `\uXXXX`, floats, `NaN`/`Infinity`, lone UTF-16 surrogates, depth `<= 64`, `-0` -> `0`); `CanonicalizeJSON` (Valun v1 code-point/UTF-8 order) and `CanonicalizeJSONStrictRFC8785` (UTF-16BE order); RFC 8785 string escaping without Go's default HTML escaping of `<>&` or `U+2028`/`U+2029` |
| `headers.go` | `ValidateStrictHTTPHeaders` & `ReadStrictHTTPHeaders` (`MaxHTTPHeaderBytes = 65536`, exact raw wire-byte accounting including terminating CRLF, rejects `\r\r`, bare `\r`, bare `\n`, obs-fold, NUL/CTL `0x00..0x08`/`0x0A..0x1F`/`0x7F`, invalid RFC 9110 `tchar`, EOF before CRLF, leaves trailing body untouched) |
| `normalize.go` | `NormalizeDomain` (ASCII FQDN, blocks Cyrillic homoglyphs & trailing dots), `IsLoopbackHost` (`net/netip` with proper IPv4-mapped `Unmap()`), `NormalizeRequestURL`, `CheckRedirectOrigin`, `CheckMandateSeq` (`1 <= seq <= 4` for default breach predicate) |
| `blake2b.go` | Pure-Go stdlib RFC 7693 unkeyed BLAKE2b-256 (`SumBLAKE2b256`) |
| `schnorr.go` | Pure-Go `math/big` secp256k1 compressed point decode, `VerifySchnorr` (65 B `A33 \|\| z32`, `z[0] < 0x80` & `e[0] < 0x80`), `DomainDigest`, `VerifySignedReceipt`, `VerifyDenialReceipt`, `VerifyDenialReceiptJSON` |
| `proof.go` | `VerifyProofFragment`, `DecodeProofFragment`, `EncodeProofFragment` — streaming `compress/flate` with `io.LimitReader(131072+1)`, trailing-byte rejection via `bytes.Reader.Len()`, strict unpadded base64url, `98,304`-char ceiling, `?proof=` query-leak rejection |
| `x402.go` | `ParseAmount`, `EncodeX402Header` / `DecodeX402Header`, `DecodePaymentRequired` / `DecodePaymentSignature` / `DecodePaymentResponse`, `ReceiptSigningMessage`, `VerifyMandateReceipt`, `VoucherSigningMessage`, `ComputeVoucherTxID`, and `NewSpendRoundTripper(cfg)` (fails closed at `MaxSpendSats: 0` with `E_ZERO_CAP` before touching any upstream wire, enforces `PerTxMaxSats`, `AllowedDomains`, redirect-pinning, `latticeScale` pinning, mainnet gate, overflow-safe `sync.Mutex` `uint64` accounting, pre-wire signer rollback, irrevocable post-wire spend commitment on `5xx`/redirect) |
| `valun_conformance_test.go` | Consumes `../vectors/valun_v1_conformance_vectors.json` (`140` subtests) + `6` `SpendRoundTripper` firewall subtests |

---

## 4. Subtle Wire-Parity Edge Cases Discovered

None of the following were masked; each is encoded as an explicit vector or parity annotation and verified honestly against sealed `65301f2` and `9ad7729` (zero edits made to either sealed repo):

1. **JCS Astral-Plane Key Ordering (`JCS-P05`, RFC 8785 §3.2.3 delta):** Python `cbor.py:279` (`json.dumps(..., sort_keys=True)`) sorts by Unicode scalar value (code point), and TS `crypto.mjs:372` (`compareCodePoints`) + `valun_proof_viewer.html:1016` deliberately mirror code-point order so `U+FB33` sorts before `U+1F600`. Strict RFC 8785 §3.2.3 UTF-16BE code-unit order places `U+1F600` (`0xD83D 0xDE00`) before `U+FB33` (`0xFB33`). All BMP keys match identically. Go defaults `CanonicalizeJSON` to code-point/UTF-8 order for v1.2.1 byte-parity and also exposes `CanonicalizeJSONStrictRFC8785`.
2. **Lone UTF-16 Surrogates (`JCS-D01`):** Python `passport.py:202` and Go reject `{"a":"\uD800"}`; TS `crypto.mjs:332` delegates to JS `JSON.parse`, which accepts lone surrogates.
3. **IPv6-Mapped IPv4 Loopback Prefix Bug (`LOOP-D01`):** `valun-sdk-ts/src/proxy_client.mjs:90` checks `cleaned.startsWith("::ffff:7f")`, falsely classifying `::ffff:7f:1` (`0.127.0.1`) as loopback. Python `ipaddress` (`3.14.7`) and Go `net/netip` both return `false`. *(Recommend fixing in `valun-sdk-ts` v1.2.2 by parsing the 32-bit tail or restricting to `::ffff:7f[0-9a-f]{2}:` / `::ffff:127.`.)*
4. **`x402` URL Normalization vs `passport.parse_target_url` (`URL-D01..D04`):**
   - `URL-D01`: `https://user:pass@example.com/a` — TS, Go, and Python `passport.parse_target_url` reject; Python `x402_netted.normalize_request_url` silently drops userinfo.
   - `URL-D02`: `https://example.com\evil` — TS, Go, and Python `passport.parse_target_url` reject; Python `x402_netted.normalize_request_url` accepts.
   - `URL-D03`: `http://[::ffff:127.0.0.1]/a` — Node WHATWG `URL` canonicalizes to `http://[::ffff:7f00:1]/a`; Python `urlsplit` and Go retain `http://[::ffff:127.0.0.1]/a`; `passport.parse_target_url` rejects IPv6 literals.
   - `URL-D04`: `https:///missing-host` — Python `urlsplit`, `passport.parse_target_url`, and Go reject empty authority; Node WHATWG `URL` collapses triple slashes for special schemes into `https://missing-host/`.
   - *(Note: both Python and TS strip leading/trailing whitespace before checking control chars, so trailing `\r\n` is trimmed away while interior control chars are rejected in TS.)*
5. **Denial-Receipt Signature Hex Case (`DEN-D01`):** TS `proxy_client.mjs:190` and Go enforce strict lowercase 130-hex signatures; Python `runtime_proxy.py:634` uses `bytes.fromhex`, which accepts uppercase hex.
6. **Proof Fragment Raw JSON & `NaN` (`PRF-D01`, `PRF-D02`):** TS `erc8004.mjs:283` accepts raw JSON starting with `{` while Python and Go require a `v1z.`/`v1j.` prefix. Conversely, Python `erc8004_accountability.py:139` omits `parse_constant`, so `decode_proof_fragment` accepts `{"a":NaN}` inside `v1z.` while TS and Go reject it.
7. **`x402` Helper Upper Bound & `ensure_ascii` (`AMT-D01`, `X402-D01`):**
   - `AMT-D01`: `9223372036854775808` (`2^63`) is rejected by TS `parseAmount`, Python `passport.parse_atomic_int_str`, and Go `ParseAmount`, whereas Python `x402_netted._parse_amount_str` returns `2^63` (enforced later during signing at `9,900,000,000,000,000`).
   - `X402-D01`: Python `ap2_bridge.py:171` (`_canonical_json_bytes`, used by `encode_x402_header`) omits `ensure_ascii=False`, escaping non-ASCII bytes like `é` to `\u00e9`, while TS `encodeX402Header` and Go emit raw UTF-8. ASCII-only headers match byte-for-byte.
8. **Client-Side vs Server-Side Mandate `seq` Bounds (`1 <= seq <= 4`):** Python `X402NettedClient.sign_payment_for_requirement` rejects `seq=0` and `seq=5` before signing (`ap2_seq_exceeds_max`). TS `signPaymentForRequirement` (`x402.mjs:571`) signs `seq=0` and `seq=5` and relies on `createValunMiddleware` (`x402.mjs:1518`) to reject them. Go `CheckMandateSeq` rejects `seq < 1` or `seq > 4` upfront.
9. **Node `llhttp` Header Framing Accounting (`HTTP-P02`, `HTTP-N13`):** `@valun/x402` delegates raw HTTP/1.1 framing to Node's `node:http` (`llhttp`, `insecureHTTPParser: false`). `llhttp` rejects all 12 framing/smuggling vectors (`\r\r`, bare `\r`, bare `\n`, obs-fold, NUL, SOH, DEL, space-before-colon, missing colon, EOF), requires a `Host` line (`HTTP-P02`), and tracks `maxHeaderSize` using parsed header bytes rather than raw wire bytes (`HTTP-N13` `65,537 B` raw stays under `maxHeaderSize=reqLine+65536`). Both Python `read_strict_http_headers` and Go `ValidateStrictHTTPHeaders` enforce the exact raw `65,536 B` wire cap.
10. **Neutral Wire Network Identifier:** The sealed `X402_NETWORK` constant in `x402_netted.py:101` / `x402.mjs:37` still contains an internal settlement-layer token. Because neither `voucher_signing_message` nor `receipt_signing_message` hashes `network`, the standalone conformance vectors use the neutral `"valun:v20-offline"` envelope identifier (keeping the entire conformance repo at `0` internal-chain jargon hits), while `gen_and_verify_vectors.py` binds the live `X402NettedClient` `seq`-bounds check via `x402_netted.X402_NETWORK` imported dynamically from the sealed snapshot.

---

## 5. Hygiene, Isolation & Process Verification

- **Temporary Snapshot Removed:** `C:\Users\fitzd\valun-conformance\.tmp-valun-snap\` and `.tmp-go-test*` deleted cleanly (`Test-Path == False`).
- **Zero Internal Jargon & Zero Third-Party Deps:** `python -B scripts/gen_and_verify_vectors.py --check-hygiene` passed with **`0`** forbidden token/word hits across all repository files (`.py`, `.mjs`, `.go`, `.mod`, `.json`, `.md`, `LICENSE`, `.gitignore`) and `33_POLYGLOT_CONFORMANCE_AND_GO_SDK.md`, and `1/1` Python files AST-verified stdlib-only.
- **Sealed Repos Untouched:** `valun-core` (`b647f15`, only pre-existing `M distribution/GTM-QUEUE.json`) and `valun-sdk-ts` (`9ad7729`, clean working tree) unchanged; `wt-v120-runtime` and `valun-gtm` untouched.
- **Lingering Processes:** Verified **`0`** lingering `bitcoind`, JVM, `valun-proxy`, or `cockpit_bridge` processes.
- **Evidence Boundary:** All tests executed locally in-process (in-memory streams, mock HTTP transports, zero external network calls, zero mainnet transactions, zero remote git pushes).
