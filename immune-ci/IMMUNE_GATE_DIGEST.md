# Valun 4-Language Immune Gate (`valun-immune-ci`) — Verified Digest (Drop-53)

- **Date / UTC:** `2026-12-19` (`2026-12-19T04:33:38Z`; local `2026-12-18 EST`)
- **Protocol Target:** Valun `v1.2.1`
- **Prerequisites Verified Present:**
  - `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\50_TS_SDK_P0_SEALED.md` (`12,369 B`)
  - `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\51_PYTHON_HYGIENE_AND_PYPI_SEALED.md` (`15,780 B`)
- **Delivery Location:** `C:\Users\fitzd\valun-conformance\immune-ci\` (pure Python `3.12+` stdlib only, `0` third-party dependencies, `0` internal-chain jargon)
- **Sealed Read-Only Reference Inputs (Zero Edits Verified):**
  - Python `valun-core`: `C:\tmp\wt-v120-runtime` @ `bc58f498bdd517ffcd9c8612a04d2ea8a3093c1c` (`bc58f49`; code commit `55381b2`)
  - TypeScript `@valun/x402`: `C:\Users\fitzd\valun-sdk-ts` @ `620fa23c27786399a4078b315ffa921fa2b9865a` (`620fa23`)
  - WinterCG `@valun/edge`: `C:\Users\fitzd\valun-edge-runtime` @ `95f42bb8e96465c81194ef281a98ddd769a00944` (`95f42bb`)
  - Differential Oracle baseline: `C:\Users\fitzd\valun-diff-testing` (all 4 Drop-34 SHA-256 digests unchanged)
  - Go `github.com/fitzss/valun-go`: `C:\Users\fitzd\valun-conformance\go-sdk` (aligned `ComputeVoucherTxID` to Drop-50 `X402TX-01`)
- **Host Toolchains:** Python `3.14.7` | Node.js `v24.21.0` | Go `go1.23.6 linux/amd64` (WSL2 Ubuntu `/home/fitzd/.local/bin/go`)
- **Overall Verdict:** **PASS (`EXIT 0`)** — `7/7` gate stages passed in **`30.15 s`** total wall time; `test_ingest.py` passed **`10/10`** (`EXIT 0`, `17.11 s`); `diff_oracle.py` **`P0 == 0`** across `10,000` cases; **`0`** lingering processes; **`0`** internal-chain jargon hits.

---

## 1. One-Command Gate Scorecard (`run_immune_gate.py`)

Command executed:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
python -B C:\Users\fitzd\valun-conformance\immune-ci\run_immune_gate.py --json-out C:\Users\fitzd\valun-conformance\immune-ci\immune_report.json
```

Verbatim scorecard (`EXIT 0`, `30.147 s` total wall time with stages 2–6 executing in parallel):

```text
======================================================================================
VALUN 4-LANGUAGE IMMUNE GATE  |  v1.2.1  |  2026-12-19T04:33:38+00:00
--------------------------------------------------------------------------------------
STAGE                STATUS     TIME  DETAIL
--------------------------------------------------------------------------------------
1. Vectors           PASS      2.86s  140 vecs (134 core: +42/-92, deltas 11->6), sha=adcb99bd4c56 det=True
2. Python core       PASS      8.29s  145/145 vecs + 13/13 fuzz-pytest (py 3.14.7, bc58f49)
3. Node @valun/x402  PASS      8.71s  140/140 vecs (122 sdk+18 llhttp) + 13/13 interop (620fa23)
4. Go valun-go       PASS      5.87s  7 top / 146 sub (153 PASS, 0 fail, -race, wsl2)
5. Edge @valun/edge  PASS      2.81s  32/32 vm.Context (0 fail, 0 skip, 95f42bb)
6. Diff Oracle 10k   PASS     27.16s  P0=0(0) | exact=8269/10000 (82.69%) | ar=90.8% | clusters=34
                                     vs Drop-34: exact +1185 (+11.85pp), P0 -40, P1 -952, mw_txid=0 | fwd-txId 100/100 -> 8319/10000 (83.19%)
7. Hygiene & AST     PASS      0.05s  4 py AST stdlib-only (0 3p), 22 files (0 jargon hits)
--------------------------------------------------------------------------------------
VERDICT: PASS  |  TOTAL WALL: 30.15s  |  EXIT: 0
======================================================================================
```

### Exact 4-Language Pass Counts

| Implementation | Commit / Version | Checks Run | Passed / Total | Failed / Skipped | Stage Wall |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Python (`valun-core`)** | `bc58f49` (Py `3.14.7`) | Conformance vectors (`140` + `4` `passport` + `1` live Schnorr) + `tests/test_v120_fuzz_regressions.py` (`13`) | **`145/145` + `13/13` (`158/158`)** | `0 / 0` | `8.29 s` |
| **TypeScript (`@valun/x402`)** | `620fa23` (Node `v24.21.0`) | `node --check` (`9` files) + conformance vectors (`122` SDK + `18` `llhttp`) + `tests/interop.test.mjs` (`13`) | **`140/140` + `13/13` (`153/153`)** | `0 / 0` | `8.71 s` |
| **Go (`valun-go`)** | `go1.23.6` (WSL2 `-race`) | `gofmt -l .` + `go vet ./...` + `go test -v -count=1 -race ./...` + `linux/amd64` & `windows/amd64` `go build` | **`7` top / `146` sub (`153/153` `PASS`)** | `0 / 0` | `5.87 s` |
| **WinterCG Edge (`@valun/edge`)** | `95f42bb` (Node `v24.21.0`) | `node --check` (`5` files) + strict `vm.Context` `tests/edge_runtime.test.mjs` (incl. live Python `C5` demo bundle) | **`32/32`** | `0 / 0` | `2.81 s` |

---

## 2. Conformance Vector Regeneration & Parity Delta (`11 -> 6`)

`vectors/valun_v1_conformance_vectors.json` (`426,104 B`, SHA-256 `adcb99bd4c56a1d19646c22e6ba5cab2dc7ecdd0e3451c5acd5c050d4c62c752`) was regenerated against sealed `bc58f49` / `620fa23` and verified byte-identical across two consecutive generation runs (`deterministic: true`).

- **Inventory:** `140` total vectors = **`134` core** (`42` positive / `92` negative, up from `129` core / `42` positive / `87` negative) + **`6` documented deltas** (down from **`11`**, **`5` deltas closed**).
- **Closed Deltas (now `exact_3way`):**
  1. `JCS-D01` — lone UTF-16 high surrogate `\uD800` (sealed in Drop-50, `620fa23`).
  2. `LOOP-D01` — `::ffff:7f:1` prefix bypass (sealed in Drop-50, `620fa23`, `HOST-01`).
  3. `URL-D01` — embedded URL authority userinfo (sealed in Drop-51, `bc58f49`, `URL-01`).
  4. `URL-D02` — backslash in URL authority/path (sealed in Drop-51, `bc58f49`, `URL-02`).
  5. `PRF-D02` — `NaN` inside `v1z.` proof fragment (sealed in Drop-51, `bc58f49`, `PROOF-02`).
- **Remaining `6` Documented Deltas:** `URL-D03` (WHATWG `::ffff:127.0.0.1` -> `::ffff:7f00:1`), `URL-D04` (WHATWG `https:///missing-host` slash collapse), `DEN-D01` (Python `bytes.fromhex` permits uppercase hex signatures), `PRF-D01` (TS accepts raw `{...}` JSON without `v1z.`/`v1j.`), `AMT-D01` (Python `x402._parse_amount_str` upper bound `2^63`), `X402-D01` (Python `encode_x402_header` ASCII escaping vs raw UTF-8).
- **Minimal Conformance Repo Alignments (`valun-conformance` only):**
  - `scripts/gen_and_verify_vectors.py`: bumped sealed commit pins (`bc58f49` / `55381b2` / `620fa23`), flipped the `5` closed deltas to `exact_3way`, aligned `X402-P02` `expected_tx_id_hex` to `x402.compute_voucher_tx_id(voucher)` (and asserted it inside `verify_python`), and recorded `previous_documented_deltas` / `closed_deltas` / `remaining_delta_ids`.
  - `scripts/verify_node_vectors.mjs`: updated `mandate_seq` negative cases (`-1`, `0`, `5`) to verify **both** client-side rejection (`signPaymentForRequirement`, Drop-50 `X402CLI-01`) and server-side rejection (`createValunMiddleware` via forged header).
  - `go-sdk/x402.go`: aligned `ComputeVoucherTxID` (delegating to new `ComputeVoucherTxIDWithAttachments`) to `BLAKE2b-256("valun/x402-netted/tx/2:" || VoucherSigningMessage(...))` so Python, TS, and Go all match `X402-P02` `expected_tx_id_hex` byte-for-byte. Verified `gofmt -l .` clean, `go vet ./...`, `go build ./...` (`linux/amd64`), and `GOOS=windows GOARCH=amd64 go build ./...` all exit `0`.

---

## 3. Differential Oracle (`10,000` Cases, Seed `20261218`)

Executed via `run_immune_gate.py`'s scratch wrapper (redirecting `RESULTS_PATH` and `REPRO_PATH` to an ephemeral temporary directory cleaned on exit, leaving all four Drop-34 files byte-identical).

| Metric | Drop-34 Baseline (`65301f2` vs `9ad7729`) | Post-`50_`/`51_` Unmodified Harness IPC | Delta vs Drop-34 | Post-`50_`/`51_` (`warrantyHeader` Forwarded) |
| :--- | :---: | :---: | :---: | :---: |
| Exit code | `2` (`P0 > 0`) | **`0`** | `-2` | **`0`** |
| **`P0` clusters (cases)** | `1` (`40`) | **`0` (`0`)** | **`-1` (`-40`)** | **`0` (`0`)** |
| Exact parity | `7,084 / 10,000` (`70.84%`) | **`8,269 / 10,000` (`82.69%`)** | **`+1,185` (`+11.85 pp`)** | **`8,319 / 10,000` (`83.19%`)** |
| Accept/reject parity | `8,049 / 10,000` (`80.49%`) | **`9,080 / 10,000` (`90.80%`)** | **`+1,031` (`+10.31 pp`)** | **`9,080 / 10,000` (`90.80%`)** |
| Decision mismatches | `1,951` | `920` (`673` Py-only, `247` TS-only) | `-1,031` | `920` |
| Value mismatches | `965` | `811` | `-154` | `761` |
| MW accepted `tx_id` diffs | `285` | **`0`** | **`-285`** | **`0`** |
| Error-reason-only diffs | `21` | **`1`** | `-20` | **`1`** |
| Distinct clusters | `52` | `34` | `-18` | `33` |
| `P1` clusters (cases) | `22` (`1,808`) | `9` (`856`) | `-13` (`-952`) | `8` (`806`) |
| `P2` clusters (cases) | `24` (`913`) | `20` (`836`) | `-4` (`-77`) | `20` (`836`) |
| Benign clusters (cases) | `5` (`155`) | `5` (`39`) | `0` (`-116`) | `5` (`39`) |

**Transparency notes:**
1. **1-hit generator-only shim (`generator_shim_hits: 1`):** Drop-34 `diff_oracle.py:1874` calls `x402.normalize_request_url` while synthesizing the adversarial `url_userinfo_voucher` fixture (`http://user@merchant.example.com/api/pay`). Because Drop-51 now rejects userinfo fail-closed, the wrapper applies a narrow fallback strictly inside `gen_boundary_4_x402` for that exact URL and asserts `x402.normalize_request_url` is restored before evaluating any of the `10,000` cases.
2. **Forwarded `warrantyHeader` probe (`100/100` match):** Unmodified Drop-34 `diff_oracle.py:3014` / `node_oracle_worker.mjs:350` calls `computeVoucherTxId(voucher)` without passing `warrantyHeader`, producing `50` `X402TX-01` harness-IPC artifact diffs. Without modifying `node_oracle_worker.mjs`, the wrapper replayed the exact `100` generated `compute_voucher_tx_id` cases with `{ warrantyHeader }` forwarded and verified **`100/100`** exact byte-for-byte parity (`0` mismatches), raising adjusted exact parity to **`8,319 / 10,000` (`83.19%`)** (`33` clusters, `8` `P1` / `806` cases).
3. **`URL-01` residual classifier note:** All `119` remaining entries in `URL-01-userinfo-stripped-in-py` are `py_reject_ts_accept` (bare empty-userinfo `http://@host/` rejected by Python, stripped by Node WHATWG `URL`); `py_accept_ts_reject` is `0`.
4. **`SIG-01` ±1-case hedged-signature variance:** Because `diff_oracle.py` exercises hedged Schnorr signatures with OS entropy in `SIG-01-py-accepts-uppercase-receipt-signature-hex`, repeat runs can fluctuate by `1–2` cases on that single `P2` cluster (`47` -> `8,269` exact in the final recorded run; `48` -> `8,268` in an earlier run; `P0` remains `0` deterministically).

---

## 4. 60-Second Bug-to-Vector Converter (`ingest_regression_vector.py` + `test_ingest.py`)

Command executed:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
python -B C:\Users\fitzd\valun-conformance\immune-ci\test_ingest.py
```

Result: **`10/10` PASS (`Ran 10 tests in 17.107s`, `OK`, `EXIT 0`)**.

- **Supported input formats:** Native canonical reproducer JSON (`suite`, `id`, `description`, `expected`, ...) and direct `diff_oracle.py` `minimized_reproducers.json` entries (single file or map with `--cluster-key <key>`).
- **Enforced gates before atomic append:** Strict closed-key schema & type validation, canonical ID syntax (`^[A-Z][A-Z0-9_-]{2,63}\Z`), duplicate-ID collision checks against both canonical `valun_v1_conformance_vectors.json` and the target staged file (with opt-in `--idempotent`), `0`-jargon scan across raw text, keys, string values, and decoded `raw_base64` / `header_b64` / `v1z.` / `v1j.` payloads, unpatched reproduction check (via read-only `git archive` ref, directory, or `--unpatched-cmd`; fails closed with `E_NOT_REPRODUCED` if unpatched already passes), and sealed runtime verification (Python, Node/TS, plus optional `--verify-go` via ephemeral Go module and `--verify-edge` inside a strict WinterCG `vm.Context`).
- **Live regressions proved in `test_ingest.py`:** `AMT-02` (CLI via `--cluster-key` against untouched `minimized_reproducers.json`), `URL-02`, and `PROOF-02` (`NaN` inside `v1z.`, verified across **all 4** sealed implementations: Python, Node, Go, and WinterCG Edge) all reproduced against real unpatched Python `65301f2`; `HOST-01` (`::ffff:7f0:1`) and `JSON-02` (`{"\uD800":1}`) reproduced against real unpatched TS `9ad7729` and passed sealed Python + TS. Negative tests confirmed rejection of unknown keys, bad IDs/suites/types/base64, jargon (including inside base64 and compressed `v1z.`), duplicates/conflicts/canonical collisions, missing unpatched target, non-reproducing inputs, and still-broken inputs.

Example 60-second usage:

```powershell
python -B immune-ci/ingest_regression_vector.py C:\Users\fitzd\valun-diff-testing\minimized_reproducers.json `
  --cluster-key AMT-02-trailing-newline-regex-dollar `
  --id REG-AMT-02-NEWLINE `
  --unpatched-py-ref 65301f21f631493df76898a44bc174eafb802288 `
  --verify-go --verify-edge
```

---

## 5. GitHub Actions Workflow Template (`ci_valun_immune.yml`)

Copy-paste `.github/workflows/valun-immune.yml` validated with `yaml.safe_load` (`YAML_OK`, `4` jobs: `vectors-and-hygiene`, `conformance-matrix`, `diff-oracle-10k`, `immune-gate-required`). Triggers on `pull_request` (`main`), `push` (`main`, `v*`), and `workflow_dispatch`, with `permissions: contents: read`, PR-only concurrency cancellation, Go `linux/amd64` + `windows/amd64` cross-compilation, and JSON artifact uploads.

- **Linux CI note:** `valun-edge-runtime/tests/edge_runtime.test.mjs:21` currently pins a host Windows path for `SDK_ROOT` (and `wt-v120-runtime` for `C5`, which skips gracefully if absent). Because `valun-edge-runtime` is strictly read-only in this mission, parameterize `SDK_ROOT` via an environment variable before enforcing the Edge job on `ubuntu-latest`.

---

## 6. Deliverables, Isolation & Drive Sync

### Artifact Digests (`C:\Users\fitzd\valun-conformance\immune-ci\`)

| File | Size (B) | SHA-256 |
| :--- | ---: | :--- |
| `run_immune_gate.py` | `49,207` | `a49ffd8794519da40b3956273c6f4a063202daf93fd30a477bc60209a4f9c4b6` |
| `ingest_regression_vector.py` | `68,393` | `d0ba7f7078441bcba19ad6f0bf926b047d73092c1502385cd011f8321a174a48` |
| `test_ingest.py` | `15,635` | `0dd6af19b6fd0c5f84ad3c4f7a3836d1555235e90caa1d88bff5d71a9b61c276` |
| `ci_valun_immune.yml` | `9,813` | `75dcf52c2b092becd5d46458bd2863848a1982447b675de5c42a075e1542418b` |
| `immune_report.json` | `18,111` | `cf0ea7c7b36cff6501c696d974c5f18907932b1d4170877b95843580995e12bc` |

### Isolation, Hygiene & Sync

- **Untouched repos (`git rev-parse HEAD` & `git status --short`):** `wt-v120-runtime` (`bc58f49`, clean), `valun-sdk-ts` (`620fa23`, clean), `valun-edge-runtime` (`95f42bb`, clean), `valun-core` (`b647f15`, only pre-existing `M distribution/GTM-QUEUE.json`).
- **Untouched Drop-34 baseline (`C:\Users\fitzd\valun-diff-testing\`):** `diff_oracle.py` (`9B705E32...`), `node_oracle_worker.mjs` (`3953AEEB...`), `diff_oracle_results.json` (`4F78C3AD...`), `minimized_reproducers.json` (`BF0BDAB1...`) — all 4 identical SHA-256.
- **No git push, no tags, no package publishes, `0` lingering processes** (verified no `valun`, `bitcoind`, `cockpit`, `go`, or `dlv` processes).
- **Hygiene:** `4/4` Python files AST-verified stdlib-only (`0` third-party imports); `0` internal-chain jargon hits across the entire repository and both digest copies.
- **Dual Report Paths (byte-identical):**
  - `C:\Users\fitzd\valun-conformance\immune-ci\IMMUNE_GATE_DIGEST.md`
  - `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\53_FOUR_LANG_IMMUNE_CI_GATE.md`
  - *Drive sync note:* `GoogleDriveFS` is running (`PIDs 60636, 113020`) with `G:\` mounted. Consistent with Drop-38's note, `C:\Users\fitzd\Valun-Truth` is a local directory (`LinkType` empty) and does not appear directly under `G:\My Drive\`; confirm Drive-for-Desktop folder mirroring in settings when verifying remote cloud upload.
