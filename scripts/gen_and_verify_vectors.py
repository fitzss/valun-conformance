"""Generate and verify canonical Valun v1.2.1 polyglot conformance vectors.

Strictly pure Python standard library (imports only from stdlib plus the
read-only sealed `valun-core` tree at commit `bc58f498bdd517ffcd9c8612a04d2ea8a3093c1c`).

Outputs are 100% deterministic across repeated runs (no wall-clock timestamps
or fresh OS randomness inside generated vectors; hedged-Schnorr nonces use
explicit fixed 32-byte auxiliary inputs derived via BLAKE2b-256). A separate
live non-determinism smoke check verifies that `sign_mandate_receipt` /
`schnorr_sign` with fresh entropy produce distinct valid signatures on the
same message.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import io
import json
import re
import struct
import sys
import urllib.error
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SNAP = REPO_ROOT / ".tmp-valun-snap"
DEFAULT_VECTORS = REPO_ROOT / "vectors" / "valun_v1_conformance_vectors.json"
SEALED_PY_COMMIT = "bc58f498bdd517ffcd9c8612a04d2ea8a3093c1c"
SEALED_PY_CODE_COMMIT = "55381b22227a0811c05547fd59b2810eafcbfe4c"
SEALED_TS_COMMIT = "620fa23c27786399a4078b315ffa921fa2b9865a"
PREVIOUS_DOCUMENTED_DELTAS = 11
PROTOCOL_VERSION = "1.2.1"
SCHEMA_ID = "valun-conformance-vectors/1"
MAX_I63 = (1 << 63) - 1
MAX_HTTP_HEADER_BYTES = 65_536
MAX_PROOF_BUNDLE_BYTES = 131_072
DEFAULT_MANDATE_PREDICATE_HASH = (
    "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4"
)
NEUTRAL_OFFLINE_NETWORK = "valun:v20-offline"
FIXED_NOW = 1_766_100_000

# Decoded from hex so this linter never embeds internal settlement-layer literals.
_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = tuple(
    bytes.fromhex(h).decode("ascii")
    for h in (
        "6572676f",
        "6e616e6f657267",
        "6572676f74726565",
        "6572676f626f78",
        "7369676d61",
        "7574786f",
        "6175746f6c796b6f73",
        "6e69706f706f77",
        "73636f726578",
        "61766c2b",
    )
)
_FORBIDDEN_WORD_RE = re.compile(
    r"\b(?:" + "|".join(bytes.fromhex(h).decode("ascii") for h in ("657267", "61766c")) + r")\b",
    re.IGNORECASE,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _deflate_raw(data: bytes) -> bytes:
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=9)
    return comp.compress(data) + comp.flush()


def _flip_bit(raw: bytes, byte_idx: int, bit_mask: int) -> bytes:
    buf = bytearray(raw)
    buf[byte_idx] ^= bit_mask
    return bytes(buf)


def _rfc8785_utf16be_dumps(obj: Any) -> str:
    """Reference strict RFC 8785 section 3.2.3 serialization (UTF-16BE key sort, no floats)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, list):
        return "[" + ",".join(_rfc8785_utf16be_dumps(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _rfc8785_utf16be_dumps(v)
            for k, v in items
        ) + "}"
    raise TypeError(f"unsupported type: {type(obj).__name__}")


def _load_valun_core(snap_dir: Path) -> dict[str, Any]:
    if not (snap_dir / "valun_core").is_dir():
        raise SystemExit(
            f"ERROR: sealed snapshot missing at {snap_dir}. "
            f"Extract {SEALED_PY_COMMIT} via `git archive` first."
        )
    snap_str = str(snap_dir.resolve())
    if snap_str not in sys.path:
        sys.path.insert(0, snap_str)
    from valun_core import (  # type: ignore[import-not-found]
        ap2_bridge,
        cbor,
        erc8004_accountability,
        passport,
        runtime_proxy,
        schnorr,
        x402_netted,
    )

    return {
        "ap2": ap2_bridge,
        "cbor": cbor,
        "erc": erc8004_accountability,
        "passport": passport,
        "proxy": runtime_proxy,
        "schnorr": schnorr,
        "x402": x402_netted,
    }


def _make_padded_header(total_bytes: int) -> bytes:
    prefix = b"Host: localhost\r\nX-Pad: "
    suffix = b"\r\n\r\n"
    pad_len = total_bytes - len(prefix) - len(suffix)
    if pad_len < 0:
        raise ValueError("total_bytes too small")
    return prefix + (b"a" * pad_len) + suffix


def _make_padded_proof_json(total_bytes: int) -> bytes:
    prefix = b'{"p":"'
    suffix = b'"}'
    pad_len = total_bytes - len(prefix) - len(suffix)
    if pad_len < 0:
        raise ValueError("total_bytes too small")
    return prefix + (b"a" * pad_len) + suffix


def _make_receipt97_deterministic(
    mods: dict[str, Any],
    kp: Any,
    vault_id: bytes,
    mandate_id16: bytes,
    seq: int,
    amount: int,
    merchant_id16: bytes,
    aux_label: bytes,
) -> tuple[bytes, bytes]:
    cbor = mods["cbor"]
    schnorr = mods["schnorr"]
    msg = cbor.blake2b256(
        b"\x01"
        + vault_id
        + kp.pubkey
        + mandate_id16
        + struct.pack(">QQ", seq, amount)
        + merchant_id16
    )
    aux_rand = cbor.blake2b256(b"valun-conformance/aux/receipt/" + aux_label)
    sig65 = schnorr.schnorr_sign(msg, kp.secret_bytes, kp.pubkey, aux_rand=aux_rand)
    receipt97 = struct.pack(">QQ", seq, amount) + merchant_id16 + sig65
    return msg, receipt97


def build_vectors(mods: dict[str, Any]) -> dict[str, Any]:
    ap2 = mods["ap2"]
    cbor = mods["cbor"]
    erc = mods["erc"]
    passport = mods["passport"]
    proxy = mods["proxy"]
    schnorr = mods["schnorr"]
    x402 = mods["x402"]

    # ------------------------------------------------------------------
    # 1. RFC 8785 / Valun v1 JCS Canonicalization
    # ------------------------------------------------------------------
    jcs_vectors: list[dict[str, Any]] = []

    def add_jcs_pos(
        vid: str,
        desc: str,
        raw_json: str,
        *,
        parity: str = "exact_3way",
        rfc8785_delta: bool = False,
        note: str | None = None,
    ) -> None:
        parsed = passport.strict_json_loads_bytes(raw_json.encode("utf-8"))
        canon_bytes = cbor.jcs_encode(parsed)
        entry: dict[str, Any] = {
            "id": vid,
            "description": desc,
            "parity": parity,
            "expected": "accept",
            "input_json": raw_json,
            "expected_canonical": canon_bytes.decode("utf-8"),
            "expected_sha256": hashlib.sha256(canon_bytes).hexdigest(),
        }
        if rfc8785_delta:
            entry["rfc8785_delta"] = True
            entry["expected_rfc8785_utf16be"] = _rfc8785_utf16be_dumps(parsed)
        if note:
            entry["note"] = note
        jcs_vectors.append(entry)

    def add_jcs_neg(
        vid: str,
        desc: str,
        raw_json: str,
        reason: str,
        *,
        parity: str = "exact_3way",
        node_expected: str = "reject",
        note: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "description": desc,
            "parity": parity,
            "expected": "reject",
            "python_expected": "reject",
            "node_expected": node_expected,
            "go_expected": "reject",
            "reason": reason,
            "input_json": raw_json,
        }
        if note:
            entry["note"] = note
        jcs_vectors.append(entry)

    add_jcs_pos("JCS-P01", "Unsorted ASCII keys with extraneous whitespace", '{ "c" : 3 , "a": 1, "b":2 }')
    add_jcs_pos("JCS-P02", "Empty containers, null, booleans, empty string", '{"t":true,"f":false,"n":null,"s":"","arr":[],"obj":{}}')
    add_jcs_pos("JCS-P03", "Nested objects and arrays with mixed ASCII key ordering", '{"a":{"z":1,"A":2},"B":[1,{"_":3,"1":4}],"1":0}')
    add_jcs_pos(
        "JCS-P04",
        "RFC 8785 section 3.2.3 BMP Unicode key ordering (code-point == UTF-16BE)",
        '{"\ufb33":1,"\u20ac":2,"\u00f6":3,"\u0080":4,"a":5,"1":6,"\\r":7}',
    )
    add_jcs_pos(
        "JCS-P05",
        "Astral-plane vs BMP U+FB33 key ordering (Valun v1 code-point profile vs strict RFC 8785 UTF-16BE)",
        '{"\U0001f600":2,"\ufb33":1}',
        parity="exact_3way",
        rfc8785_delta=True,
        note=(
            "Sealed Python bc58f49 (json.dumps sort_keys=True), TS 620fa23 (compareCodePoints), "
            "and browser viewer all sort by Unicode code point (U+FB33 before U+1F600). "
            "Strict RFC 8785 section 3.2.3 UTF-16BE code-unit ordering puts U+1F600 (0xD83D 0xDE00) "
            "before U+FB33 (0xFB33), verified separately via expected_rfc8785_utf16be."
        ),
    )
    add_jcs_pos(
        "JCS-P06",
        "RFC 8785 string escaping (no HTML escape for <>&, unescaped /, lowercase \\u00xx for C0 controls)",
        '{"s":"a/b\\bc\\fd\\ne\\rf\\tg\\u0000h\\u001fi\x7fj\\"k\\\\l<m&n>o"}',
    )
    add_jcs_pos(
        "JCS-P07",
        "Safe boundary integers, negative zero normalization, and quoted decimal string",
        '{"max_safe":9007199254740991,"min_safe":-9007199254740991,"neg_zero":-0,"str_float":"1.5"}',
    )
    add_jcs_pos(
        "JCS-P08",
        "Full RFC 8785 section 3.2.3 sample including U+2028/U+2029 unescaped UTF-8",
        '{"u2029":"x\u2029y","u2028":"x\u2028y"}',
    )

    add_jcs_neg("JCS-N01", "Duplicate top-level object key", '{"a":1,"a":2}', "duplicate_key")
    add_jcs_neg("JCS-N02", "Duplicate nested object key", '{"outer":{"k":1,"m":0,"k":2}}', "duplicate_key")
    add_jcs_neg("JCS-N03", "Duplicate key via \\u0061 Unicode escape", '{"\\u0061":1,"a":2}', "duplicate_key")
    add_jcs_neg("JCS-N04", "Fractional float literal", '{"amount":1.5}', "float_forbidden")
    add_jcs_neg("JCS-N05", "Zero-fraction float literal 1.0", '{"amount":1.0}', "float_forbidden")
    add_jcs_neg("JCS-N06", "Scientific notation integer literal 1e5", '{"amount":1e5}', "float_forbidden")
    add_jcs_neg("JCS-N07", "Negative scientific notation float -2.5E-3", '{"amount":-2.5E-3}', "float_forbidden")
    add_jcs_neg("JCS-N08", "Non-standard NaN literal", '{"amount":NaN}', "nonstandard_constant")
    add_jcs_neg("JCS-N09", "Non-standard Infinity literal", '{"amount":Infinity}', "nonstandard_constant")
    add_jcs_neg("JCS-N10", "Trailing garbage after JSON object", '{"a":1} trailing', "malformed_json")
    add_jcs_neg(
        "JCS-D01",
        "Lone UTF-16 high surrogate escape \\uD800",
        '{"a":"\\uD800"}',
        "lone_surrogate",
        parity="exact_3way",
        node_expected="reject",
        note=(
            "Closed in Drop-50 (TS 620fa23): TS crypto.parseStrictJson now rejects lone UTF-16 "
            "surrogates by default (rejectLoneSurrogates=true), matching Python and Go."
        ),
    )

    # ------------------------------------------------------------------
    # 2. Strict HTTP/1.1 Header Framing
    # ------------------------------------------------------------------
    http_vectors: list[dict[str, Any]] = []

    def add_http(
        vid: str,
        desc: str,
        raw: bytes,
        expected: str,
        *,
        consumed: int | None = None,
        llhttp_expected: str | None = None,
        note: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "description": desc,
            "parity": "exact_py_go",
            "expected": expected,
            "llhttp_expected": llhttp_expected if llhttp_expected is not None else expected,
            "raw_len": len(raw),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_base64": _b64(raw),
        }
        if consumed is not None:
            entry["expected_consumed_bytes"] = consumed
        if note:
            entry["note"] = note
        http_vectors.append(entry)

    add_http("HTTP-P01", "Minimal valid CRLF header block", b"Host: 127.0.0.1:8787\r\nContent-Length: 0\r\n\r\n", "accept", consumed=43)
    add_http("HTTP-P02", "Empty header block terminator (CRLF only)", b"\r\n", "accept", consumed=2, llhttp_expected="reject", note="HTTP/1.1 llhttp requires a Host header line; raw block reader accepts terminating CRLF alone.")
    add_http("HTTP-P03", "Empty header value and internal HTAB in value", b"Host: localhost\r\nX-Empty:\r\nX-Tab: a\tb\r\n\r\n", "accept", consumed=41)
    tchar_hdr = b"Host: localhost\r\nX-Valun_Sig!#$%&'*+-.^`|~1: ok\r\n\r\n"
    add_http("HTTP-P04", "RFC 9110 tchar field name with trailing body preserved", tchar_hdr + b'{"body":1}', "accept", consumed=len(tchar_hdr), llhttp_expected="accept")
    add_http("HTTP-P05", "Exact 65,536 B raw header block ceiling (pass)", _make_padded_header(65_536), "accept", consumed=65_536)

    add_http("HTTP-N01", "Bare-CR double-CR (\\r\\r) truncation bypass (KC-04)", b"Host: localhost\r\nX-A: 1\r\rX-B: 2\r\n\r\n", "reject")
    add_http("HTTP-N02", "Single bare CR inside header value", b"Host: localhost\r\nX-A: foo\rbar\r\n\r\n", "reject")
    add_http("HTTP-N03", "Bare LF line terminators without CR", b"Host: localhost\nContent-Length: 0\n\n", "reject")
    add_http("HTTP-N04", "Bare LF terminating blank line after CRLF header", b"Host: localhost\r\n\n", "reject")
    add_http("HTTP-N05", "obs-fold leading space continuation", b"Host: localhost\r\n folded\r\n\r\n", "reject")
    add_http("HTTP-N06", "obs-fold leading HTAB continuation", b"Host: localhost\r\n\tfolded\r\n\r\n", "reject")
    add_http("HTTP-N07", "Embedded NUL byte (0x00) in header value", b"Host: localhost\r\nX-A: a\x00b\r\n\r\n", "reject")
    add_http("HTTP-N08", "Embedded SOH control byte (0x01) in header value", b"Host: localhost\r\nX-A: a\x01b\r\n\r\n", "reject")
    add_http("HTTP-N09", "Embedded DEL control byte (0x7f) in header value", b"Host: localhost\r\nX-A: a\x7fb\r\n\r\n", "reject")
    add_http("HTTP-N10", "Whitespace before colon in header field name", b"Host : localhost\r\n\r\n", "reject")
    add_http("HTTP-N11", "Malformed header line missing colon", b"BadHeaderLine\r\n\r\n", "reject")
    add_http("HTTP-N12", "Unexpected EOF before terminating CRLF", b"Host: localhost\r\n", "reject")
    add_http(
        "HTTP-N13",
        "65,537 B raw header block (1 byte over 65,536 B ceiling, fail)",
        _make_padded_header(65_537),
        "reject",
        llhttp_expected="accept",
        note=(
            "Python read_strict_http_headers and Go ValidateStrictHTTPHeaders count raw wire bytes "
            "and reject 65,537 B. Node llhttp maxHeaderSize counts parsed name+value bytes excluding "
            "delimiters/CRLF, so raw 65,537 B stays just under maxHeaderSize=reqLine+65536."
        ),
    )

    # ------------------------------------------------------------------
    # 3. Domain, Loopback, URL Normalization & Redirect Pinning
    # ------------------------------------------------------------------
    net_vectors: list[dict[str, Any]] = []

    def add_dom(vid: str, desc: str, domain: str, expected: str) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "kind": "domain",
            "description": desc,
            "parity": "exact_3way",
            "input": domain,
            "expected": expected,
        }
        if expected == "accept":
            entry["expected_normalized"] = passport.normalize_domain(domain)
        net_vectors.append(entry)

    add_dom("DOM-P01", "Mixed-case ASCII FQDN lowercased", "API.Example.COM", "accept")
    add_dom("DOM-P02", "Hyphenated multi-label domain", "a-1.sub.example.org", "accept")
    add_dom("DOM-P03", "Valid ASCII punycode (A-label) domain", "xn--pi-6kc.example.com", "accept")
    add_dom("DOM-N01", "Cyrillic 'a' (U+0430) homoglyph", "\u0430pi.example.com", "reject")
    add_dom("DOM-N02", "Cyrillic 'a' + 'e' confusable domain", "p\u0430yp\u0430l-\u0435xample.com", "reject")
    add_dom("DOM-N03", "Trailing dot FQDN rejected", "example.com.", "reject")
    add_dom("DOM-N04", "Leading dot rejected", ".example.com", "reject")
    add_dom("DOM-N05", "Empty label (double dot) rejected", "a..b.example.com", "reject")
    add_dom("DOM-N06", "Leading hyphen in label rejected", "-bad.example.com", "reject")
    add_dom("DOM-N07", "Trailing hyphen in label rejected", "bad-.example.com", "reject")
    add_dom("DOM-N08", "Port suffix rejected in domain field", "example.com:443", "reject")
    add_dom("DOM-N09", "IPv6-mapped IPv4 bracket literal rejected as domain", "[::ffff:127.0.0.1]", "reject")
    add_dom("DOM-N10", "Trailing whitespace rejected in domain field", "example.com ", "reject")

    def add_loop(
        vid: str,
        desc: str,
        host: str,
        expected_bool: bool,
        *,
        parity: str = "exact_3way",
        node_bool: bool | None = None,
        note: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "kind": "loopback",
            "description": desc,
            "parity": parity,
            "input": host,
            "expected": expected_bool,
            "python_expected": expected_bool,
            "node_expected": expected_bool if node_bool is None else node_bool,
            "go_expected": expected_bool,
        }
        if note:
            entry["note"] = note
        net_vectors.append(entry)

    add_loop("LOOP-P01", "IPv4 loopback 127.0.0.1", "127.0.0.1", True)
    add_loop("LOOP-P02", "IPv6 loopback ::1", "::1", True)
    add_loop("LOOP-P03", "Bracketed IPv6 loopback [::1]", "[::1]", True)
    add_loop("LOOP-P04", "Hostname localhost", "localhost", True)
    add_loop("LOOP-P05", "IPv6-mapped IPv4 loopback ::ffff:127.0.0.1", "::ffff:127.0.0.1", True)
    add_loop("LOOP-N01", "IPv6-mapped RFC1918 ::ffff:10.0.0.1", "::ffff:10.0.0.1", False)
    add_loop("LOOP-N02", "IPv6-mapped cloud metadata ::ffff:169.254.169.254", "::ffff:169.254.169.254", False)
    add_loop("LOOP-N03", "Public hostname example.com", "example.com", False)
    add_loop(
        "LOOP-D01",
        "IPv6-mapped 0.127.0.1 written as ::ffff:7f:1 (not 127.0.0.0/8)",
        "::ffff:7f:1",
        False,
        parity="exact_3way",
        node_bool=False,
        note=(
            "Closed in Drop-50 (TS 620fa23, HOST-01): TS isLoopbackHost replaced the ::ffff:7f "
            "prefix check with strict 128-bit IPv6 parsing, matching Python ipaddress and Go net/netip."
        ),
    )

    def add_url(
        vid: str,
        desc: str,
        raw_url: str,
        expected: str,
        *,
        parity: str = "exact_3way",
        py_expected: str | None = None,
        py_normalized: str | None = None,
        node_expected: str | None = None,
        node_normalized: str | None = None,
        go_expected: str | None = None,
        note: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "id": vid,
            "kind": "url",
            "description": desc,
            "parity": parity,
            "input": raw_url,
            "expected": expected,
            "python_expected": expected if py_expected is None else py_expected,
            "node_expected": expected if node_expected is None else node_expected,
            "go_expected": expected if go_expected is None else go_expected,
        }
        if expected == "accept" and parity == "exact_3way":
            norm = x402.normalize_request_url(raw_url)
            entry["expected_normalized"] = norm
        if py_normalized is not None:
            entry["python_normalized"] = py_normalized
        if node_normalized is not None:
            entry["node_normalized"] = node_normalized
        if note:
            entry["note"] = note
        net_vectors.append(entry)

    add_url("URL-P01", "Lowercase scheme/host, strip default :443, preserve query, drop fragment", "HTTPS://API.EXAMPLE.COM:443/v1/pay?a=1&b=2#frag", "accept")
    add_url("URL-P02", "Strip default :80 and insert root slash", "http://example.com:80", "accept")
    add_url("URL-P03", "Preserve non-default port :8443", "https://example.com:8443/v1", "accept")
    add_url("URL-N01", "Unsupported ftp:// scheme rejected", "ftp://example.com/file", "reject")
    add_url("URL-N02", "javascript: scheme rejected", "javascript:alert(1)", "reject")
    add_url("URL-N03", "Missing host (bare https://) rejected", "https://", "reject")
    add_url("URL-N04", "Empty URL rejected", "", "reject")
    add_url("URL-N05", "Out-of-range port 99999 rejected", "https://example.com:99999/a", "reject")
    add_url(
        "URL-D01",
        "Embedded userinfo credentials in URL",
        "https://user:pass@example.com/a",
        "reject",
        parity="exact_3way",
        py_expected="reject",
        node_expected="reject",
        go_expected="reject",
        note="Closed in Drop-51 (Python bc58f49, URL-01): Python x402_netted.normalize_request_url now rejects authority userinfo, matching TS, Go, and passport.parse_target_url.",
    )
    add_url(
        "URL-D02",
        "Backslash in URL authority/path",
        "https://example.com\\evil",
        "reject",
        parity="exact_3way",
        py_expected="reject",
        node_expected="reject",
        go_expected="reject",
        note="Closed in Drop-51 (Python bc58f49, URL-02): Python x402_netted.normalize_request_url now rejects backslashes, matching TS, Go, and passport.parse_target_url.",
    )
    add_url(
        "URL-D03",
        "IPv6-mapped IPv4 literal URL canonicalization",
        "http://[::ffff:127.0.0.1]/a",
        "accept",
        parity="documented_delta",
        py_expected="accept",
        py_normalized=x402.normalize_request_url("http://[::ffff:127.0.0.1]/a"),
        node_expected="accept",
        node_normalized="http://[::ffff:7f00:1]/a",
        go_expected="accept",
        note="WHATWG URL in Node converts ::ffff:127.0.0.1 to ::ffff:7f00:1; Python urlsplit retains dotted-quad ::ffff:127.0.0.1; Python passport.parse_target_url forbids IPv6 literals.",
    )
    add_url(
        "URL-D04",
        "Triple-slash URL https:///missing-host (RFC 3986 empty authority vs WHATWG slash collapse)",
        "https:///missing-host",
        "reject",
        parity="exact_3way",
        py_expected="reject",
        node_expected="reject",
        go_expected="reject",
        note="Closed in Drop-95 (TS v1.2.1 seal): @valun/x402 normalizeRequestUrl now rejects empty-authority triple-slash URLs, matching Python, Edge, and Go.",
    )

    for vid, desc, status, origin_url, location, pinned_hosts, carrying_pay in (
        ("RED-N01", "Unpinned cross-host HTTP 307 redirect blocked", 307, "https://merchant.example/pay", "https://evil.example/pay", [], False),
        ("RED-N02", "Unpinned cross-host HTTP 308 redirect blocked", 308, "https://merchant.example/pay", "https://evil.example/pay", [], False),
        ("RED-N03", "Cross-port HTTP 307 redirect blocked", 307, "https://merchant.example/pay", "https://merchant.example:8443/pay", [], False),
        ("RED-N04", "HTTPS-to-HTTP 307 scheme downgrade blocked", 307, "https://merchant.example/pay", "http://merchant.example/pay", [], False),
        ("RED-N05", "Cross-host HTTP 308 carrying PAYMENT-SIGNATURE blocked even when host pinned", 308, "https://merchant.example/pay", "https://pinned.example/pay", ["pinned.example"], True),
        ("RED-N06", "HTTP 307 redirect missing Location header blocked", 307, "https://merchant.example/pay", "", [], False),
    ):
        net_vectors.append(
            {
                "id": vid,
                "kind": "redirect",
                "description": desc,
                "parity": "exact_3way",
                "status": status,
                "origin_url": origin_url,
                "location": location,
                "allowed_redirect_hosts": pinned_hosts,
                "carrying_payment": carrying_pay,
                "expected": "reject",
            }
        )

    # ------------------------------------------------------------------
    # 4. valun-denial-receipt/1 Hedged-Schnorr Signing & Tamper Vectors
    # ------------------------------------------------------------------
    kp1 = schnorr.KeyPair.from_seed(b"valun-conformance-root-agent-1")
    kp2 = schnorr.KeyPair.from_seed(b"valun-conformance-root-agent-2")
    denial_vectors: list[dict[str, Any]] = []

    def sign_denial_det(unsigned: dict[str, Any], kp: Any, aux_label: bytes) -> tuple[dict[str, Any], bytes, bytes, bytes]:
        canon = cbor.jcs_encode(unsigned)
        digest = passport.domain_digest(proxy.DENIAL_RECEIPT_TAG, unsigned)
        aux = cbor.blake2b256(b"valun-conformance/aux/denial/" + aux_label)
        sig65 = schnorr.schnorr_sign(digest, kp.secret_bytes, kp.pubkey, aux_rand=aux)
        assert (sig65[33] & 0x80) == 0
        receipt = {**unsigned, "signature": sig65.hex()}
        return receipt, canon, digest, sig65

    base_unsigned_1 = {
        "schema": proxy.DENIAL_RECEIPT_TAG,
        "receipt_id": "11" * 32,
        "passport_id": "22" * 32,
        "tool": "valun_pay",
        "error_code": "E_ZERO_CAP",
        "reason": "Payment blocked by default 0-sat spend cap",
        "escalation_required": True,
        "request_hash": cbor.blake2b256(b"req-1").hex(),
        "policy_seq": 0,
        "state_seq": 0,
        "issued_at": FIXED_NOW,
    }
    rec1, canon1, dig1, sig1 = sign_denial_det(base_unsigned_1, kp1, b"den-p01")
    denial_vectors.append(
        {
            "id": "DEN-P01",
            "description": "Valid valun-denial-receipt/1 (E_ZERO_CAP, keypair 1)",
            "parity": "exact_3way",
            "expected": "accept",
            "pubkey_hex": kp1.pubkey.hex(),
            "expected_canonical_jcs": canon1.decode("utf-8"),
            "expected_digest_hex": dig1.hex(),
            "receipt": rec1,
        }
    )

    base_unsigned_2 = {
        **base_unsigned_1,
        "receipt_id": "33" * 32,
        "error_code": "E_DOMAIN_DENIED",
        "reason": "Blocked counterparty: caf\u00e9-pay.example",
        "escalation_required": False,
        "request_hash": cbor.blake2b256(b"req-2").hex(),
        "policy_seq": 2,
        "state_seq": 5,
    }
    rec2, canon2, dig2, _ = sign_denial_det(base_unsigned_2, kp1, b"den-p02")
    denial_vectors.append(
        {
            "id": "DEN-P02",
            "description": "Valid valun-denial-receipt/1 with raw UTF-8 BMP character in reason",
            "parity": "exact_3way",
            "expected": "accept",
            "pubkey_hex": kp1.pubkey.hex(),
            "expected_canonical_jcs": canon2.decode("utf-8"),
            "expected_digest_hex": dig2.hex(),
            "receipt": rec2,
        }
    )

    base_unsigned_3 = {
        **base_unsigned_1,
        "receipt_id": "44" * 32,
        "error_code": "E_CAP_EXCEEDED",
        "reason": 'Cap "100" exceeded for <a&b>/pay',
        "request_hash": cbor.blake2b256(b"req-3").hex(),
        "policy_seq": 7,
        "state_seq": 19,
    }
    rec3, canon3, dig3, _ = sign_denial_det(base_unsigned_3, kp2, b"den-p03")
    denial_vectors.append(
        {
            "id": "DEN-P03",
            "description": "Valid valun-denial-receipt/1 with <>&/\" escaping (keypair 2)",
            "parity": "exact_3way",
            "expected": "accept",
            "pubkey_hex": kp2.pubkey.hex(),
            "expected_canonical_jcs": canon3.decode("utf-8"),
            "expected_digest_hex": dig3.hex(),
            "receipt": rec3,
        }
    )

    wrong_schema_unsigned = {**base_unsigned_1, "schema": "valun-denial-receipt/2"}
    wrong_schema_dig = passport.domain_digest(proxy.DENIAL_RECEIPT_TAG, wrong_schema_unsigned)
    wrong_schema_sig = schnorr.schnorr_sign(
        wrong_schema_dig, kp1.secret_bytes, kp1.pubkey, aux_rand=cbor.blake2b256(b"valun-conformance/aux/denial/ws")
    )

    for vid, desc, pk_hex, tampered in (
        ("DEN-N01", "1-bit flip in signature byte 0 (A parity prefix)", kp1.pubkey.hex(), {**rec1, "signature": _flip_bit(sig1, 0, 0x01).hex()}),
        ("DEN-N02", "1-bit flip in signature byte 32 (A.x LSB)", kp1.pubkey.hex(), {**rec1, "signature": _flip_bit(sig1, 32, 0x01).hex()}),
        ("DEN-N03", "1-bit flip in signature byte 64 (z LSB)", kp1.pubkey.hex(), {**rec1, "signature": _flip_bit(sig1, 64, 0x01).hex()}),
        ("DEN-N04", "Set signature z[0] high bit (0x80 signed-BigInt guard)", kp1.pubkey.hex(), {**rec1, "signature": _flip_bit(sig1, 33, 0x80).hex()}),
        ("DEN-N05", "1-bit tamper in signed body (state_seq 0 -> 1)", kp1.pubkey.hex(), {**rec1, "state_seq": 1}),
        ("DEN-N06", "Wrong schema string valun-denial-receipt/2", kp1.pubkey.hex(), {**wrong_schema_unsigned, "signature": wrong_schema_sig.hex()}),
        ("DEN-N07", "Wrong signer public key (keypair 2 vs keypair 1)", kp2.pubkey.hex(), rec1),
        ("DEN-N08", "Truncated signature (64 bytes / 128 hex chars)", kp1.pubkey.hex(), {**rec1, "signature": sig1[:64].hex()}),
    ):
        denial_vectors.append(
            {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "expected": "reject",
                "python_expected": "reject",
                "node_expected": "reject",
                "go_expected": "reject",
                "pubkey_hex": pk_hex,
                "receipt": tampered,
            }
        )

    denial_vectors.append(
        {
            "id": "DEN-D01",
            "description": "Uppercase hex characters in signature field",
            "parity": "documented_delta",
            "expected": "reject",
            "python_expected": "accept",
            "node_expected": "reject",
            "go_expected": "reject",
            "pubkey_hex": kp1.pubkey.hex(),
            "receipt": {**rec1, "signature": sig1.hex().upper()},
            "note": "TS proxy_client.mjs:190 and Go enforce strict lowercase hex; Python runtime_proxy.py:634 uses bytes.fromhex which accepts uppercase hex.",
        }
    )

    # ------------------------------------------------------------------
    # 5. #proof=v1z. Raw-DEFLATE Fragment Decoding & Anti-Zip-Bomb
    # ------------------------------------------------------------------
    proof_vectors: list[dict[str, Any]] = []
    min_obj = {"ok": True, "v": 1}
    min_frag = erc.encode_proof_fragment(min_obj, compress=True)
    uncomp_obj = {"mode": "uncompressed", "v": 1}
    uncomp_frag = erc.encode_proof_fragment(uncomp_obj, compress=False)

    exact_131072_bytes = _make_padded_proof_json(131_072)
    assert len(exact_131072_bytes) == 131_072
    frag_131072 = "v1z." + _b64u(_deflate_raw(exact_131072_bytes))
    frag_131073 = "v1z." + _b64u(_deflate_raw(_make_padded_proof_json(131_073)))
    frag_1mib = "v1z." + _b64u(_deflate_raw(b"\x00" * (1024 * 1024)))
    frag_trailing = "v1z." + _b64u(_deflate_raw(b'{"ok":true}') + b"\x00")
    frag_zlib = "v1z." + _b64u(zlib.compress(b'{"ok":true}'))
    frag_padded = "v1z." + base64.urlsafe_b64encode(_deflate_raw(b'{"ok":true}')).decode("ascii")
    if not frag_padded.endswith("="):
        frag_padded = "v1z." + base64.urlsafe_b64encode(_deflate_raw(b'{"a":1234}')).decode("ascii")
    assert frag_padded.endswith("=")
    frag_dup = "v1z." + _b64u(_deflate_raw(b'{"a":1,"a":2}'))
    frag_array = "v1z." + _b64u(_deflate_raw(b"[1,2,3]"))
    frag_bad_utf8 = "v1z." + _b64u(_deflate_raw(b'{"a":"\xff"}'))
    frag_nan = "v1z." + _b64u(_deflate_raw(b'{"a":NaN}'))

    for vid, desc, inp, exp_len, exp_sha in (
        ("PRF-P01", "Minimal v1z. raw-DEFLATE fragment", min_frag, len(cbor.jcs_encode(min_obj)), hashlib.sha256(cbor.jcs_encode(min_obj)).hexdigest()),
        ("PRF-P02", "Full viewer URL with #proof=v1z. fragment", f"https://viewer.example/valun_proof_viewer.html#proof={min_frag}", len(cbor.jcs_encode(min_obj)), hashlib.sha256(cbor.jcs_encode(min_obj)).hexdigest()),
        ("PRF-P03", "Viewer URL with benign query param and #proof=v1z. fragment", f"https://viewer.example/valun_proof_viewer.html?theme=dark#proof={min_frag}", len(cbor.jcs_encode(min_obj)), hashlib.sha256(cbor.jcs_encode(min_obj)).hexdigest()),
        ("PRF-P04", "Uncompressed v1j. fragment", f"#proof={uncomp_frag}", len(cbor.jcs_encode(uncomp_obj)), hashlib.sha256(cbor.jcs_encode(uncomp_obj)).hexdigest()),
        ("PRF-P05", "Exact 131,072 B raw-DEFLATE ceiling (pass)", f"#proof={frag_131072}", 131_072, hashlib.sha256(exact_131072_bytes).hexdigest()),
    ):
        proof_vectors.append(
            {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "expected": "accept",
                "input": inp,
                "expected_canonical_len": exp_len,
                "expected_canonical_sha256": exp_sha,
            }
        )

    for vid, desc, inp, code in (
        ("PRF-N01", "131,073 B anti-zip-bomb (1 byte over ceiling)", f"#proof={frag_131073}", "E_BUNDLE_TOO_LARGE"),
        ("PRF-N02", "1 MiB zero-filled raw-DEFLATE zip bomb", f"#proof={frag_1mib}", "E_BUNDLE_TOO_LARGE"),
        ("PRF-N03", "Bare query-param ?proof= leak rejected", f"?proof={min_frag}", "E_QUERY_LEAK_FORBIDDEN"),
        ("PRF-N04", "Full URL ?proof= query-param leak rejected", f"https://viewer.example/valun_proof_viewer.html?proof={min_frag}", "E_QUERY_LEAK_FORBIDDEN"),
        ("PRF-N05", "Full URL ?proof= combined with #proof= rejected", f"https://viewer.example/valun_proof_viewer.html?proof={min_frag}#proof={min_frag}", "E_QUERY_LEAK_FORBIDDEN"),
        ("PRF-N06", "Relative URL second query param &proof= rejected", f"/valun_proof_viewer.html?a=1&proof={min_frag}", "E_QUERY_LEAK_FORBIDDEN"),
        ("PRF-N07", "Trailing byte appended after raw-DEFLATE stream", frag_trailing, "E_FRAGMENT_FORMAT"),
        ("PRF-N08", "RFC 1950 zlib wrapper instead of RFC 1951 raw-DEFLATE", frag_zlib, "E_FRAGMENT_FORMAT"),
        ("PRF-N09", "Padded base64url (trailing '=') rejected", frag_padded, "E_FRAGMENT_FORMAT"),
        ("PRF-N10", "Duplicate JSON key inside decompressed bundle", frag_dup, "E_DUPLICATE_JSON_KEY"),
        ("PRF-N11", "Unknown fragment version prefix v2z.", "v2z.e30", "E_FRAGMENT_FORMAT"),
        ("PRF-N12", "Top-level JSON array instead of object", frag_array, "E_JSON_FORMAT"),
        ("PRF-N13", "Invalid UTF-8 byte sequence inside decompressed bundle", frag_bad_utf8, "E_INVALID_UTF8"),
    ):
        proof_vectors.append(
            {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "expected": "reject",
                "python_expected": "reject",
                "node_expected": "reject",
                "go_expected": "reject",
                "expected_code": code,
                "input": inp,
            }
        )

    proof_vectors.append(
        {
            "id": "PRF-D01",
            "description": "Raw JSON object string without v1z./v1j. prefix",
            "parity": "documented_delta",
            "expected": "reject",
            "python_expected": "reject",
            "node_expected": "accept",
            "go_expected": "reject",
            "input": '{"a":1}',
            "note": "Python decode_proof_fragment and Go require v1z./v1j. prefix; TS erc8004.mjs:283 accepts raw JSON starting with '{'.",
        }
    )
    proof_vectors.append(
        {
            "id": "PRF-D02",
            "description": "v1z. fragment containing non-standard JSON NaN",
            "parity": "exact_3way",
            "expected": "reject",
            "python_expected": "reject",
            "node_expected": "reject",
            "go_expected": "reject",
            "input": frag_nan,
            "note": "Closed in Drop-51 (Python bc58f49, PROOF-02): Python decode_proof_fragment now passes parse_constant=_reject_constant, rejecting NaN/Infinity like TS and Go.",
        }
    )

    # ------------------------------------------------------------------
    # 6. x402 V2 Wire Strictness, Signing & Mandate Seq Bounds [1, 4]
    # ------------------------------------------------------------------
    x402_vectors: list[dict[str, Any]] = []

    for vid, desc, raw_val, exp in (
        ("AMT-P01", "Canonical positive integer string '1'", "1", "accept"),
        ("AMT-P02", "Canonical positive integer string '42000'", "42000", "accept"),
        ("AMT-P03", "Maximum signed 63-bit integer string 2^63 - 1", str(MAX_I63), "accept"),
        ("AMT-N01", "Zero rejected for positive amount", "0", "reject"),
        ("AMT-N02", "Leading zero rejected ('01')", "01", "reject"),
        ("AMT-N03", "Negative integer string rejected ('-5')", "-5", "reject"),
        ("AMT-N04", "Leading plus sign rejected ('+5')", "+5", "reject"),
        ("AMT-N05", "Decimal point string rejected ('1.0')", "1.0", "reject"),
        ("AMT-N06", "Scientific notation string rejected ('1e3')", "1e3", "reject"),
        ("AMT-N07", "Leading whitespace string rejected (' 10')", " 10", "reject"),
        ("AMT-N08", "JSON integer 10 (not string) rejected", 10, "reject"),
        ("AMT-N09", "Underscore separator rejected ('1_000')", "1_000", "reject"),
    ):
        x402_vectors.append(
            {
                "id": vid,
                "kind": "amount",
                "description": desc,
                "parity": "exact_3way",
                "input": raw_val,
                "expected": exp,
            }
        )

    x402_vectors.append(
        {
            "id": "AMT-D01",
            "kind": "amount",
            "description": "2^63 (9223372036854775808, 1 above MAX_I63)",
            "parity": "documented_delta",
            "input": str(MAX_I63 + 1),
            "expected": "reject",
            "python_atomic_expected": "reject",
            "python_x402_helper_expected": "accept",
            "node_expected": "reject",
            "go_expected": "reject",
            "note": "TS x402.parseAmount, Python passport.parse_atomic_int_str, and Go ParseAmount reject 2^63; Python x402_netted._parse_amount_str omits the upper bound check (enforced later during signing).",
        }
    )

    # Signed PAYMENT-REQUIRED & PAYMENT-SIGNATURE deterministic fixture
    vault_id = b"\xaa" * 32
    mandate_id16 = b"\xbb" * 16
    pay_to = "merchant:conformance-test"
    merchant_id16 = ap2.compute_merchant_id16(pay_to)
    quote_id = "cc" * 32
    nonce_hex = "dd" * 16
    req_url = "https://merchant.example/v1/resource"
    pr_payload = {
        "x402Version": 2,
        "error": "Payment Required",
        "resource": {
            "url": req_url,
            "description": "Valun conformance fixture",
            "mimeType": "application/json",
        },
        "accepts": [
            {
                "scheme": "valun-netted",
                "network": NEUTRAL_OFFLINE_NETWORK,
                "amount": "100",
                "asset": "BTC-SAT",
                "payTo": pay_to,
                "maxTimeoutSeconds": 60,
                "extra": {
                    "vaultId": vault_id.hex(),
                    "slot3PredicateHash": DEFAULT_MANDATE_PREDICATE_HASH,
                    "creditTierRequired": 0,
                    "warrantyRequired": False,
                    "quoteId": quote_id,
                    "merchantId16": merchant_id16.hex(),
                    "expiresAt": FIXED_NOW + 60,
                    "method": "POST",
                    "latticeScale": 1,
                },
            }
        ],
    }
    pr_b64 = x402.encode_x402_header(pr_payload)
    x402_vectors.append(
        {
            "id": "X402-P01",
            "kind": "payment_required",
            "description": "Valid ASCII x402 V2 PAYMENT-REQUIRED header (exact canonical base64)",
            "parity": "exact_3way",
            "expected": "accept",
            "header_b64": pr_b64,
            "expected_amount": "100",
            "expected_url": req_url,
        }
    )

    def build_signed_ps(seq_val: int, aux_tag: str) -> tuple[str, dict[str, Any], bytes, bytes, str]:
        rcpt_msg, receipt97 = _make_receipt97_deterministic(
            mods, kp1, vault_id, mandate_id16, seq_val, 100, merchant_id16, aux_tag.encode("ascii")
        )
        voucher: dict[str, Any] = {
            "version": 2,
            "quoteId": quote_id,
            "method": "POST",
            "url": req_url,
            "amount": "100",
            "asset": "BTC-SAT",
            "payTo": pay_to,
            "payer": kp1.pubkey.hex(),
            "nonce": nonce_hex,
            "seq": seq_val,
            "issuedAt": FIXED_NOW,
            "expiresAt": FIXED_NOW + 60,
            "vaultId": vault_id.hex(),
            "mandateId": mandate_id16.hex(),
            "merchantId16": merchant_id16.hex(),
            "receipt97Hex": receipt97.hex(),
        }
        v_msg = x402.voucher_signing_message(voucher)
        v_sig = schnorr.schnorr_sign(
            v_msg,
            kp1.secret_bytes,
            kp1.pubkey,
            aux_rand=cbor.blake2b256(b"valun-conformance/aux/voucher/" + aux_tag.encode("ascii")),
        )
        voucher["signatureHex"] = v_sig.hex()
        env = {
            "x402Version": 2,
            "scheme": "valun-netted",
            "network": NEUTRAL_OFFLINE_NETWORK,
            "resource": pr_payload["resource"],
            "accepted": pr_payload["accepts"][0],
            "payload": {"voucher": voucher},
        }
        tx_id = x402.compute_voucher_tx_id(voucher)
        return x402.encode_x402_header(env), env, rcpt_msg, v_msg, tx_id

    ps_b64, ps_env, rcpt_msg_1, v_msg_1, tx_id_1 = build_signed_ps(1, "seq1")
    x402_vectors.append(
        {
            "id": "X402-P02",
            "kind": "payment_signature",
            "description": "Valid signed x402 V2 PAYMENT-SIGNATURE header (seq=1, voucher + 97 B receipt)",
            "parity": "exact_3way",
            "expected": "accept",
            "header_b64": ps_b64,
            "expected_receipt_msg_hex": rcpt_msg_1.hex(),
            "expected_voucher_msg_hex": v_msg_1.hex(),
            "expected_tx_id_hex": tx_id_1,
            "payer_pubkey_hex": kp1.pubkey.hex(),
            "vault_id_hex": vault_id.hex(),
            "mandate_id_hex": mandate_id16.hex(),
            "merchant_id16_hex": merchant_id16.hex(),
        }
    )

    # Exact 65,536 B and 65,537 B decoded PAYMENT-REQUIRED header JSON
    def make_sized_pr(total_json_bytes: int) -> str:
        skeleton = json.loads(json.dumps(pr_payload))
        skeleton["resource"]["description"] = ""
        base_len = len(x402._canonical_json_bytes(skeleton))
        skeleton["resource"]["description"] = "x" * (total_json_bytes - base_len)
        raw = x402._canonical_json_bytes(skeleton)
        assert len(raw) == total_json_bytes
        return _b64(raw)

    x402_vectors.append(
        {
            "id": "X402-P03",
            "kind": "payment_required",
            "description": "Exact 65,536 B decoded PAYMENT-REQUIRED JSON ceiling (pass)",
            "parity": "exact_3way",
            "expected": "accept",
            "header_b64": make_sized_pr(65_536),
            "expected_amount": "100",
            "expected_url": req_url,
        }
    )
    x402_vectors.append(
        {
            "id": "X402-N01",
            "kind": "payment_required",
            "description": "PAYMENT-REQUIRED with stripped base64 '=' padding rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": _b64(b'{"a":12}').rstrip("="),
        }
    )
    x402_vectors.append(
        {
            "id": "X402-N02",
            "kind": "payment_required",
            "description": "PAYMENT-REQUIRED with duplicate JSON key rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": _b64(b'{"x402Version":2,"x402Version":2,"resource":{"url":"https://merchant.example/"},"accepts":[]}'),
        }
    )
    pr_num_amt = json.loads(json.dumps(pr_payload))
    pr_num_amt["accepts"][0]["amount"] = 100
    x402_vectors.append(
        {
            "id": "X402-N03",
            "kind": "payment_required",
            "description": "PAYMENT-REQUIRED with numeric amount (not string) rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": _b64(x402._canonical_json_bytes(pr_num_amt)),
        }
    )
    pr_v1 = json.loads(json.dumps(pr_payload))
    pr_v1["x402Version"] = 1
    x402_vectors.append(
        {
            "id": "X402-N04",
            "kind": "payment_required",
            "description": "PAYMENT-REQUIRED with x402Version=1 rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": _b64(x402._canonical_json_bytes(pr_v1)),
        }
    )
    ps_bad_vsig = json.loads(json.dumps(ps_env))
    ps_bad_vsig["payload"]["voucher"]["signatureHex"] = _flip_bit(
        bytes.fromhex(ps_bad_vsig["payload"]["voucher"]["signatureHex"]), 64, 0x01
    ).hex()
    x402_vectors.append(
        {
            "id": "X402-N05",
            "kind": "payment_signature",
            "description": "PAYMENT-SIGNATURE with 1-bit flip in voucher signature rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": x402.encode_x402_header(ps_bad_vsig),
            "payer_pubkey_hex": kp1.pubkey.hex(),
            "vault_id_hex": vault_id.hex(),
            "mandate_id_hex": mandate_id16.hex(),
            "merchant_id16_hex": merchant_id16.hex(),
        }
    )
    ps_bad_rcpt = json.loads(json.dumps(ps_env))
    ps_bad_rcpt["payload"]["voucher"]["receipt97Hex"] = _flip_bit(
        bytes.fromhex(ps_bad_rcpt["payload"]["voucher"]["receipt97Hex"]), 96, 0x01
    ).hex()
    x402_vectors.append(
        {
            "id": "X402-N06",
            "kind": "payment_signature",
            "description": "PAYMENT-SIGNATURE with 1-bit flip in embedded 97 B receipt rejected",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": x402.encode_x402_header(ps_bad_rcpt),
            "payer_pubkey_hex": kp1.pubkey.hex(),
            "vault_id_hex": vault_id.hex(),
            "mandate_id_hex": mandate_id16.hex(),
            "merchant_id16_hex": merchant_id16.hex(),
        }
    )
    x402_vectors.append(
        {
            "id": "X402-N07",
            "kind": "payment_required",
            "description": "65,537 B decoded PAYMENT-REQUIRED JSON (1 byte over ceiling, fail)",
            "parity": "exact_3way",
            "expected": "reject",
            "header_b64": make_sized_pr(65_537),
        }
    )
    x402_vectors.append(
        {
            "id": "X402-D01",
            "kind": "x402_header_encoding",
            "description": "Non-ASCII UTF-8 inside x402 header JSON encoding (ensure_ascii delta)",
            "parity": "documented_delta",
            "expected": "accept",
            "payload": {"desc": "caf\u00e9"},
            "python_expected_b64": x402.encode_x402_header({"desc": "caf\u00e9"}),
            "node_expected_b64": _b64(cbor.jcs_encode({"desc": "caf\u00e9"})),
            "go_expected_b64": _b64(cbor.jcs_encode({"desc": "caf\u00e9"})),
            "note": "Python ap2_bridge.py:171 omits ensure_ascii=False, emitting \\u00e9; TS encodeX402Header and Go emit raw UTF-8. Both decode to identical JSON objects.",
        }
    )

    # Mandate seq bounds 1 <= seq <= 4 (default breach predicate)
    for vid, seq_val, exp in (
        ("SEQ-N01", -1, "reject"),
        ("SEQ-N02", 0, "reject"),
        ("SEQ-P01", 1, "accept"),
        ("SEQ-P02", 2, "accept"),
        ("SEQ-P03", 3, "accept"),
        ("SEQ-P04", 4, "accept"),
        ("SEQ-N03", 5, "reject"),
    ):
        x402_vectors.append(
            {
                "id": vid,
                "kind": "mandate_seq",
                "description": f"Default mandate breach predicate seq={seq_val} ({'in' if exp == 'accept' else 'outside'} [1, 4])",
                "parity": "exact_3way",
                "seq": seq_val,
                "predicate_hash": DEFAULT_MANDATE_PREDICATE_HASH,
                "expected": exp,
            }
        )

    suites = {
        "jcs_canonicalization": jcs_vectors,
        "http_strict_headers": http_vectors,
        "domain_url_redirect": net_vectors,
        "denial_receipt_schnorr": denial_vectors,
        "proof_fragment_v1z": proof_vectors,
        "x402_v2_wire": x402_vectors,
    }

    def _is_positive(v: dict[str, Any]) -> bool:
        e = v["expected"]
        return e == "accept" or e is True

    core_pos = sum(1 for arr in suites.values() for v in arr if v["parity"] != "documented_delta" and _is_positive(v))
    core_neg = sum(1 for arr in suites.values() for v in arr if v["parity"] != "documented_delta" and not _is_positive(v))
    delta_cnt = sum(1 for arr in suites.values() for v in arr if v["parity"] == "documented_delta")

    remaining_deltas = [v["id"] for arr in suites.values() for v in arr if v["parity"] == "documented_delta"]
    closed_deltas = ["JCS-D01", "LOOP-D01", "URL-D01", "URL-D02", "URL-D04", "PRF-D02"]

    return {
        "schema": SCHEMA_ID,
        "protocol_version": PROTOCOL_VERSION,
        "source_commits": {
            "python_valun_core": SEALED_PY_COMMIT,
            "python_valun_core_code": SEALED_PY_CODE_COMMIT,
            "typescript_valun_x402": SEALED_TS_COMMIT,
        },
        "constants": {
            "max_i63": str(MAX_I63),
            "max_http_header_bytes": MAX_HTTP_HEADER_BYTES,
            "max_proof_bundle_bytes": MAX_PROOF_BUNDLE_BYTES,
            "max_proof_fragment_chars": 98_304,
            "default_mandate_min_seq": 1,
            "default_mandate_max_seq": 4,
            "default_mandate_predicate_hash": DEFAULT_MANDATE_PREDICATE_HASH,
            "denial_receipt_tag": proxy.DENIAL_RECEIPT_TAG,
            "neutral_offline_network": NEUTRAL_OFFLINE_NETWORK,
        },
        "summary": {
            "total": core_pos + core_neg + delta_cnt,
            "core_total": core_pos + core_neg,
            "core_positive": core_pos,
            "core_negative": core_neg,
            "documented_deltas": delta_cnt,
            "previous_documented_deltas": PREVIOUS_DOCUMENTED_DELTAS,
            "closed_delta_count": len(closed_deltas),
            "closed_deltas": closed_deltas,
            "remaining_delta_ids": remaining_deltas,
            "suite_counts": {k: len(v) for k, v in suites.items()},
        },
        "suites": suites,
    }


def verify_python(mods: dict[str, Any], doc: dict[str, Any]) -> dict[str, int]:
    ap2 = mods["ap2"]
    cbor = mods["cbor"]
    erc = mods["erc"]
    passport = mods["passport"]
    proxy = mods["proxy"]
    schnorr = mods["schnorr"]
    x402 = mods["x402"]

    suites = doc["suites"]
    passed = 0
    failed = 0

    def check(cond: bool, vid: str, msg: str) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"FAIL [python] {vid}: {msg}", file=sys.stderr)

    # 1. JCS
    for v in suites["jcs_canonicalization"]:
        vid = v["id"]
        exp = v.get("python_expected", v["expected"])
        raw = v["input_json"].encode("utf-8")
        if exp == "accept":
            parsed = passport.strict_json_loads_bytes(raw)
            canon = cbor.jcs_encode(parsed)
            ok = canon.decode("utf-8") == v["expected_canonical"] and hashlib.sha256(canon).hexdigest() == v["expected_sha256"]
            if v.get("rfc8785_delta"):
                ok = ok and _rfc8785_utf16be_dumps(parsed) == v["expected_rfc8785_utf16be"]
            check(ok, vid, f"canonical mismatch: got {canon!r}")
        else:
            try:
                passport.strict_json_loads_bytes(raw)
                check(False, vid, "expected rejection but succeeded")
            except Exception:
                check(True, vid, "")

    # 2. Strict HTTP headers
    for v in suites["http_strict_headers"]:
        vid = v["id"]
        raw = base64.b64decode(v["raw_base64"])
        assert len(raw) == v["raw_len"]
        assert hashlib.sha256(raw).hexdigest() == v["raw_sha256"]
        stream = io.BytesIO(raw)
        if v["expected"] == "accept":
            try:
                block = proxy.read_strict_http_headers(stream, max_bytes=MAX_HTTP_HEADER_BYTES)
                check(len(block) == v["expected_consumed_bytes"], vid, f"consumed {len(block)} != {v['expected_consumed_bytes']}")
            except Exception as exc:
                check(False, vid, f"unexpected error: {exc}")
        else:
            try:
                proxy.read_strict_http_headers(stream, max_bytes=MAX_HTTP_HEADER_BYTES)
                check(False, vid, "expected rejection but succeeded")
            except Exception:
                check(True, vid, "")

    # 3. Domain / Loopback / URL / Redirect
    kp1 = schnorr.KeyPair.from_seed(b"valun-conformance-root-agent-1")
    for v in suites["domain_url_redirect"]:
        vid = v["id"]
        kind = v["kind"]
        if kind == "domain":
            if v["expected"] == "accept":
                got = passport.normalize_domain(v["input"])
                check(got == v["expected_normalized"], vid, f"got {got!r}")
            else:
                try:
                    passport.normalize_domain(v["input"])
                    check(False, vid, "expected rejection")
                except Exception:
                    check(True, vid, "")
        elif kind == "loopback":
            got_b = proxy._is_loopback_host(v["input"])
            check(got_b is v["python_expected"], vid, f"got {got_b!r}")
        elif kind == "url":
            exp = v["python_expected"]
            if exp == "accept":
                got = x402.normalize_request_url(v["input"])
                want = v.get("python_normalized", v.get("expected_normalized"))
                check(got == want, vid, f"got {got!r}, want {want!r}")
            else:
                try:
                    x402.normalize_request_url(v["input"])
                    check(False, vid, "expected rejection")
                except Exception:
                    check(True, vid, "")
            # Also confirm passport.parse_target_url strictly rejects URL-D01/D02/D03
            if vid in ("URL-D01", "URL-D02", "URL-D03", "URL-D04"):
                try:
                    passport.parse_target_url(v["input"])
                    check(False, vid + ":passport", "passport.parse_target_url should reject")
                except Exception:
                    check(True, vid + ":passport", "")
        elif kind == "redirect":
            status = v["status"]
            loc = v["location"]

            def _mock_urlopen(req: Any, timeout: float = 10.0) -> Any:
                hdrs = {"Location": loc} if loc else {}
                raise urllib.error.HTTPError(req.full_url, status, "Redirect", hdrs, io.BytesIO(b""))  # type: ignore[arg-type]

            client = x402.X402NettedClient(
                agent_sk=int.from_bytes(kp1.secret_bytes, "big"),
                default_mandate_id16=b"\xbb" * 16,
                urlopen_fn=_mock_urlopen,
            )
            hdrs = {"PAYMENT-SIGNATURE": "e30="} if v["carrying_payment"] else {}
            try:
                client.probe_payment_required(v["origin_url"], method="POST", headers=hdrs)
                check(False, vid, "expected redirect block")
            except x402.X402Error as exc:
                check(exc.error_reason == "redirect_blocked", vid, f"wrong reason {exc.error_reason!r}")

    # 4. Denial receipts
    for v in suites["denial_receipt_schnorr"]:
        vid = v["id"]
        exp = v.get("python_expected", v["expected"])
        rec = v["receipt"]
        ok_sig = proxy.verify_denial_receipt(rec, v["pubkey_hex"])
        if exp == "accept":
            if "expected_digest_hex" in v:
                unsigned = {k: val for k, val in rec.items() if k != "signature"}
                dig = passport.domain_digest(proxy.DENIAL_RECEIPT_TAG, unsigned).hex()
                ok_sig = ok_sig and dig == v["expected_digest_hex"]
            check(ok_sig, vid, "expected valid denial receipt")
        else:
            check(not ok_sig, vid, "expected invalid denial receipt")

    # 5. Proof fragments
    for v in suites["proof_fragment_v1z"]:
        vid = v["id"]
        exp = v.get("python_expected", v["expected"])
        if exp == "accept":
            obj = erc.decode_proof_fragment(v["input"])
            if "expected_canonical_sha256" in v:
                canon = cbor.jcs_encode(obj)
                check(
                    len(canon) == v["expected_canonical_len"]
                    and hashlib.sha256(canon).hexdigest() == v["expected_canonical_sha256"],
                    vid,
                    "decoded proof canonical digest mismatch",
                )
            else:
                check(isinstance(obj, dict), vid, "expected dict for documented delta")
        else:
            try:
                erc.decode_proof_fragment(v["input"])
                check(False, vid, "expected rejection")
            except Exception:
                check(True, vid, "")

    # 6. x402 V2 wire & mandate seq bounds
    sealed_offline_net = x402.X402_NETWORK + "-offline"
    for v in suites["x402_v2_wire"]:
        vid = v["id"]
        kind = v["kind"]
        if kind == "amount":
            if v["parity"] == "documented_delta":
                try:
                    passport.parse_atomic_int_str(v["input"], allow_zero=False)
                    check(False, vid, "passport should reject 2^63")
                except Exception:
                    got_x = x402._parse_amount_str(v["input"])
                    check(str(got_x) == v["input"], vid, "x402 helper mismatch")
            elif v["expected"] == "accept":
                a1 = x402._parse_amount_str(v["input"])
                a2 = passport.parse_atomic_int_str(v["input"], allow_zero=False)
                check(str(a1) == v["input"] and a1 == a2, vid, "amount parse mismatch")
            else:
                ok_x = False
                ok_p = False
                try:
                    x402._parse_amount_str(v["input"])
                except Exception:
                    ok_x = True
                try:
                    passport.parse_atomic_int_str(v["input"], allow_zero=False)
                except Exception:
                    ok_p = True
                check(ok_x and ok_p, vid, f"expected rejection (x402={ok_x}, passport={ok_p})")
        elif kind == "payment_required":
            if v["expected"] == "accept":
                obj = x402.decode_x402_header(v["header_b64"])
                check(
                    obj["x402Version"] == 2
                    and obj["accepts"][0]["amount"] == v["expected_amount"]
                    and x402.normalize_request_url(obj["resource"]["url"]) == v["expected_url"],
                    vid,
                    "decoded PAYMENT-REQUIRED mismatch",
                )
            else:
                rejected = False
                try:
                    obj = x402.decode_x402_header(v["header_b64"])
                    if obj.get("x402Version") != 2:
                        rejected = True
                    else:
                        for acc in obj.get("accepts", []):
                            x402._parse_amount_str(acc.get("amount"))
                except Exception:
                    rejected = True
                check(rejected, vid, "expected PAYMENT-REQUIRED rejection")
        elif kind == "payment_signature":
            if v["expected"] == "accept":
                env = x402.decode_x402_header(v["header_b64"])
                voucher = env["payload"]["voucher"]
                v_msg = x402.voucher_signing_message(voucher)
                pk = bytes.fromhex(v["payer_pubkey_hex"])
                v_sig = bytes.fromhex(voucher["signatureHex"])
                r97 = bytes.fromhex(voucher["receipt97Hex"])
                rcpt = ap2.verify_mandate_receipt(
                    r97,
                    vault_nft_id=bytes.fromhex(v["vault_id_hex"]),
                    agent_pk=pk,
                    mandate_id16=bytes.fromhex(v["mandate_id_hex"]),
                    expected_merchant_id16=bytes.fromhex(v["merchant_id16_hex"]),
                )
                ok = (
                    v_msg.hex() == v["expected_voucher_msg_hex"]
                    and x402.compute_voucher_tx_id(voucher) == v["expected_tx_id_hex"]
                    and schnorr.schnorr_verify(v_sig, v_msg, pk)
                    and rcpt.seq == 1
                    and rcpt.amount == 100
                )
                check(ok, vid, "signed PAYMENT-SIGNATURE verification failed")
            else:
                rejected = False
                try:
                    env = x402.decode_x402_header(v["header_b64"])
                    voucher = env["payload"]["voucher"]
                    v_msg = x402.voucher_signing_message(voucher)
                    pk = bytes.fromhex(v["payer_pubkey_hex"])
                    if not schnorr.schnorr_verify(bytes.fromhex(voucher["signatureHex"]), v_msg, pk):
                        rejected = True
                    else:
                        ap2.verify_mandate_receipt(
                            bytes.fromhex(voucher["receipt97Hex"]),
                            vault_nft_id=bytes.fromhex(v["vault_id_hex"]),
                            agent_pk=pk,
                            mandate_id16=bytes.fromhex(v["mandate_id_hex"]),
                            expected_merchant_id16=bytes.fromhex(v["merchant_id16_hex"]),
                        )
                except Exception:
                    rejected = True
                check(rejected, vid, "expected PAYMENT-SIGNATURE tamper rejection")
        elif kind == "x402_header_encoding":
            got_b64 = x402.encode_x402_header(v["payload"])
            check(got_b64 == v["python_expected_b64"], vid, f"got {got_b64!r}")
        elif kind == "mandate_seq":
            seq_val = v["seq"]
            client = x402.X402NettedClient(
                agent_sk=int.from_bytes(kp1.secret_bytes, "big"),
                default_mandate_id16=b"\xbb" * 16,
                clock_fn=lambda: FIXED_NOW,
            )
            requirement = {
                "scheme": "valun-netted",
                "network": sealed_offline_net,
                "amount": "100",
                "asset": "BTC-SAT",
                "payTo": "merchant:conformance-test",
                "maxTimeoutSeconds": 60,
                "extra": {
                    "vaultId": "aa" * 32,
                    "slot3PredicateHash": v["predicate_hash"],
                    "quoteId": "cc" * 32,
                    "expiresAt": FIXED_NOW + 60,
                    "method": "POST",
                },
            }
            resource = {"url": "https://merchant.example/v1/resource"}
            if v["expected"] == "accept":
                _, _, _, _ = client.sign_payment_for_requirement(
                    requirement, resource, url="https://merchant.example/v1/resource", method="POST", seq=seq_val
                )
                check(True, vid, "")
            else:
                try:
                    client.sign_payment_for_requirement(
                        requirement, resource, url="https://merchant.example/v1/resource", method="POST", seq=seq_val
                    )
                    check(False, vid, f"expected seq={seq_val} rejection")
                except x402.X402Error as exc:
                    check(exc.error_reason == "ap2_seq_exceeds_max", vid, f"wrong reason {exc.error_reason!r}")

    # Live hedged-Schnorr distinct-nonce smoke check (not persisted to JSON)
    smoke_msg = cbor.blake2b256(b"valun-conformance-live-hedged-smoke")
    s_a = kp1.sign(smoke_msg)
    s_b = kp1.sign(smoke_msg)
    check(
        s_a != s_b
        and schnorr.schnorr_verify(s_a, smoke_msg, kp1.pubkey)
        and schnorr.schnorr_verify(s_b, smoke_msg, kp1.pubkey),
        "LIVE-HEDGED-SCHNORR",
        "fresh-entropy hedged Schnorr failed or collided",
    )

    return {"passed": passed, "failed": failed}


def check_hygiene(root: Path) -> None:
    allowed_imports = set(sys.stdlib_module_names) | {"valun_core", "__future__"}
    py_checked = 0
    for py_file in sorted(root.rglob("*.py")):
        if any(p.startswith(".tmp-") for p in py_file.parts) or ".git" in py_file.parts or "__pycache__" in py_file.parts:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in allowed_imports:
                        raise AssertionError(f"Third-party import {top!r} in {py_file}")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".")[0]
                    if top not in allowed_imports:
                        raise AssertionError(f"Third-party import {top!r} in {py_file}")
        py_checked += 1

    text_exts = {".py", ".mjs", ".js", ".ts", ".go", ".mod", ".json", ".md", ".yml", ".yaml", ".txt"}
    scanned = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(p.startswith(".tmp-") for p in path.parts) or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.suffix.lower() not in text_exts and path.name not in {"LICENSE", ".gitignore"}:
            continue
        content = path.read_text(encoding="utf-8")
        low = content.lower()
        for tok in _FORBIDDEN_SUBSTRINGS:
            if tok in low:
                raise AssertionError(f"Forbidden internal token detected in {path}")
        if _FORBIDDEN_WORD_RE.search(content):
            raise AssertionError(f"Forbidden internal word detected in {path}")
        scanned += 1
    print(f"HYGIENE OK: {py_checked} Python AST files stdlib-only; {scanned} repo files 0 jargon hits.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate and verify Valun v1.2.1 conformance vectors.")
    parser.add_argument("--snap", type=Path, default=DEFAULT_SNAP, help="Path to read-only sealed valun-core tree")
    parser.add_argument("--out", type=Path, default=DEFAULT_VECTORS, help="Path to conformance vectors JSON")
    parser.add_argument("--generate", action="store_true", help="Generate vectors JSON from sealed valun-core")
    parser.add_argument("--verify", action="store_true", help="Verify vectors JSON against sealed valun-core")
    parser.add_argument("--check-hygiene", action="store_true", help="Run stdlib AST and zero-jargon checks")
    args = parser.parse_args()

    if not (args.generate or args.verify or args.check_hygiene):
        args.generate = True
        args.verify = True
        args.check_hygiene = True

    mods: dict[str, Any] | None = None
    doc: dict[str, Any] | None = None
    if args.generate or args.verify:
        mods = _load_valun_core(args.snap)

    if args.generate:
        assert mods is not None
        doc = build_vectors(mods)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        args.out.write_bytes(serialized.encode("utf-8"))
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        s = doc["summary"]
        print(
            f"GENERATED {args.out}: total={s['total']} "
            f"(core={s['core_total']}: +{s['core_positive']} / -{s['core_negative']}, "
            f"deltas={s['documented_deltas']}), sha256={digest}"
        )

    if args.verify:
        assert mods is not None
        if doc is None:
            doc = json.loads(args.out.read_text(encoding="utf-8"))
        res = verify_python(mods, doc)
        print(f"PYTHON VERIFY ({SEALED_PY_COMMIT[:7]}): passed={res['passed']} failed={res['failed']}")
        if res["failed"] != 0:
            return 1

    if args.check_hygiene:
        check_hygiene(REPO_ROOT)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
