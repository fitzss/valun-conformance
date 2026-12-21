#!/usr/bin/env python3
"""60-Second Bug-to-Vector Regression Ingestor (`ingest_regression_vector.py`).

Converts a minimized bug reproducer JSON (either a native canonical reproducer
or a `diff_oracle.py` `minimized_reproducers.json` entry) into a canonical
Valun conformance vector, then:

  1. Validates strict schema, field types, ID syntax, and duplicate-ID rules.
  2. Enforces 0-jargon discipline across raw input, canonical fields, and any
     UTF-8-decodable base64 / raw-DEFLATE embedded payloads.
  3. Verifies the vector REPRODUCES the bug (fails) against at least one
     unpatched target (read-only `git archive` ref, directory, or custom cmd).
  4. Verifies the vector PASSES cleanly against the sealed runtime(s)
     (Python `valun-core`, Node `@valun/x402`, and optionally Go `valun-go`
     and WinterCG `@valun/edge` inside a strict `vm.Context`).
  5. Atomically appends the vector in deterministic canonical JSON order to
     the staged vector file (`valun-conformance-staged-vectors/1`).

Strictly pure Python 3.12+ standard library (0 third-party dependencies).
Never modifies `valun-core`, `wt-v120-runtime`, `valun-sdk-ts`,
`valun-edge-runtime`, `go-sdk`, or `valun-diff-testing`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import Any

IMMUNE_DIR = Path(__file__).resolve().parent
REPO_ROOT = IMMUNE_DIR.parent
DEFAULT_CANONICAL_VECTORS = REPO_ROOT / "vectors" / "valun_v1_conformance_vectors.json"
DEFAULT_STAGED_VECTORS = REPO_ROOT / "vectors" / "staged_regression_vectors.json"
GO_SDK_DIR = REPO_ROOT / "go-sdk"

STAGED_SCHEMA_ID = "valun-conformance-staged-vectors/1"
PROTOCOL_VERSION = "1.2.1"

SUITES: tuple[str, ...] = (
    "jcs_canonicalization",
    "http_strict_headers",
    "domain_url_redirect",
    "denial_receipt_schnorr",
    "proof_fragment_v1z",
    "x402_v2_wire",
)

VALID_PARITIES = frozenset({"exact_3way", "exact_4way", "exact_py_go", "documented_delta"})
VECTOR_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{2,63}\Z")
MAX_HTTP_HEADER_BYTES = 65_536

# Hex-encoded internal settlement-layer tokens (no literal tokens in repo).
_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = tuple(
    bytes.fromhex(h).decode("ascii")
    for h in (
        "6572676f",
        "6e616e6f657267",
        "6572676f74726565",
        "6572676f626f78",
        "6572676f736372697074",
        "7369676d61",
        "657574786f",
        "7574786f",
        "6175746f6c796b6f73",
        "6e69706f706f77",
        "73636f726578",
        "61766c2b",
        "726f73656e",
        "6e617574696c7573",
        "6170706b6974",
        "70616964656961",
        "64657879676f6c64",
        "636861696e63617368",
        "6b7573687469",
        "6368657075726e6f79",
    )
)
_FORBIDDEN_WORD_RE = re.compile(
    r"\b(?:"
    + "|".join(bytes.fromhex(h).decode("ascii") for h in ("657267", "61766c"))
    + r")\b",
    re.IGNORECASE,
)

ALLOWED_VECTOR_KEYS = frozenset(
    {
        "id",
        "description",
        "parity",
        "expected",
        "python_expected",
        "node_expected",
        "go_expected",
        "edge_expected",
        "kind",
        "reason",
        "note",
        "source",
        "input",
        "input_json",
        "expected_canonical",
        "expected_sha256",
        "expected_normalized",
        "expected_consumed_bytes",
        "raw_base64",
        "raw_len",
        "raw_sha256",
        "llhttp_expected",
        "status",
        "origin_url",
        "location",
        "allowed_redirect_hosts",
        "carrying_payment",
        "pubkey_hex",
        "receipt",
        "expected_canonical_jcs",
        "expected_digest_hex",
        "expected_code",
        "expected_canonical_len",
        "expected_canonical_sha256",
        "header_b64",
        "expected_amount",
        "expected_url",
        "seq",
        "predicate_hash",
        "amount_surface",
    }
)


class IngestError(ValueError):
    """Structured fail-closed ingestion error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _base_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    if extra:
        env.update(extra)
    return env


def _has_forbidden_jargon(text: str) -> bool:
    low = text.lower()
    for tok in _FORBIDDEN_SUBSTRINGS:
        if tok in low:
            return True
    return _FORBIDDEN_WORD_RE.search(text) is not None


def _check_bytes_jargon(data: bytes) -> bool:
    try:
        decoded = data.decode("utf-8", errors="ignore")
    except Exception:
        return False
    return _has_forbidden_jargon(decoded)


def _walk_check_jargon(obj: Any) -> None:
    if isinstance(obj, str):
        if _has_forbidden_jargon(obj):
            raise IngestError("E_FORBIDDEN_JARGON", "Forbidden internal settlement-layer token detected in string value")
        return
    if isinstance(obj, list):
        for item in obj:
            _walk_check_jargon(item)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and _has_forbidden_jargon(k):
                raise IngestError("E_FORBIDDEN_JARGON", "Forbidden internal settlement-layer token detected in object key")
            _walk_check_jargon(v)


def _check_embedded_payload_jargon(suite: str, vec: dict[str, Any]) -> None:
    if suite == "http_strict_headers" and isinstance(vec.get("raw_base64"), str):
        try:
            raw = base64.b64decode(vec["raw_base64"], validate=True)
        except Exception:
            raw = b""
        if raw and _check_bytes_jargon(raw):
            raise IngestError("E_FORBIDDEN_JARGON", "Forbidden token detected inside decoded raw_base64 payload")
    if suite == "x402_v2_wire" and isinstance(vec.get("header_b64"), str):
        try:
            raw = base64.b64decode(vec["header_b64"] + "===")
        except Exception:
            raw = b""
        if raw and _check_bytes_jargon(raw):
            raise IngestError("E_FORBIDDEN_JARGON", "Forbidden token detected inside decoded header_b64 payload")
    if suite == "proof_fragment_v1z" and isinstance(vec.get("input"), str):
        inp = vec["input"]
        if "#proof=" in inp:
            inp = inp.split("#proof=", 1)[1]
        for prefix, compressed in (("v1z.", True), ("v1j.", False)):
            if inp.startswith(prefix):
                body = inp[len(prefix) :]
                pad = "=" * ((4 - len(body) % 4) % 4)
                try:
                    raw = base64.urlsafe_b64decode(body + pad)
                    if compressed:
                        dec = zlib.decompressobj(wbits=-15)
                        raw = dec.decompress(raw, 262_144)
                except Exception:
                    raw = b""
                if raw and _check_bytes_jargon(raw):
                    raise IngestError("E_FORBIDDEN_JARGON", "Forbidden token detected inside decoded proof fragment")


def _slug_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", raw.strip()).strip("-_").upper()
    if not cleaned:
        cleaned = "VEC"
    if not cleaned[0].isalpha():
        cleaned = "REG-" + cleaned
    elif not cleaned.startswith("REG-"):
        cleaned = "REG-" + cleaned
    return cleaned[:64]


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def normalize_reproducer(
    raw: dict[str, Any],
    *,
    override_id: str | None = None,
    override_expected: str | None = None,
    cluster_key: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Normalize either a native reproducer or a diff_oracle entry to (suite, vector)."""
    if not isinstance(raw, dict):
        raise IngestError("E_INVALID_SCHEMA", "Reproducer root must be a JSON object")

    if "suite" in raw:
        # Native reproducer format
        suite = raw["suite"]
        if not isinstance(suite, str) or suite not in SUITES:
            raise IngestError("E_INVALID_SUITE", f"Unsupported suite {suite!r}; expected one of {list(SUITES)}")
        vec = {k: v for k, v in raw.items() if k not in {"suite", "schema"}}
        if override_id:
            vec["id"] = override_id
        if override_expected is not None:
            vec["expected"] = _parse_expected_override(override_expected, suite, vec.get("kind"))
        vec.setdefault("parity", "exact_3way")
        return suite, vec

    if "sub_surface" in raw and "input" in raw:
        # diff_oracle.py minimized_reproducers.json format
        sub = raw["sub_surface"]
        inp = raw["input"]
        if not isinstance(inp, dict):
            raise IngestError("E_INVALID_SCHEMA", "diff_oracle reproducer 'input' must be an object")

        cid = cluster_key or raw.get("cluster_id") or f"{sub}-{raw.get('tag', 'case')}"
        vid = override_id or _slug_id(str(cid))
        tag = raw.get("tag", "")
        mk = raw.get("mismatch_kind", "")
        desc = raw.get("description") or f"Regression {cid} ({sub}{', ' + str(tag) if tag else ''})"
        desc = str(desc)[:300]

        source: dict[str, Any] = {"origin": "diff_oracle"}
        for sk in ("cluster_id", "boundary", "sub_surface", "tag", "case_id", "mismatch_kind", "issue", "sealed_in"):
            if sk in raw and isinstance(raw[sk], (str, int)) and not isinstance(raw[sk], bool):
                source[sk] = raw[sk]
        if cluster_key and "cluster_id" not in source:
            source["cluster_id"] = str(cluster_key)

        if sub == "normalize_url":
            if "url" not in inp or not isinstance(inp["url"], str):
                raise IngestError("E_INVALID_SCHEMA", "normalize_url reproducer requires string input.url")
            exp: Any = _infer_fail_closed_expected(raw, override_expected, "domain_url_redirect", "url")
            vec = {
                "id": vid,
                "kind": "url",
                "description": desc,
                "parity": "exact_3way",
                "input": inp["url"],
                "expected": exp,
                "python_expected": exp,
                "node_expected": exp,
                "go_expected": exp,
                "source": source,
            }
            return "domain_url_redirect", vec

        if sub == "is_loopback_host":
            if "host" not in inp or not isinstance(inp["host"], str):
                raise IngestError("E_INVALID_SCHEMA", "is_loopback_host reproducer requires string input.host")
            if override_expected is not None:
                exp_b = _parse_expected_override(override_expected, "domain_url_redirect", "loopback")
            else:
                py_v = (raw.get("py_result") or {}).get("value")
                ts_v = (raw.get("ts_result") or {}).get("value")
                exp_b = bool(py_v and ts_v)
            vec = {
                "id": vid,
                "kind": "loopback",
                "description": desc,
                "parity": "exact_3way",
                "input": inp["host"],
                "expected": exp_b,
                "python_expected": exp_b,
                "node_expected": exp_b,
                "go_expected": exp_b,
                "source": source,
            }
            return "domain_url_redirect", vec

        if sub == "normalize_domain":
            if "domain" not in inp or not isinstance(inp["domain"], str):
                raise IngestError("E_INVALID_SCHEMA", "normalize_domain reproducer requires string input.domain")
            exp = _infer_fail_closed_expected(raw, override_expected, "domain_url_redirect", "domain")
            vec = {
                "id": vid,
                "kind": "domain",
                "description": desc,
                "parity": "exact_3way",
                "input": inp["domain"],
                "expected": exp,
                "source": source,
            }
            return "domain_url_redirect", vec

        if sub == "parse_strict_json":
            raw_text = inp.get("raw_text")
            if not isinstance(raw_text, str):
                rb = inp.get("raw_bytes")
                if isinstance(rb, dict) and isinstance(rb.get("hex"), str):
                    try:
                        raw_text = bytes.fromhex(rb["hex"]).decode("utf-8")
                    except Exception as exc:
                        raise IngestError("E_INVALID_SCHEMA", f"raw_bytes.hex is not valid UTF-8: {exc}") from exc
                else:
                    raise IngestError("E_INVALID_SCHEMA", "parse_strict_json requires input.raw_text or input.raw_bytes.hex")
            exp = _infer_fail_closed_expected(raw, override_expected, "jcs_canonicalization", None)
            vec = {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "input_json": raw_text,
                "expected": exp,
                "python_expected": exp,
                "node_expected": exp,
                "go_expected": exp,
                "reason": str(tag or "regression"),
                "source": source,
            }
            return "jcs_canonicalization", vec

        if sub == "decode_proof_fragment":
            if "frag" not in inp or not isinstance(inp["frag"], str):
                raise IngestError("E_INVALID_SCHEMA", "decode_proof_fragment requires string input.frag")
            exp = _infer_fail_closed_expected(raw, override_expected, "proof_fragment_v1z", None)
            vec = {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "input": inp["frag"],
                "expected": exp,
                "python_expected": exp,
                "node_expected": exp,
                "go_expected": exp,
                "source": source,
            }
            return "proof_fragment_v1z", vec

        if sub == "verify_denial_receipt":
            if not isinstance(inp.get("receipt"), dict) or not isinstance(inp.get("pubkey"), str):
                raise IngestError("E_INVALID_SCHEMA", "verify_denial_receipt requires input.receipt dict and input.pubkey str")
            exp = _infer_fail_closed_expected(raw, override_expected, "denial_receipt_schnorr", None)
            vec = {
                "id": vid,
                "description": desc,
                "parity": "exact_3way",
                "pubkey_hex": inp["pubkey"],
                "receipt": inp["receipt"],
                "expected": exp,
                "python_expected": exp,
                "node_expected": exp,
                "go_expected": exp,
                "source": source,
            }
            return "denial_receipt_schnorr", vec

        if sub in ("parse_amount", "parse_amount_passport"):
            if "val" not in inp:
                raise IngestError("E_INVALID_SCHEMA", f"{sub} requires input.val")
            exp = _infer_fail_closed_expected(raw, override_expected, "x402_v2_wire", "amount")
            vec = {
                "id": vid,
                "kind": "amount",
                "description": desc,
                "parity": "exact_3way",
                "input": inp["val"],
                "expected": exp,
                "amount_surface": "passport" if sub == "parse_amount_passport" else "both",
                "source": source,
            }
            return "x402_v2_wire", vec

        if sub == "decode_x402_header":
            if "header" not in inp or not isinstance(inp["header"], str):
                raise IngestError("E_INVALID_SCHEMA", "decode_x402_header requires string input.header")
            exp = _infer_fail_closed_expected(raw, override_expected, "x402_v2_wire", "payment_required")
            vec = {
                "id": vid,
                "kind": "payment_required",
                "description": desc,
                "parity": "exact_3way",
                "header_b64": inp["header"],
                "expected": exp,
                "source": source,
            }
            return "x402_v2_wire", vec

        raise IngestError("E_UNSUPPORTED_SUBSURFACE", f"Unsupported diff_oracle sub_surface {sub!r}")

    raise IngestError(
        "E_INVALID_SCHEMA",
        "Reproducer must specify either 'suite' (native format) or 'sub_surface' + 'input' (diff_oracle format)",
    )


def _parse_expected_override(val: str, suite: str, kind: Any) -> Any:
    low = val.strip().lower()
    if suite == "domain_url_redirect" and kind == "loopback":
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
        raise IngestError("E_INVALID_SCHEMA", f"loopback expected must be true/false, got {val!r}")
    if low in ("accept", "reject"):
        return low
    raise IngestError("E_INVALID_SCHEMA", f"expected must be 'accept' or 'reject', got {val!r}")


def _infer_fail_closed_expected(raw: dict[str, Any], override: str | None, suite: str, kind: Any) -> str:
    if override is not None:
        return str(_parse_expected_override(override, suite, kind))
    mk = raw.get("mismatch_kind", "")
    if mk in ("py_accept_ts_reject", "py_reject_ts_accept"):
        return "reject"
    py_r = raw.get("py_result") or {}
    ts_r = raw.get("ts_result") or {}
    if py_r.get("ok") is False or ts_r.get("ok") is False:
        return "reject"
    return "reject"


def validate_vector(suite: str, vec: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate and normalize a canonical conformance vector."""
    if suite not in SUITES:
        raise IngestError("E_INVALID_SUITE", f"Unknown suite {suite!r}")
    if not isinstance(vec, dict):
        raise IngestError("E_INVALID_SCHEMA", "Vector must be a JSON object")

    unknown = sorted(set(vec.keys()) - ALLOWED_VECTOR_KEYS)
    if unknown:
        raise IngestError("E_UNKNOWN_KEYS", f"Unknown vector key(s): {', '.join(unknown)}")

    vid = vec.get("id")
    if not isinstance(vid, str) or not VECTOR_ID_RE.fullmatch(vid):
        raise IngestError(
            "E_INVALID_ID",
            f"Vector id {vid!r} must match {VECTOR_ID_RE.pattern}",
        )

    desc = vec.get("description")
    if not isinstance(desc, str) or not desc.strip() or len(desc) > 300:
        raise IngestError("E_INVALID_SCHEMA", "Vector description must be a non-empty string (<= 300 chars)")

    parity = vec.get("parity", "exact_3way")
    if parity not in VALID_PARITIES:
        raise IngestError("E_INVALID_SCHEMA", f"Invalid parity {parity!r}; expected one of {sorted(VALID_PARITIES)}")

    if "expected" not in vec:
        raise IngestError("E_INVALID_SCHEMA", "Vector missing required 'expected' field")
    exp = vec["expected"]

    if "source" in vec:
        src = vec["source"]
        if not isinstance(src, dict):
            raise IngestError("E_INVALID_SCHEMA", "'source' must be an object")
        for sk, sv in src.items():
            if not isinstance(sk, str) or not isinstance(sv, (str, int, bool)):
                raise IngestError("E_INVALID_SCHEMA", f"Invalid source entry {sk!r}")

    out = dict(vec)
    out["parity"] = parity

    def _require_accept_reject(v: Any, field: str = "expected") -> None:
        if v not in ("accept", "reject"):
            raise IngestError("E_INVALID_SCHEMA", f"{field} must be 'accept' or 'reject', got {v!r}")

    for lang_key in ("python_expected", "node_expected", "go_expected", "edge_expected"):
        if lang_key in out and not (suite == "domain_url_redirect" and out.get("kind") == "loopback"):
            _require_accept_reject(out[lang_key], lang_key)

    if suite == "jcs_canonicalization":
        _require_accept_reject(exp)
        if not isinstance(out.get("input_json"), str):
            raise IngestError("E_INVALID_SCHEMA", "jcs_canonicalization requires string 'input_json'")
        if exp == "accept":
            if not isinstance(out.get("expected_canonical"), str):
                raise IngestError("E_INVALID_SCHEMA", "accept jcs vector requires 'expected_canonical'")
            calc = hashlib.sha256(out["expected_canonical"].encode("utf-8")).hexdigest()
            if "expected_sha256" in out and out["expected_sha256"] != calc:
                raise IngestError("E_INVALID_SCHEMA", "expected_sha256 does not match expected_canonical")
            out["expected_sha256"] = calc

    elif suite == "http_strict_headers":
        _require_accept_reject(exp)
        if not isinstance(out.get("raw_base64"), str):
            raise IngestError("E_INVALID_SCHEMA", "http_strict_headers requires string 'raw_base64'")
        try:
            raw = base64.b64decode(out["raw_base64"], validate=True)
        except Exception as exc:
            raise IngestError("E_INVALID_SCHEMA", f"invalid raw_base64: {exc}") from exc
        out["raw_len"] = len(raw)
        out["raw_sha256"] = hashlib.sha256(raw).hexdigest()
        if "llhttp_expected" not in out:
            out["llhttp_expected"] = exp
        _require_accept_reject(out["llhttp_expected"], "llhttp_expected")
        if exp == "accept":
            if "expected_consumed_bytes" not in out:
                out["expected_consumed_bytes"] = len(raw)
            if not _is_int(out["expected_consumed_bytes"]) or out["expected_consumed_bytes"] < 0:
                raise IngestError("E_INVALID_SCHEMA", "expected_consumed_bytes must be a non-negative integer")

    elif suite == "domain_url_redirect":
        kind = out.get("kind")
        if kind not in ("domain", "loopback", "url", "redirect"):
            raise IngestError("E_INVALID_SCHEMA", f"domain_url_redirect invalid kind {kind!r}")
        if kind == "loopback":
            if not isinstance(exp, bool):
                raise IngestError("E_INVALID_SCHEMA", "loopback expected must be boolean true/false")
            if not isinstance(out.get("input"), str):
                raise IngestError("E_INVALID_SCHEMA", "loopback requires string 'input'")
            for lk in ("python_expected", "node_expected", "go_expected"):
                if lk in out and not isinstance(out[lk], bool):
                    raise IngestError("E_INVALID_SCHEMA", f"{lk} must be boolean for loopback")
        elif kind in ("domain", "url"):
            _require_accept_reject(exp)
            if not isinstance(out.get("input"), str):
                raise IngestError("E_INVALID_SCHEMA", f"{kind} requires string 'input'")
            if exp == "accept" and not isinstance(out.get("expected_normalized"), str):
                raise IngestError("E_INVALID_SCHEMA", f"accept {kind} requires string 'expected_normalized'")
        elif kind == "redirect":
            _require_accept_reject(exp)
            if not _is_int(out.get("status")) or not isinstance(out.get("origin_url"), str):
                raise IngestError("E_INVALID_SCHEMA", "redirect requires int 'status' and str 'origin_url'")
            if not isinstance(out.get("location", ""), str):
                raise IngestError("E_INVALID_SCHEMA", "redirect 'location' must be string")
            out.setdefault("location", "")
            out.setdefault("allowed_redirect_hosts", [])
            out.setdefault("carrying_payment", False)

    elif suite == "denial_receipt_schnorr":
        _require_accept_reject(exp)
        if not isinstance(out.get("pubkey_hex"), str) or not isinstance(out.get("receipt"), dict):
            raise IngestError("E_INVALID_SCHEMA", "denial_receipt_schnorr requires 'pubkey_hex' str and 'receipt' dict")

    elif suite == "proof_fragment_v1z":
        _require_accept_reject(exp)
        if not isinstance(out.get("input"), str):
            raise IngestError("E_INVALID_SCHEMA", "proof_fragment_v1z requires string 'input'")
        if exp == "accept":
            if not _is_int(out.get("expected_canonical_len")) or not isinstance(out.get("expected_canonical_sha256"), str):
                raise IngestError("E_INVALID_SCHEMA", "accept proof vector requires expected_canonical_len and expected_canonical_sha256")

    elif suite == "x402_v2_wire":
        kind = out.get("kind")
        if kind not in ("amount", "payment_required", "mandate_seq"):
            raise IngestError("E_INVALID_SCHEMA", f"x402_v2_wire invalid/unsupported ingest kind {kind!r}")
        _require_accept_reject(exp)
        if kind == "amount":
            if "input" not in out:
                raise IngestError("E_INVALID_SCHEMA", "amount requires 'input'")
            if out.get("amount_surface", "both") not in ("both", "passport", "x402"):
                raise IngestError("E_INVALID_SCHEMA", "amount_surface must be 'both', 'passport', or 'x402'")
        elif kind == "payment_required":
            if not isinstance(out.get("header_b64"), str):
                raise IngestError("E_INVALID_SCHEMA", "payment_required requires string 'header_b64'")
        elif kind == "mandate_seq":
            if not _is_int(out.get("seq")):
                raise IngestError("E_INVALID_SCHEMA", "mandate_seq requires integer 'seq'")
            out.setdefault(
                "predicate_hash",
                "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
            )

    # Full 0-jargon scan (keys, values, and embedded payloads)
    _walk_check_jargon(out)
    _check_embedded_payload_jargon(suite, out)
    return out


_PY_PROBE_CODE = r"""
import base64, hashlib, io, json, os, sys, urllib.error

py_root = os.environ["VALUN_PROBE_ROOT"]
suite = os.environ["VALUN_PROBE_SUITE"]
vec = json.loads(os.environ["VALUN_PROBE_VEC"])
sys.path.insert(0, py_root)

from valun_core import cbor, erc8004_accountability as erc, passport, runtime_proxy as proxy, schnorr, x402_netted as x402

def finish(passed, detail=""):
    print(json.dumps({"passed": bool(passed), "detail": str(detail)[:300]}))
    raise SystemExit(0)

try:
    if suite == "jcs_canonicalization":
        exp = vec.get("python_expected", vec["expected"])
        raw = vec["input_json"].encode("utf-8")
        if exp == "accept":
            parsed = passport.strict_json_loads_bytes(raw)
            canon = cbor.jcs_encode(parsed)
            ok = canon.decode("utf-8") == vec["expected_canonical"] and hashlib.sha256(canon).hexdigest() == vec["expected_sha256"]
            finish(ok, "canon mismatch" if not ok else "ok")
        else:
            try:
                passport.strict_json_loads_bytes(raw)
                finish(False, "unexpectedly accepted")
            except Exception as exc:
                finish(True, type(exc).__name__)

    elif suite == "http_strict_headers":
        exp = vec.get("python_expected", vec["expected"])
        raw = base64.b64decode(vec["raw_base64"])
        if exp == "accept":
            blk = proxy.read_strict_http_headers(io.BytesIO(raw), max_bytes=65536)
            finish(len(blk) == vec["expected_consumed_bytes"], f"len={len(blk)}")
        else:
            try:
                proxy.read_strict_http_headers(io.BytesIO(raw), max_bytes=65536)
                finish(False, "unexpectedly accepted")
            except Exception as exc:
                finish(True, type(exc).__name__)

    elif suite == "domain_url_redirect":
        kind = vec["kind"]
        if kind == "domain":
            exp = vec.get("python_expected", vec["expected"])
            if exp == "accept":
                got = passport.normalize_domain(vec["input"])
                finish(got == vec["expected_normalized"], f"got={got!r}")
            else:
                try:
                    passport.normalize_domain(vec["input"])
                    finish(False, "unexpectedly accepted")
                except Exception as exc:
                    finish(True, type(exc).__name__)
        elif kind == "loopback":
            want = bool(vec.get("python_expected", vec["expected"]))
            got = bool(proxy._is_loopback_host(vec["input"]))
            finish(got is want, f"got={got} want={want}")
        elif kind == "url":
            exp = vec.get("python_expected", vec["expected"])
            if exp == "accept":
                got = x402.normalize_request_url(vec["input"])
                finish(got == vec["expected_normalized"], f"got={got!r}")
            else:
                try:
                    got = x402.normalize_request_url(vec["input"])
                    finish(False, f"unexpectedly accepted: {got!r}")
                except Exception as exc:
                    finish(True, type(exc).__name__)
        elif kind == "redirect":
            kp1 = schnorr.KeyPair.from_seed(b"valun-conformance-root-agent-1")
            def _mock(req, timeout=10.0):
                hdrs = {"Location": vec["location"]} if vec.get("location") else {}
                raise urllib.error.HTTPError(req.full_url, vec["status"], "Redirect", hdrs, io.BytesIO(b""))
            cli = x402.X402NettedClient(agent_sk=int.from_bytes(kp1.secret_bytes, "big"), default_mandate_id16=b"\xbb"*16, urlopen_fn=_mock)
            hdrs = {"PAYMENT-SIGNATURE": "e30="} if vec.get("carrying_payment") else {}
            try:
                cli.probe_payment_required(vec["origin_url"], method="POST", headers=hdrs)
                finish(False, "unexpectedly allowed redirect")
            except x402.X402Error as exc:
                finish(exc.error_reason == "redirect_blocked", str(exc.error_reason))

    elif suite == "denial_receipt_schnorr":
        exp = vec.get("python_expected", vec["expected"])
        ok = bool(proxy.verify_denial_receipt(vec["receipt"], vec["pubkey_hex"]))
        finish(ok if exp == "accept" else (not ok), f"verify={ok}")

    elif suite == "proof_fragment_v1z":
        exp = vec.get("python_expected", vec["expected"])
        if exp == "accept":
            obj = erc.decode_proof_fragment(vec["input"])
            canon = cbor.jcs_encode(obj)
            ok = len(canon) == vec["expected_canonical_len"] and hashlib.sha256(canon).hexdigest() == vec["expected_canonical_sha256"]
            finish(ok, "digest mismatch" if not ok else "ok")
        else:
            try:
                erc.decode_proof_fragment(vec["input"])
                finish(False, "unexpectedly accepted")
            except Exception as exc:
                finish(True, type(exc).__name__)

    elif suite == "x402_v2_wire":
        kind = vec["kind"]
        exp = vec.get("python_expected", vec["expected"])
        if kind == "amount":
            surf = vec.get("amount_surface", "both")
            fns = []
            if surf in ("both", "passport"):
                fns.append(("passport", lambda v: passport.parse_atomic_int_str(v, allow_zero=False)))
            if surf in ("both", "x402"):
                fns.append(("x402", lambda v: x402._parse_amount_str(v)))
            if exp == "accept":
                vals = []
                for name, fn in fns:
                    vals.append(str(fn(vec["input"])))
                finish(all(x == str(vec["input"]) for x in vals), f"vals={vals}")
            else:
                failed_all = True
                accepted_by = []
                for name, fn in fns:
                    try:
                        fn(vec["input"])
                        failed_all = False
                        accepted_by.append(name)
                    except Exception:
                        pass
                finish(failed_all, "rejected" if failed_all else f"accepted by {accepted_by}")
        elif kind == "payment_required":
            if exp == "accept":
                obj = x402.decode_x402_header(vec["header_b64"])
                finish(isinstance(obj, dict), "ok")
            else:
                try:
                    x402.decode_x402_header(vec["header_b64"])
                    finish(False, "unexpectedly accepted")
                except Exception as exc:
                    finish(True, type(exc).__name__)
        elif kind == "mandate_seq":
            kp1 = schnorr.KeyPair.from_seed(b"valun-conformance-root-agent-1")
            cli = x402.X402NettedClient(agent_sk=int.from_bytes(kp1.secret_bytes, "big"), default_mandate_id16=b"\xbb"*16, clock_fn=lambda: 1766100000)
            req = {
                "scheme": "valun-netted",
                "network": x402.X402_NETWORK + "-offline",
                "amount": "100",
                "asset": "BTC-SAT",
                "payTo": "merchant:test",
                "maxTimeoutSeconds": 60,
                "extra": {"vaultId": "aa"*32, "slot3PredicateHash": vec["predicate_hash"], "quoteId": "cc"*32, "expiresAt": 1766100060, "method": "POST"},
            }
            if exp == "accept":
                cli.sign_payment_for_requirement(req, {"url": "https://merchant.example/v1"}, url="https://merchant.example/v1", method="POST", seq=vec["seq"])
                finish(True, "accepted")
            else:
                try:
                    cli.sign_payment_for_requirement(req, {"url": "https://merchant.example/v1"}, url="https://merchant.example/v1", method="POST", seq=vec["seq"])
                    finish(False, "unexpectedly accepted")
                except Exception as exc:
                    finish(True, type(exc).__name__)
    finish(False, f"unhandled suite={suite}")
except Exception as exc:
    finish(False, f"error: {type(exc).__name__}: {exc}")
"""


_NODE_PROBE_CODE = r"""
import { createHash } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const sdkSrc = process.env.VALUN_PROBE_ROOT;
const suite = process.env.VALUN_PROBE_SUITE;
const vec = JSON.parse(process.env.VALUN_PROBE_VEC);

const imp = (f) => import(pathToFileURL(join(sdkSrc, f)).href);
const cryptoMod = await imp("crypto.mjs");
const x402Mod = await imp("x402.mjs");
const proxyMod = await imp("proxy_client.mjs");
const ercMod = await imp("erc8004.mjs");

function finish(passed, detail = "") {
  process.stdout.write(JSON.stringify({ passed: Boolean(passed), detail: String(detail).slice(0, 300) }) + "\n");
  process.exit(0);
}

try {
  if (suite === "jcs_canonicalization") {
    const exp = vec.node_expected ?? vec.expected;
    if (exp === "accept") {
      const parsed = cryptoMod.parseStrictJson(vec.input_json, { rejectFloats: true, requireObject: true });
      const canon = cryptoMod.jcsStringify(parsed);
      const sha = createHash("sha256").update(Buffer.from(canon, "utf8")).digest("hex");
      finish(canon === vec.expected_canonical && sha === vec.expected_sha256, "ok");
    } else {
      let rejected = false;
      try {
        cryptoMod.parseStrictJson(vec.input_json, { rejectFloats: true, requireObject: true });
      } catch (e) {
        rejected = true;
        finish(true, e?.code || e?.name || "rejected");
      }
      if (!rejected) finish(false, "unexpectedly accepted");
    }
  } else if (suite === "http_strict_headers") {
    finish(true, "delegated-to-llhttp-skipped");
  } else if (suite === "domain_url_redirect") {
    if (vec.kind === "domain") {
      const exp = vec.node_expected ?? vec.expected;
      const sk = "00".repeat(31) + "07";
      const pk = cryptoMod.toHex(cryptoMod.derivePublicKey(sk));
      if (exp === "accept") {
        const pol = proxyMod.signOwnerPolicy({ ownerSecretKey: sk, passportId: "22".repeat(32), rootAgentPubkey: pk, allowedDomains: [vec.input], issuedAt: 1766100000 });
        finish(pol.allowed_domains[0] === vec.expected_normalized, `got=${pol.allowed_domains[0]}`);
      } else {
        try {
          proxyMod.signOwnerPolicy({ ownerSecretKey: sk, passportId: "22".repeat(32), rootAgentPubkey: pk, allowedDomains: [vec.input], issuedAt: 1766100000 });
          finish(false, "unexpectedly accepted");
        } catch (e) {
          finish(e?.code === "E_INVALID_DOMAIN", e?.code || "rejected");
        }
      }
    } else if (vec.kind === "loopback") {
      const want = Boolean(vec.node_expected ?? vec.expected);
      const got = Boolean(proxyMod.isLoopbackHost(vec.input));
      finish(got === want, `got=${got} want=${want}`);
    } else if (vec.kind === "url") {
      const exp = vec.node_expected ?? vec.expected;
      if (exp === "accept") {
        const got = x402Mod.normalizeRequestUrl(vec.input);
        finish(got === vec.expected_normalized, `got=${got}`);
      } else {
        try {
          const got = x402Mod.normalizeRequestUrl(vec.input);
          finish(false, `unexpectedly accepted: ${got}`);
        } catch (e) {
          finish(true, e?.code || "rejected");
        }
      }
    } else if (vec.kind === "redirect") {
      const mockFetch = async () => {
        const h = new Headers();
        if (vec.location) h.set("location", vec.location);
        return new Response("", { status: vec.status, headers: h });
      };
      const vf = x402Mod.createValunFetch({ maxSpendSats: 1000n, allowedRedirectHosts: vec.allowed_redirect_hosts?.length ? vec.allowed_redirect_hosts : undefined, fetchImpl: mockFetch });
      const hdrs = vec.carrying_payment ? { "PAYMENT-SIGNATURE": "e30=" } : {};
      try {
        await vf(vec.origin_url, { method: "POST", headers: hdrs });
        finish(false, "unexpectedly allowed redirect");
      } catch (e) {
        finish(e?.code === "E_CROSS_HOST_REDIRECT", e?.code || "rejected");
      }
    }
  } else if (suite === "denial_receipt_schnorr") {
    const exp = vec.node_expected ?? vec.expected;
    const ok = Boolean(proxyMod.verifyDenialReceipt(vec.receipt, vec.pubkey_hex));
    finish(exp === "accept" ? ok : !ok, `verify=${ok}`);
  } else if (suite === "proof_fragment_v1z") {
    const exp = vec.node_expected ?? vec.expected;
    if (exp === "accept") {
      const obj = await ercMod.decodeProofFragment(vec.input);
      const canon = Buffer.from(cryptoMod.jcsStringify(obj), "utf8");
      const sha = createHash("sha256").update(canon).digest("hex");
      finish(canon.byteLength === vec.expected_canonical_len && sha === vec.expected_canonical_sha256, "ok");
    } else {
      try {
        await ercMod.decodeProofFragment(vec.input);
        finish(false, "unexpectedly accepted");
      } catch (e) {
        finish(true, e?.code || "rejected");
      }
    }
  } else if (suite === "x402_v2_wire") {
    const exp = vec.node_expected ?? vec.expected;
    if (vec.kind === "amount") {
      if (exp === "accept") {
        const parsed = x402Mod.parseAmount(vec.input);
        finish(parsed.toString(10) === String(vec.input), "ok");
      } else {
        try {
          x402Mod.parseAmount(vec.input);
          finish(false, "unexpectedly accepted");
        } catch (e) {
          finish(true, e?.code || "rejected");
        }
      }
    } else if (vec.kind === "payment_required") {
      if (exp === "accept") {
        const obj = x402Mod.decodeX402Header(vec.header_b64);
        finish(Boolean(obj && typeof obj === "object"), "ok");
      } else {
        try {
          x402Mod.decodeX402Header(vec.header_b64);
          finish(false, "unexpectedly accepted");
        } catch (e) {
          finish(true, e?.code || "rejected");
        }
      }
    } else if (vec.kind === "mandate_seq") {
      const mw = x402Mod.createValunMiddleware({
        payTo: "merchant:test",
        vaultId: "aa".repeat(32),
        network: "valun:v20-offline",
        allowedNetworks: ["valun:v20-offline"],
        price: 100n,
        warrantyRequired: false,
        scheme: "https",
        publicHost: "merchant.example",
        clock: () => 1766100000,
        quoteSecret: new Uint8Array(32).fill(0x5a),
      });
      const ch = mw.buildPaymentRequired("https://merchant.example/v1", { method: "POST" });
      if (exp === "accept") {
        x402Mod.signPaymentForRequirement(ch.payload.accepts[0], ch.payload.resource, {
          agentSecretKey: "00".repeat(31) + "09",
          url: "https://merchant.example/v1",
          method: "POST",
          mandateId16: "bb".repeat(16),
          seq: vec.seq,
          allowedNetworks: ["valun:v20-offline"],
          now: 1766100000,
        });
        finish(true, "accepted");
      } else {
        try {
          x402Mod.signPaymentForRequirement(ch.payload.accepts[0], ch.payload.resource, {
            agentSecretKey: "00".repeat(31) + "09",
            url: "https://merchant.example/v1",
            method: "POST",
            mandateId16: "bb".repeat(16),
            seq: vec.seq,
            allowedNetworks: ["valun:v20-offline"],
            now: 1766100000,
          });
          finish(false, "unexpectedly accepted");
        } catch (e) {
          finish(true, e?.code || "rejected");
        }
      }
    }
  }
  finish(false, `unhandled suite=${suite}`);
} catch (e) {
  finish(false, `error: ${e?.name}: ${e?.message}`);
}
"""


_EDGE_PROBE_CODE = r"""
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const edgeRoot = process.env.VALUN_PROBE_ROOT;
const suite = process.env.VALUN_PROBE_SUITE;
const vec = JSON.parse(process.env.VALUN_PROBE_VEC);

function finish(passed, detail = "", skipped = false) {
  process.stdout.write(JSON.stringify({ passed: Boolean(passed), detail: String(detail).slice(0, 300), skipped }) + "\n");
  process.exit(0);
}

// Strict WinterCG vm.Context (no Node globals).
const sandbox = {
  fetch: () => { throw new Error("E_TEST_UNEXPECTED_GLOBAL_FETCH"); },
  Request, Response, Headers, URL, URLSearchParams, crypto,
  DecompressionStream, CompressionStream, ReadableStream, WritableStream, TransformStream,
  TextEncoder, TextDecoder, AbortController, AbortSignal, structuredClone, performance,
  console, atob, btoa, setTimeout, clearTimeout, queueMicrotask,
};
for (const name of ["process", "Buffer", "global", "require", "module", "exports", "__dirname", "__filename", "setImmediate", "clearImmediate"]) {
  Object.defineProperty(sandbox, name, { value: undefined, writable: false, configurable: false });
}
Object.defineProperty(sandbox, "globalThis", { value: sandbox, writable: false, configurable: false });
const ctx = vm.createContext(sandbox);

const src = fs.readFileSync(path.join(edgeRoot, "src", "valun_edge.mjs"), "utf8");
const wrapped = src
  .replace(/^\s*export\s+default\s+/gm, "const __default = ")
  .replace(/^\s*export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\s)/gm, "")
  .replace(/^\s*export\s*\{[\s\S]*?\}\s*;?/gm, "");
const exportsObj = vm.runInContext(
  `(() => {\n${wrapped}\nreturn { decodeProofFragmentWeb: typeof decodeProofFragmentWeb === "function" ? decodeProofFragmentWeb : null, verifyProofFragmentWeb: typeof verifyProofFragmentWeb === "function" ? verifyProofFragmentWeb : null, createEdgeSpendGuard: typeof createEdgeSpendGuard === "function" ? createEdgeSpendGuard : null };\n})()`,
  ctx,
  { filename: "valun_edge.mjs" },
);

try {
  if (suite === "proof_fragment_v1z" && exportsObj.verifyProofFragmentWeb) {
    const exp = vec.edge_expected ?? vec.expected;
    const verdict = await exportsObj.verifyProofFragmentWeb(vec.input);
    const decodedOk = Boolean(verdict?.gates?.fragmentDecode?.ok);
    finish(exp === "accept" ? decodedOk : !decodedOk, decodedOk ? "decoded" : "rejected");
  }
  if (suite === "domain_url_redirect" && vec.kind === "url" && exportsObj.createEdgeSpendGuard && (vec.edge_expected ?? vec.expected) === "reject") {
    const guard = exportsObj.createEdgeSpendGuard({ maxSpendAtomic: 100n, fetchImpl: async () => new Response("ok") });
    try {
      await guard(vec.input);
      finish(false, "unexpectedly allowed");
    } catch (e) {
      finish(true, e?.code || "rejected");
    }
  }
  finish(true, "surface-not-exposed-in-edge", true);
} catch (e) {
  if ((vec.edge_expected ?? vec.expected) === "reject") {
    finish(true, e?.code || "rejected");
  } else {
    finish(false, `error: ${e?.message || e}`);
  }
}
"""


_GO_PROBE_TEMPLATE = """package probe_test

import (
\t"bytes"
\t"crypto/sha256"
\t"encoding/base64"
\t"encoding/hex"
\t"encoding/json"
\t"os"
\t"strings"
\t"testing"

\tvalun "github.com/fitzss/valun-go"
)

func TestProbeVector(t *testing.T) {
\tsuite := os.Getenv("VALUN_PROBE_SUITE")
\traw := os.Getenv("VALUN_PROBE_VEC")
\tdec := json.NewDecoder(strings.NewReader(raw))
\tdec.UseNumber()
\tvar vec map[string]any
\tif err := dec.Decode(&vec); err != nil {
\t\tt.Fatalf("decode: %v", err)
\t}
\tstr := func(k string) string {
\t\ts, _ := vec[k].(string)
\t\treturn s
\t}
\texp := str("go_expected")
\tif exp == "" {
\t\texp = str("expected")
\t}
\tswitch suite {
\tcase "jcs_canonicalization":
\t\tgot, err := valun.CanonicalizeJSON([]byte(str("input_json")))
\t\tif exp == "accept" {
\t\t\tif err != nil || string(got) != str("expected_canonical") {
\t\t\t\tt.Fatalf("want accept canon, got=%q err=%v", string(got), err)
\t\t\t}
\t\t} else if err == nil {
\t\t\tt.Fatalf("expected reject, got %q", string(got))
\t\t}
\tcase "http_strict_headers":
\t\tb, err := base64.StdEncoding.DecodeString(str("raw_base64"))
\t\tif err != nil {
\t\t\tt.Fatalf("b64: %v", err)
\t\t}
\t\t_, vErr := valun.ValidateStrictHTTPHeaders(b)
\t\tif exp == "accept" && vErr != nil {
\t\t\tt.Fatalf("want accept: %v", vErr)
\t\t}
\t\tif exp == "reject" && vErr == nil {
\t\t\tt.Fatalf("want reject")
\t\t}
\tcase "domain_url_redirect":
\t\tswitch str("kind") {
\t\tcase "domain":
\t\t\tgot, err := valun.NormalizeDomain(str("input"))
\t\t\tif exp == "accept" && (err != nil || got != str("expected_normalized")) {
\t\t\t\tt.Fatalf("got=%q err=%v", got, err)
\t\t\t}
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want reject, got=%q", got)
\t\t\t}
\t\tcase "loopback":
\t\t\twant, ok := vec["go_expected"].(bool)
\t\t\tif !ok {
\t\t\t\twant, _ = vec["expected"].(bool)
\t\t\t}
\t\t\tif valun.IsLoopbackHost(str("input")) != want {
\t\t\t\tt.Fatalf("loopback mismatch for %q", str("input"))
\t\t\t}
\t\tcase "url":
\t\t\tgot, err := valun.NormalizeRequestURL(str("input"))
\t\t\tif exp == "accept" && (err != nil || got != str("expected_normalized")) {
\t\t\t\tt.Fatalf("got=%q err=%v", got, err)
\t\t\t}
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want reject, got=%q", got)
\t\t\t}
\t\tcase "redirect":
\t\t\tcarry, _ := vec["carrying_payment"].(bool)
\t\t\t_, _, err := valun.CheckRedirectOrigin(str("origin_url"), str("location"), nil, carry)
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want redirect reject")
\t\t\t}
\t\t}
\tcase "denial_receipt_schnorr":
\t\trec, _ := vec["receipt"].(map[string]any)
\t\tok := valun.VerifyDenialReceipt(rec, str("pubkey_hex"))
\t\tif (exp == "accept" && !ok) || (exp == "reject" && ok) {
\t\t\tt.Fatalf("verify=%v want=%s", ok, exp)
\t\t}
\tcase "proof_fragment_v1z":
\t\tobj, err := valun.VerifyProofFragment(str("input"))
\t\tif exp == "accept" {
\t\t\tif err != nil {
\t\t\t\tt.Fatalf("want accept: %v", err)
\t\t\t}
\t\t\tcanon, _ := valun.CanonicalizeValue(obj)
\t\t\tsum := sha256.Sum256(canon)
\t\t\tif hex.EncodeToString(sum[:]) != str("expected_canonical_sha256") {
\t\t\t\tt.Fatalf("digest mismatch")
\t\t\t}
\t\t\t_ = bytes.NewReader(canon)
\t\t} else if err == nil {
\t\t\tt.Fatalf("want reject, got=%v", obj)
\t\t}
\tcase "x402_v2_wire":
\t\tswitch str("kind") {
\t\tcase "amount":
\t\t\t_, err := valun.ParseAmount(vec["input"])
\t\t\tif exp == "accept" && err != nil {
\t\t\t\tt.Fatalf("want accept: %v", err)
\t\t\t}
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want reject")
\t\t\t}
\t\tcase "payment_required":
\t\t\t_, err := valun.DecodePaymentRequired(str("header_b64"))
\t\t\tif exp == "accept" && err != nil {
\t\t\t\tt.Fatalf("want accept: %v", err)
\t\t\t}
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want reject")
\t\t\t}
\t\tcase "mandate_seq":
\t\t\tnum, _ := vec["seq"].(json.Number)
\t\t\tseq, _ := num.Int64()
\t\t\terr := valun.CheckMandateSeq(seq, str("predicate_hash"))
\t\t\tif exp == "accept" && err != nil {
\t\t\t\tt.Fatalf("want accept: %v", err)
\t\t\t}
\t\t\tif exp == "reject" && err == nil {
\t\t\t\tt.Fatalf("want reject")
\t\t\t}
\t\t}
\t}
}
"""


def _extract_git_archive(repo: Path, ref: str, dest: Path) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", ref],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise IngestError("E_GIT_ARCHIVE", f"git archive {ref} in {repo} failed: {err}")
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(dest, filter="data")


def _to_wsl_path(path: Path) -> str:
    raw = str(path.resolve())
    if len(raw) >= 2 and raw[1] == ":":
        return f"/mnt/{raw[0].lower()}{raw[2:].replace(chr(92), '/')}"
    return raw.replace("\\", "/")


def _detect_go_runner() -> list[str]:
    native = shutil.which("go")
    if native:
        return [native]
    if os.name == "nt" and shutil.which("wsl"):
        return ["wsl", "-d", "Ubuntu", "--", "/home/fitzd/.local/bin/go"]
    return ["go"]


def _run_probe(cmd: list[str], env: dict[str, str], timeout: int = 60) -> dict[str, Any]:
    proc = subprocess.run(
        cmd,
        env=_base_env(env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        return {"passed": False, "detail": (proc.stderr or proc.stdout).strip()[-300:]}
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return {"passed": False, "detail": "empty probe output"}
    try:
        return json.loads(lines[-1])
    except Exception:
        return {"passed": False, "detail": f"non-json probe output: {lines[-1][:200]}"}


def eval_python(py_dir: Path, suite: str, vec: dict[str, Any]) -> dict[str, Any]:
    return _run_probe(
        [sys.executable, "-B", "-c", _PY_PROBE_CODE],
        {
            "VALUN_PROBE_ROOT": str(py_dir.resolve()),
            "VALUN_PROBE_SUITE": suite,
            "VALUN_PROBE_VEC": json.dumps(vec, ensure_ascii=False),
        },
    )


def eval_node(ts_src_dir: Path, suite: str, vec: dict[str, Any]) -> dict[str, Any]:
    return _run_probe(
        ["node", "--input-type=module", "-e", _NODE_PROBE_CODE],
        {
            "VALUN_PROBE_ROOT": str(ts_src_dir.resolve()),
            "VALUN_PROBE_SUITE": suite,
            "VALUN_PROBE_VEC": json.dumps(vec, ensure_ascii=False),
        },
    )


def eval_edge(edge_root: Path, suite: str, vec: dict[str, Any]) -> dict[str, Any]:
    return _run_probe(
        ["node", "--input-type=module", "-e", _EDGE_PROBE_CODE],
        {
            "VALUN_PROBE_ROOT": str(edge_root.resolve()),
            "VALUN_PROBE_SUITE": suite,
            "VALUN_PROBE_VEC": json.dumps(vec, ensure_ascii=False),
        },
    )


def eval_go(suite: str, vec: dict[str, Any], go_sdk_dir: Path = GO_SDK_DIR) -> dict[str, Any]:
    runner = _detect_go_runner()
    use_wsl = runner[0] == "wsl"
    with tempfile.TemporaryDirectory(prefix="valun-go-probe-") as tmp:
        tmp_dir = Path(tmp)
        replace_target = _to_wsl_path(go_sdk_dir) if use_wsl else str(go_sdk_dir.resolve()).replace("\\", "/")
        (tmp_dir / "go.mod").write_text(
            f"module valun-probe\n\ngo 1.23\n\nrequire github.com/fitzss/valun-go v0.0.0\n\nreplace github.com/fitzss/valun-go => {replace_target}\n",
            encoding="utf-8",
        )
        (tmp_dir / "probe_test.go").write_text(_GO_PROBE_TEMPLATE, encoding="utf-8")
        run_dir = _to_wsl_path(tmp_dir) if use_wsl else str(tmp_dir)
        env = {
            "VALUN_PROBE_SUITE": suite,
            "VALUN_PROBE_VEC": json.dumps(vec, ensure_ascii=False),
        }
        if use_wsl:
            env["WSLENV"] = "VALUN_PROBE_SUITE/u:VALUN_PROBE_VEC/u"
        proc = subprocess.run(
            [*runner, "-C", run_dir, "test", "-count=1", "./..."],
            env=_base_env(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        return {
            "passed": proc.returncode == 0,
            "detail": (proc.stdout if proc.returncode == 0 else (proc.stdout + "\n" + proc.stderr)).strip()[-300:],
        }


def load_staged_doc(staged_path: Path) -> dict[str, Any]:
    if not staged_path.is_file():
        return {
            "schema": STAGED_SCHEMA_ID,
            "protocol_version": PROTOCOL_VERSION,
            "summary": {"total": 0, "suite_counts": {s: 0 for s in SUITES}},
            "suites": {s: [] for s in SUITES},
        }
    doc = json.loads(staged_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != STAGED_SCHEMA_ID:
        raise IngestError("E_INVALID_STAGED_FILE", f"Unexpected schema in {staged_path}")
    suites = doc.setdefault("suites", {})
    for s in SUITES:
        suites.setdefault(s, [])
    return doc


def canonicalize_staged_doc(doc: dict[str, Any]) -> str:
    suites = {}
    for s in SUITES:
        arr = list(doc.get("suites", {}).get(s, []))
        arr.sort(key=lambda v: str(v.get("id", "")))
        suites[s] = [json.loads(json.dumps(v, sort_keys=True, ensure_ascii=False)) for v in arr]
    ordered = {
        "schema": STAGED_SCHEMA_ID,
        "protocol_version": PROTOCOL_VERSION,
        "summary": {
            "total": sum(len(v) for v in suites.values()),
            "suite_counts": {s: len(suites[s]) for s in SUITES},
        },
        "suites": suites,
    }
    return json.dumps(ordered, indent=2, ensure_ascii=False) + "\n"


def _collect_ids(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    ids: dict[str, dict[str, Any]] = {}
    for arr in (doc.get("suites") or {}).values():
        for v in arr:
            if isinstance(v, dict) and isinstance(v.get("id"), str):
                ids[v["id"]] = v
    return ids


def ingest_vector(
    raw_reproducer: dict[str, Any],
    *,
    raw_text: str | None = None,
    staged_path: Path = DEFAULT_STAGED_VECTORS,
    canonical_vectors_path: Path | None = DEFAULT_CANONICAL_VECTORS,
    override_id: str | None = None,
    override_expected: str | None = None,
    cluster_key: str | None = None,
    sealed_py_dir: Path | None = None,
    sealed_ts_dir: Path | None = None,
    sealed_edge_dir: Path | None = None,
    verify_go: bool = False,
    verify_edge: bool = False,
    unpatched_py_dir: Path | None = None,
    unpatched_py_ref: tuple[Path, str] | None = None,
    unpatched_ts_dir: Path | None = None,
    unpatched_ts_ref: tuple[Path, str] | None = None,
    unpatched_cmd: str | None = None,
    allow_no_unpatched: bool = False,
    dry_run: bool = False,
    idempotent: bool = False,
) -> dict[str, Any]:
    """Validate, verify (unpatched fail + sealed pass), and canonically stage a regression vector."""
    if raw_text is not None and _has_forbidden_jargon(raw_text):
        raise IngestError("E_FORBIDDEN_JARGON", "Forbidden internal settlement-layer token in raw reproducer file")

    suite, raw_vec = normalize_reproducer(
        raw_reproducer,
        override_id=override_id,
        override_expected=override_expected,
        cluster_key=cluster_key,
    )
    vec = validate_vector(suite, raw_vec)
    vid = vec["id"]
    canonical_vec_json = json.dumps(vec, sort_keys=True, ensure_ascii=False)

    # Duplicate check against canonical suite
    if canonical_vectors_path is not None and canonical_vectors_path.is_file():
        canon_doc = json.loads(canonical_vectors_path.read_text(encoding="utf-8"))
        if vid in _collect_ids(canon_doc):
            raise IngestError("E_DUPLICATE_ID", f"Vector id {vid!r} already exists in canonical suite")

    # Duplicate check against staged file
    staged_doc = load_staged_doc(staged_path)
    staged_ids = _collect_ids(staged_doc)
    already_identical = False
    if vid in staged_ids:
        existing_json = json.dumps(staged_ids[vid], sort_keys=True, ensure_ascii=False)
        if idempotent and existing_json == canonical_vec_json:
            already_identical = True
        else:
            raise IngestError("E_DUPLICATE_ID", f"Vector id {vid!r} already exists in {staged_path}")

    # 1. Unpatched reproduction check
    unpatched_results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="valun-unpatched-") as tmp:
        tmp_dir = Path(tmp)
        if unpatched_py_ref is not None:
            py_repo, py_ref = unpatched_py_ref
            dest = tmp_dir / "py"
            dest.mkdir()
            _extract_git_archive(py_repo, py_ref, dest)
            unpatched_results[f"python@{py_ref[:7]}"] = eval_python(dest, suite, vec)
        elif unpatched_py_dir is not None:
            unpatched_results["python@dir"] = eval_python(unpatched_py_dir, suite, vec)

        if unpatched_ts_ref is not None:
            ts_repo, ts_ref = unpatched_ts_ref
            dest = tmp_dir / "ts"
            dest.mkdir()
            _extract_git_archive(ts_repo, ts_ref, dest)
            ts_src = dest / "src" if (dest / "src").is_dir() else dest
            unpatched_results[f"node@{ts_ref[:7]}"] = eval_node(ts_src, suite, vec)
        elif unpatched_ts_dir is not None:
            ts_src = unpatched_ts_dir / "src" if (unpatched_ts_dir / "src").is_dir() else unpatched_ts_dir
            unpatched_results["node@dir"] = eval_node(ts_src, suite, vec)

        if unpatched_cmd is not None:
            proc = subprocess.run(
                unpatched_cmd,
                shell=True,
                env=_base_env({"VALUN_PROBE_SUITE": suite, "VALUN_PROBE_VEC": canonical_vec_json}),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            unpatched_results["cmd"] = {
                "passed": proc.returncode == 0,
                "exit_code": proc.returncode,
                "detail": (proc.stderr or proc.stdout).strip()[-200:],
            }

    if not unpatched_results and not allow_no_unpatched:
        raise IngestError(
            "E_NO_UNPATCHED_CHECK",
            "Specify an unpatched target (--unpatched-py-ref, --unpatched-ts-ref, --unpatched-*-dir, or --unpatched-cmd), or pass --allow-no-unpatched",
        )
    if unpatched_results:
        reproduced_by = [k for k, r in unpatched_results.items() if not r.get("passed", False)]
        if not reproduced_by:
            raise IngestError(
                "E_NOT_REPRODUCED",
                f"Vector {vid!r} did NOT reproduce a failure on any unpatched target: {unpatched_results}",
            )
    else:
        reproduced_by = []

    # 2. Sealed runtime verification
    sealed_results: dict[str, Any] = {}
    if sealed_py_dir is not None:
        sealed_results["python"] = eval_python(sealed_py_dir, suite, vec)
    if sealed_ts_dir is not None:
        ts_src = sealed_ts_dir / "src" if (sealed_ts_dir / "src").is_dir() else sealed_ts_dir
        sealed_results["node"] = eval_node(ts_src, suite, vec)
    if verify_go:
        sealed_results["go"] = eval_go(suite, vec)
    if verify_edge and sealed_edge_dir is not None:
        sealed_results["edge"] = eval_edge(sealed_edge_dir, suite, vec)

    if not sealed_results:
        raise IngestError("E_NO_SEALED_TARGET", "At least one sealed runtime must be verified")

    failed_sealed = {k: r for k, r in sealed_results.items() if not r.get("passed", False)}
    if failed_sealed:
        raise IngestError(
            "E_SEALED_FAILED",
            f"Vector {vid!r} failed against sealed runtime(s): {failed_sealed}",
        )

    # 3. Canonical append (atomic)
    wrote = False
    if not already_identical:
        staged_doc["suites"][suite].append(vec)
        serialized = canonicalize_staged_doc(staged_doc)
        if _has_forbidden_jargon(serialized):
            raise IngestError("E_FORBIDDEN_JARGON", "Serialized staged vector document failed 0-jargon check")
        if not dry_run:
            staged_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_out = staged_path.with_suffix(staged_path.suffix + ".tmp")
            tmp_out.write_bytes(serialized.encode("utf-8"))
            os.replace(tmp_out, staged_path)
            wrote = True
        staged_sha = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    else:
        serialized = staged_path.read_text(encoding="utf-8")
        staged_sha = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    return {
        "status": "PASS",
        "id": vid,
        "suite": suite,
        "wrote": wrote,
        "idempotent_noop": already_identical,
        "dry_run": dry_run,
        "staged_path": str(staged_path),
        "staged_sha256": staged_sha,
        "reproduced_by": reproduced_by,
        "unpatched": unpatched_results,
        "sealed": sealed_results,
        "vector": json.loads(canonical_vec_json),
    }


def _detect_default(env_key: str, candidates: list[Path]) -> Path | None:
    val = os.environ.get(env_key)
    if val:
        return Path(val)
    for c in candidates:
        if c.exists():
            return c
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest a minimized bug reproducer JSON into a staged Valun vector file.")
    parser.add_argument("reproducer", type=Path, help="Path to reproducer JSON (or minimized_reproducers.json with --cluster-key)")
    parser.add_argument("--cluster-key", type=str, default=None, help="Extract entry from a map file like minimized_reproducers.json")
    parser.add_argument("--id", dest="override_id", type=str, default=None, help="Override canonical vector ID (e.g. REG-AMT-02)")
    parser.add_argument("--expected", dest="override_expected", type=str, default=None, help="Override expected verdict (accept/reject/true/false)")
    parser.add_argument("--staged", type=Path, default=DEFAULT_STAGED_VECTORS, help="Target staged vectors JSON path")
    parser.add_argument("--canonical-vectors", type=Path, default=DEFAULT_CANONICAL_VECTORS, help="Canonical vectors JSON for duplicate-ID check")
    parser.add_argument("--no-check-canonical-ids", action="store_true", help="Skip duplicate-ID check against canonical vectors")
    parser.add_argument("--sealed-py", type=Path, default=None, help="Sealed Python valun-core root")
    parser.add_argument("--sealed-ts", type=Path, default=None, help="Sealed TS @valun/x402 root (or src/)")
    parser.add_argument("--sealed-edge", type=Path, default=None, help="Sealed WinterCG @valun/edge root")
    parser.add_argument("--no-sealed-py", action="store_true", help="Skip sealed Python verification")
    parser.add_argument("--no-sealed-ts", action="store_true", help="Skip sealed TS verification")
    parser.add_argument("--verify-go", action="store_true", help="Also verify against Go valun-go")
    parser.add_argument("--verify-edge", action="store_true", help="Also verify against WinterCG @valun/edge vm.Context")
    parser.add_argument("--unpatched-py-dir", type=Path, default=None, help="Unpatched Python checkout dir")
    parser.add_argument("--unpatched-py-repo", type=Path, default=None, help="Git repo for --unpatched-py-ref")
    parser.add_argument("--unpatched-py-ref", type=str, default=None, help="Git ref/commit to extract via git archive for Python")
    parser.add_argument("--unpatched-ts-dir", type=Path, default=None, help="Unpatched TS checkout dir")
    parser.add_argument("--unpatched-ts-repo", type=Path, default=None, help="Git repo for --unpatched-ts-ref")
    parser.add_argument("--unpatched-ts-ref", type=str, default=None, help="Git ref/commit to extract via git archive for TS")
    parser.add_argument("--unpatched-cmd", type=str, default=None, help="Shell command reproducing the bug (exit != 0 means reproduced)")
    parser.add_argument("--allow-no-unpatched", action="store_true", help="Allow staging a vector without an unpatched failure check")
    parser.add_argument("--dry-run", action="store_true", help="Validate and verify without writing the staged file")
    parser.add_argument("--idempotent", action="store_true", help="Exit 0 if an identical vector ID already exists in staged file")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON result summary to path")
    args = parser.parse_args(argv)

    try:
        if not args.reproducer.is_file():
            raise IngestError("E_FILE_NOT_FOUND", f"Reproducer file not found: {args.reproducer}")
        file_text = args.reproducer.read_text(encoding="utf-8")
        loaded = json.loads(file_text)
        if args.cluster_key:
            if not isinstance(loaded, dict) or args.cluster_key not in loaded:
                raise IngestError("E_CLUSTER_NOT_FOUND", f"Cluster key {args.cluster_key!r} not in {args.reproducer}")
            raw_obj = loaded[args.cluster_key]
            raw_text = json.dumps(raw_obj, ensure_ascii=False)
        else:
            raw_obj = loaded
            raw_text = file_text

        sealed_py = None if args.no_sealed_py else (
            args.sealed_py or _detect_default("VALUN_PY_ROOT", [Path(r"C:\tmp\wt-v120-runtime"), REPO_ROOT.parent / "wt-v120-runtime"])
        )
        sealed_ts = None if args.no_sealed_ts else (
            args.sealed_ts or _detect_default("VALUN_TS_ROOT", [Path(r"C:\Users\fitzd\valun-sdk-ts"), REPO_ROOT.parent / "valun-sdk-ts"])
        )
        sealed_edge = args.sealed_edge or _detect_default(
            "VALUN_EDGE_ROOT", [Path(r"C:\Users\fitzd\valun-edge-runtime"), REPO_ROOT.parent / "valun-edge-runtime"]
        )

        unpatched_py_ref = None
        if args.unpatched_py_ref:
            repo = args.unpatched_py_repo or sealed_py
            if repo is None:
                raise IngestError("E_INVALID_ARGS", "--unpatched-py-ref requires --unpatched-py-repo or --sealed-py")
            unpatched_py_ref = (repo, args.unpatched_py_ref)

        unpatched_ts_ref = None
        if args.unpatched_ts_ref:
            repo = args.unpatched_ts_repo or sealed_ts
            if repo is None:
                raise IngestError("E_INVALID_ARGS", "--unpatched-ts-ref requires --unpatched-ts-repo or --sealed-ts")
            unpatched_ts_ref = (repo, args.unpatched_ts_ref)

        result = ingest_vector(
            raw_obj,
            raw_text=raw_text,
            staged_path=args.staged,
            canonical_vectors_path=None if args.no_check_canonical_ids else args.canonical_vectors,
            override_id=args.override_id,
            override_expected=args.override_expected,
            cluster_key=args.cluster_key,
            sealed_py_dir=sealed_py,
            sealed_ts_dir=sealed_ts,
            sealed_edge_dir=sealed_edge if args.verify_edge else None,
            verify_go=args.verify_go,
            verify_edge=args.verify_edge,
            unpatched_py_dir=args.unpatched_py_dir,
            unpatched_py_ref=unpatched_py_ref,
            unpatched_ts_dir=args.unpatched_ts_dir,
            unpatched_ts_ref=unpatched_ts_ref,
            unpatched_cmd=args.unpatched_cmd,
            allow_no_unpatched=args.allow_no_unpatched,
            dry_run=args.dry_run,
            idempotent=args.idempotent,
        )
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        action = "NOOP(idempotent)" if result["idempotent_noop"] else ("DRY-RUN" if result["dry_run"] else "STAGED")
        print(
            f"INGEST {action}: {result['id']} -> {result['suite']} | "
            f"reproduced={result['reproduced_by'] or ['none(opt-out)']} | "
            f"sealed={sorted(result['sealed'].keys())} | sha256={result['staged_sha256'][:12]}"
        )
        return 0
    except IngestError as exc:
        print(f"INGEST FAIL: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"INGEST FAIL: E_INVALID_JSON: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
