#!/usr/bin/env python3
"""Valun 4-Language Immune Gate (`run_immune_gate.py`).

Unifies all four verified Valun v1.2.1 implementations plus the 10,000-case
cross-language differential oracle behind a single fast verification command:

  1. Conformance vectors: regenerate (or verify byte-equality) & prove 2-run
     determinism of `vectors/valun_v1_conformance_vectors.json`, updating the
     cross-language parity delta count after Drops 50 & 51.
  2. Python (`valun-core`): 145 conformance checks + fuzz regression pytest.
  3. TypeScript / Node (`@valun/x402`): 140 conformance checks + syntax +
     live cross-language interop suite (`tests/interop.test.mjs`).
  4. Go (`github.com/fitzss/valun-go`): `gofmt`, `go vet`, and `go test -race`
     (via native `go` or WSL2 Ubuntu `go 1.23.6` on Windows).
  5. WinterCG Edge (`@valun/edge`): syntax + strict `vm.Context` sandbox suite.
  6. Differential Oracle (`diff_oracle.py`): 10,000 mutated cases against a
     scratch output directory (zero edits to baseline files), asserting P0 == 0,
     plus a scratch forwarded-`warrantyHeader` `compute_voucher_tx_id` check.
  7. Hygiene: AST stdlib-only check on all Python files in `valun-conformance`
     and 0-jargon scan across the repository and emitted JSON report.

Strictly pure Python 3.12+ standard library (0 third-party dependencies).
Never modifies `valun-core`, `wt-v120-runtime`, `valun-sdk-ts`,
`valun-edge-runtime`, or `valun-diff-testing`.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IMMUNE_DIR = Path(__file__).resolve().parent
REPO_ROOT = IMMUNE_DIR.parent
DEFAULT_VECTORS = REPO_ROOT / "vectors" / "valun_v1_conformance_vectors.json"
GEN_SCRIPT = REPO_ROOT / "scripts" / "gen_and_verify_vectors.py"
NODE_SCRIPT = REPO_ROOT / "scripts" / "verify_node_vectors.mjs"
GO_SDK_DIR = REPO_ROOT / "go-sdk"

ALL_STAGES = ("vectors", "python", "node", "go", "edge", "oracle", "hygiene")

# Hex-encoded internal settlement-layer tokens so this script never embeds literals.
# Covers both `gen_and_verify_vectors.py` and the expanded Drop-23 / Edge list.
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

# Inline subprocess wrapper for `diff_oracle.py`. Redirects output paths to a
# scratch directory and wraps only `gen_boundary_4_x402` with a 1-hit fallback
# for the known adversarial `url_userinfo_voucher` fixture (which Drop-51 now
# rejects in `x402.normalize_request_url`). Restores the original function
# before any of the 10,000 cases are evaluated.
_ORACLE_WRAPPER_CODE = r"""
import importlib.util
import json
import os
import random
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

oracle_path = Path(sys.argv[1]).resolve()
out_dir = Path(sys.argv[2]).resolve()
out_dir.mkdir(parents=True, exist_ok=True)
meta_path = out_dir / "wrapper_meta.json"

spec = importlib.util.spec_from_file_location("valun_diff_oracle_mod", str(oracle_path))
if spec is None or spec.loader is None:
    raise RuntimeError(f"Unable to load {oracle_path}")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

mod.OUT_DIR = oracle_path.parent
mod.WORKER_PATH = oracle_path.parent / "node_oracle_worker.mjs"
mod.RESULTS_PATH = out_dir / "diff_oracle_results.json"
mod.REPRO_PATH = out_dir / "minimized_reproducers.json"

orig_gen4 = mod.gen_boundary_4_x402
orig_norm = mod.x402.normalize_request_url
shim_hits = []
captured_txid_cases = []

KNOWN_USERINFO_FIXTURE = "http://user@merchant.example.com/api/pay"

def _gen_only_norm(raw_url):
    try:
        return orig_norm(raw_url)
    except Exception:
        if raw_url == KNOWN_USERINFO_FIXTURE:
            parts = urllib.parse.urlsplit(raw_url)
            host = parts.hostname or ""
            scheme = parts.scheme.lower()
            path = parts.path or "/"
            fallback = f"{scheme}://{host}{path}"
            if parts.query:
                fallback += f"?{parts.query}"
            shim_hits.append(raw_url)
            return fallback
        raise

def _wrapped_gen4(rng):
    mod.x402.normalize_request_url = _gen_only_norm
    try:
        cases, extra = orig_gen4(rng)
    finally:
        mod.x402.normalize_request_url = orig_norm
    for c in cases:
        if c.get("sub") == "compute_voucher_tx_id":
            captured_txid_cases.append((c["voucher"], c.get("warranty_hdr")))
    return cases, extra

mod.gen_boundary_4_x402 = _wrapped_gen4
rc = mod.main()
assert mod.x402.normalize_request_url is orig_norm, "normalize_request_url was not restored"

# Optional forwarded-warrantyHeader parity probe over the exact same 100
# `compute_voucher_tx_id` cases (without modifying `node_oracle_worker.mjs`).
forwarded_probe = None
if captured_txid_cases:
    sdk_src = os.environ["VALUN_SDK_TS_SRC"]
    payload = [
        {"voucher": mod.encode_ipc_val(v), "warrantyHeader": wh}
        for v, wh in captured_txid_cases
    ]
    js = r'''
import { pathToFileURL } from "node:url";
import { join } from "node:path";
import { readFileSync } from "node:fs";
const sdkSrc = process.env.VALUN_SDK_TS_SRC;
const x402 = await import(pathToFileURL(join(sdkSrc, "x402.mjs")).href);
const items = JSON.parse(readFileSync(process.env.VALUN_TXID_PROBE_IN, "utf8"));
function mat(n) {
  if (n === null || typeof n !== "object") return n;
  if (Array.isArray(n)) return n.map(mat);
  if (n.__tag === "u16") return String.fromCharCode(...n.u16);
  if (n.__tag === "num") return Number(n.v);
  if (n.__tag === "bigint") return BigInt(n.v);
  if (n.__tag === "obj") {
    const o = {};
    for (const [k, v] of n.entries) {
      Object.defineProperty(o, typeof k === "string" ? k : mat(k), {
        value: mat(v), enumerable: true, writable: true, configurable: true,
      });
    }
    return o;
  }
  const o = {};
  for (const [k, v] of Object.entries(n)) o[k] = mat(v);
  return o;
}
const out = items.map((it) => {
  try {
    return { ok: true, value: x402.computeVoucherTxId(mat(it.voucher), { warrantyHeader: it.warrantyHeader }) };
  } catch (e) {
    return { ok: false, err: String(e?.message || e) };
  }
});
process.stdout.write(JSON.stringify(out));
'''
    in_file = out_dir / "txid_probe_in.json"
    in_file.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=60,
        env={**os.environ, "VALUN_SDK_TS_SRC": sdk_src, "VALUN_TXID_PROBE_IN": str(in_file)},
    )
    if proc.returncode == 0:
        ts_outs = json.loads(proc.stdout)
        matched = 0
        mismatched = 0
        for (v, wh), ts_o in zip(captured_txid_cases, ts_outs):
            py_v = mod.x402.compute_voucher_tx_id(v, warranty_header=wh)
            if ts_o.get("ok") and ts_o.get("value") == py_v:
                matched += 1
            else:
                mismatched += 1
        forwarded_probe = {
            "total": len(captured_txid_cases),
            "matched": matched,
            "mismatched": mismatched,
        }
    else:
        forwarded_probe = {
            "total": len(captured_txid_cases),
            "error": proc.stderr[-400:],
        }

meta_path.write_text(
    json.dumps(
        {
            "exit_code": rc,
            "generator_shim_hits": len(shim_hits),
            "generator_shim_urls": shim_hits,
            "forwarded_txid_probe": forwarded_probe,
        },
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)
raise SystemExit(rc)
"""


def _base_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    if extra:
        env.update(extra)
    return env


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _to_wsl_path(path: Path) -> str:
    resolved = path.resolve()
    raw = str(resolved)
    if len(raw) >= 2 and raw[1] == ":":
        drive = raw[0].lower()
        rest = raw[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return raw.replace("\\", "/")


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 180,
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=_base_env(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr, round(time.perf_counter() - t0, 3)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = (exc.stderr if isinstance(exc.stderr, str) else "") + f"\nTIMEOUT after {timeout}s"
        return 124, out, err, round(time.perf_counter() - t0, 3)


def _git_head(repo: Path) -> str | None:
    if not repo.is_dir():
        return None
    rc, out, _, _ = _run_cmd(["git", "-C", str(repo), "rev-parse", "HEAD"], timeout=15)
    return out.strip() if rc == 0 and out.strip() else None


def _detect_default_path(env_key: str, candidates: list[Path]) -> Path:
    val = os.environ.get(env_key)
    if val:
        return Path(val)
    for cand in candidates:
        if cand.exists():
            return cand
    return candidates[0]


def _detect_go_runner(explicit: str | None) -> list[str]:
    if explicit:
        return [explicit]
    native = shutil.which("go")
    if native:
        return [native]
    if os.name == "nt" and shutil.which("wsl"):
        return ["wsl", "-d", "Ubuntu", "--", "/home/fitzd/.local/bin/go"]
    return ["go"]


def _parse_node_tap(stdout: str) -> dict[str, Any]:
    counts: dict[str, Any] = {
        "tests": 0,
        "pass": 0,
        "fail": 0,
        "cancelled": 0,
        "skipped": 0,
        "todo": 0,
        "duration_ms": None,
    }
    for line in stdout.splitlines():
        m = re.match(r"^#\s+(tests|pass|fail|cancelled|skipped|todo)\s+(\d+)\s*$", line.strip())
        if m:
            counts[m.group(1)] = int(m.group(2))
            continue
        md = re.match(r"^#\s+duration_ms\s+([0-9.]+)\s*$", line.strip())
        if md:
            counts["duration_ms"] = float(md.group(1))
    return counts


def _parse_pytest_counts(stdout: str) -> dict[str, int]:
    counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    for key in ("passed", "failed", "skipped"):
        m = re.search(rf"(\d+)\s+{key}\b", stdout)
        if m:
            counts[key] = int(m.group(1))
    me = re.search(r"(\d+)\s+errors?\b", stdout)
    if me:
        counts["errors"] = int(me.group(1))
    return counts


def _scan_text_jargon(text: str) -> list[str]:
    hits: list[str] = []
    low = text.lower()
    for tok in _FORBIDDEN_SUBSTRINGS:
        if tok in low:
            hits.append(tok)
    for m in _FORBIDDEN_WORD_RE.finditer(text):
        hits.append(m.group(0).lower())
    return sorted(set(hits))


def _check_jargon_clean(text: str) -> bool:
    return not _scan_text_jargon(text)


def _tail_lines(text: str, n: int = 20) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-n:])


def stage_vectors(py_root: Path, vectors_path: Path, check_only: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    if not (py_root / "valun_core").is_dir():
        return {
            "status": "FAIL",
            "wall_sec": round(time.perf_counter() - t0, 3),
            "error": f"valun_core directory missing under {py_root}",
        }
    with tempfile.TemporaryDirectory(prefix="valun-vec-det-") as tmp:
        tmp_dir = Path(tmp)
        run1 = tmp_dir / "v1.json"
        run2 = tmp_dir / "v2.json"
        rc1, out1, err1, _ = _run_cmd(
            [sys.executable, "-B", str(GEN_SCRIPT), "--snap", str(py_root), "--generate", "--out", str(run1)],
            cwd=REPO_ROOT,
        )
        if rc1 != 0:
            return {
                "status": "FAIL",
                "wall_sec": round(time.perf_counter() - t0, 3),
                "error": f"generate run 1 failed (rc={rc1})",
                "stderr_tail": _tail_lines(err1 or out1),
            }
        rc2, out2, err2, _ = _run_cmd(
            [sys.executable, "-B", str(GEN_SCRIPT), "--snap", str(py_root), "--generate", "--out", str(run2)],
            cwd=REPO_ROOT,
        )
        if rc2 != 0:
            return {
                "status": "FAIL",
                "wall_sec": round(time.perf_counter() - t0, 3),
                "error": f"generate run 2 failed (rc={rc2})",
                "stderr_tail": _tail_lines(err2 or out2),
            }
        b1 = run1.read_bytes()
        b2 = run2.read_bytes()
        sha1 = hashlib.sha256(b1).hexdigest()
        sha2 = hashlib.sha256(b2).hexdigest()
        deterministic = b1 == b2
        if not deterministic:
            return {
                "status": "FAIL",
                "wall_sec": round(time.perf_counter() - t0, 3),
                "deterministic": False,
                "sha256_run1": sha1,
                "sha256_run2": sha2,
                "error": "two consecutive vector generations diverged",
            }
        updated = False
        if check_only:
            if not vectors_path.is_file():
                return {
                    "status": "FAIL",
                    "wall_sec": round(time.perf_counter() - t0, 3),
                    "error": f"missing vectors file at {vectors_path}",
                }
            existing_sha = _sha256_file(vectors_path)
            if existing_sha != sha1:
                return {
                    "status": "FAIL",
                    "wall_sec": round(time.perf_counter() - t0, 3),
                    "deterministic": True,
                    "expected_sha256": sha1,
                    "actual_sha256": existing_sha,
                    "error": "vectors file drifted from sealed regeneration (--check-only)",
                }
        else:
            vectors_path.parent.mkdir(parents=True, exist_ok=True)
            if not vectors_path.is_file() or vectors_path.read_bytes() != b1:
                tmp_target = vectors_path.with_suffix(".json.tmp")
                tmp_target.write_bytes(b1)
                os.replace(tmp_target, vectors_path)
                updated = True

        doc = json.loads(b1.decode("utf-8"))
        summary = doc.get("summary", {})
        return {
            "status": "PASS",
            "wall_sec": round(time.perf_counter() - t0, 3),
            "path": str(vectors_path),
            "size_bytes": len(b1),
            "sha256": sha1,
            "deterministic": True,
            "updated": updated,
            "mode": "check-only" if check_only else "regenerate",
            "source_commits": doc.get("source_commits", {}),
            "summary": {
                "total": summary.get("total", 0),
                "core_total": summary.get("core_total", 0),
                "core_positive": summary.get("core_positive", 0),
                "core_negative": summary.get("core_negative", 0),
                "documented_deltas": summary.get("documented_deltas", 0),
                "previous_documented_deltas": summary.get("previous_documented_deltas"),
                "closed_delta_count": summary.get("closed_delta_count"),
                "closed_deltas": summary.get("closed_deltas", []),
                "remaining_delta_ids": summary.get("remaining_delta_ids", []),
            },
        }


def stage_python(py_root: Path, vectors_path: Path, run_pytest: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    if not (py_root / "valun_core").is_dir():
        return {"status": "FAIL", "wall_sec": 0.0, "error": f"missing valun_core at {py_root}"}

    rc, out, err, vec_sec = _run_cmd(
        [
            sys.executable,
            "-B",
            str(GEN_SCRIPT),
            "--snap",
            str(py_root),
            "--out",
            str(vectors_path),
            "--verify",
        ],
        cwd=REPO_ROOT,
        timeout=120,
    )
    m = re.search(r"passed=(\d+)\s+failed=(\d+)", out)
    vec_passed = int(m.group(1)) if m else 0
    vec_failed = int(m.group(2)) if m else (0 if rc == 0 else 1)

    res: dict[str, Any] = {
        "status": "PASS" if rc == 0 and vec_failed == 0 else "FAIL",
        "python_version": platform.python_version(),
        "commit": _git_head(py_root),
        "vectors": {
            "exit_code": rc,
            "passed": vec_passed,
            "failed": vec_failed,
            "wall_sec": vec_sec,
        },
        "pytest": None,
    }
    if rc != 0:
        res["vectors"]["stderr_tail"] = _tail_lines(err or out)

    fuzz_test = py_root / "tests" / "test_v120_fuzz_regressions.py"
    if run_pytest and fuzz_test.is_file():
        prc, pout, perr, psec = _run_cmd(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "-q",
                str(fuzz_test),
            ],
            cwd=REPO_ROOT,
            env={"PYTHONPATH": str(py_root)},
            timeout=180,
        )
        pcounts = _parse_pytest_counts(pout + "\n" + perr)
        res["pytest"] = {
            "suite": "tests/test_v120_fuzz_regressions.py",
            "exit_code": prc,
            **pcounts,
            "wall_sec": psec,
        }
        if prc != 0:
            res["status"] = "FAIL"
            res["pytest"]["stderr_tail"] = _tail_lines(perr or pout)

    total_passed = vec_passed + (res["pytest"]["passed"] if res["pytest"] else 0)
    total_failed = vec_failed + (res["pytest"]["failed"] + res["pytest"]["errors"] if res["pytest"] else 0)
    res["passed"] = total_passed
    res["failed"] = total_failed
    res["wall_sec"] = round(time.perf_counter() - t0, 3)
    return res


def stage_node(ts_root: Path, py_root: Path, vectors_path: Path, run_interop: bool) -> dict[str, Any]:
    t0 = time.perf_counter()
    sdk_src = ts_root / "src"
    if not sdk_src.is_dir():
        return {"status": "FAIL", "wall_sec": 0.0, "error": f"missing TS SDK src at {sdk_src}"}

    _, nver, _, _ = _run_cmd(["node", "--version"], timeout=15)
    mjs_files = sorted(sdk_src.glob("*.mjs")) + [NODE_SCRIPT]
    interop_file = ts_root / "tests" / "interop.test.mjs"
    if interop_file.is_file():
        mjs_files.append(interop_file)

    syn_ok = True
    syn_err = ""
    for mf in mjs_files:
        src_rc, _, src_e, _ = _run_cmd(["node", "--check", str(mf)], timeout=30)
        if src_rc != 0:
            syn_ok = False
            syn_err = f"{mf.name}: {src_e.strip()}"
            break

    rc, out, err, vec_sec = _run_cmd(
        [
            "node",
            str(NODE_SCRIPT),
            "--vectors",
            str(vectors_path),
            "--sdk-src",
            str(sdk_src),
        ],
        cwd=REPO_ROOT,
        timeout=120,
    )
    m = re.search(r"passed=(\d+)\s+failed=(\d+)\s+\(sdk=(\d+),\s*llhttp=(\d+)\)", out)
    vec_passed = int(m.group(1)) if m else 0
    vec_failed = int(m.group(2)) if m else (0 if rc == 0 else 1)
    sdk_checks = int(m.group(3)) if m else 0
    llhttp_checks = int(m.group(4)) if m else 0

    res: dict[str, Any] = {
        "status": "PASS" if (syn_ok and rc == 0 and vec_failed == 0) else "FAIL",
        "node_version": nver.strip(),
        "commit": _git_head(ts_root),
        "syntax_ok": syn_ok,
        "syntax_files_checked": len(mjs_files),
        "vectors": {
            "exit_code": rc,
            "passed": vec_passed,
            "failed": vec_failed,
            "sdk_checks": sdk_checks,
            "llhttp_checks": llhttp_checks,
            "wall_sec": vec_sec,
        },
        "interop": None,
    }
    if not syn_ok:
        res["syntax_error"] = syn_err
    if rc != 0:
        res["vectors"]["stderr_tail"] = _tail_lines(err or out)

    if run_interop and interop_file.is_file() and (py_root / "valun_core").is_dir():
        irc, iout, ierr, isec = _run_cmd(
            ["node", "--test", "--test-reporter=tap", str(interop_file)],
            cwd=ts_root,
            env={"VALUN_REPO_ROOT": str(py_root)},
            timeout=180,
        )
        tap = _parse_node_tap(iout)
        res["interop"] = {
            "suite": "tests/interop.test.mjs",
            "exit_code": irc,
            **tap,
            "wall_sec": isec,
        }
        if irc != 0 or tap["fail"] != 0 or tap["cancelled"] != 0:
            res["status"] = "FAIL"
            res["interop"]["stderr_tail"] = _tail_lines(ierr or iout)

    res["passed"] = vec_passed + (res["interop"]["pass"] if res["interop"] else 0)
    res["failed"] = vec_failed + (res["interop"]["fail"] if res["interop"] else 0)
    res["wall_sec"] = round(time.perf_counter() - t0, 3)
    return res


def stage_go(go_runner: list[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    if not (GO_SDK_DIR / "go.mod").is_file():
        return {"status": "FAIL", "wall_sec": 0.0, "error": f"missing go.mod at {GO_SDK_DIR}"}

    use_wsl = go_runner[0] == "wsl"
    go_dir_arg = _to_wsl_path(GO_SDK_DIR) if use_wsl else str(GO_SDK_DIR)

    _, gver, _, _ = _run_cmd([*go_runner, "version"], timeout=30)

    if use_wsl:
        gofmt_bin = go_runner[-1].rsplit("/", 1)[0] + "/gofmt"
        fmt_cmd = [*go_runner[:-1], gofmt_bin, "-l", go_dir_arg]
    else:
        fmt_cmd = ["gofmt", "-l", "."]
    frc, fout, ferr, _ = _run_cmd(fmt_cmd, cwd=None if use_wsl else GO_SDK_DIR, timeout=30)
    unformatted = [ln.strip() for ln in fout.splitlines() if ln.strip()]
    gofmt_ok = frc == 0 and not unformatted

    vrc, vout, verr, _ = _run_cmd([*go_runner, "-C", go_dir_arg, "vet", "./..."], timeout=60)
    vet_ok = vrc == 0

    trc, tout, terr, tsec = _run_cmd(
        [*go_runner, "-C", go_dir_arg, "test", "-v", "-count=1", "-race", "./..."],
        timeout=180,
    )
    top_pass = 0
    sub_pass = 0
    fail_cnt = 0
    for line in tout.splitlines():
        if re.match(r"^--- PASS:\s+[^/\s]+", line):
            top_pass += 1
        elif re.match(r"^\s+--- PASS:\s+\S+/\S+", line):
            sub_pass += 1
        elif re.match(r"^\s*--- FAIL:\s+", line):
            fail_cnt += 1

    ok = gofmt_ok and vet_ok and trc == 0 and fail_cnt == 0
    res: dict[str, Any] = {
        "status": "PASS" if ok else "FAIL",
        "go_version": gver.strip(),
        "runner": "wsl2" if use_wsl else "native",
        "gofmt_ok": gofmt_ok,
        "unformatted_files": unformatted,
        "vet_ok": vet_ok,
        "race_enabled": True,
        "exit_code": trc,
        "top_level_passed": top_pass,
        "subtests_passed": sub_pass,
        "total_pass_lines": top_pass + sub_pass,
        "failed": fail_cnt,
        "test_wall_sec": tsec,
        "wall_sec": round(time.perf_counter() - t0, 3),
    }
    if not vet_ok:
        res["vet_error"] = _tail_lines(verr or vout)
    if trc != 0:
        res["stderr_tail"] = _tail_lines(terr or tout)
    return res


def stage_edge(edge_root: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    test_file = edge_root / "tests" / "edge_runtime.test.mjs"
    if not test_file.is_file():
        return {"status": "FAIL", "wall_sec": 0.0, "error": f"missing edge test at {test_file}"}

    mjs_files = (
        sorted((edge_root / "src").glob("*.mjs"))
        + sorted((edge_root / "examples").glob("*.mjs"))
        + [test_file]
    )
    syn_ok = True
    syn_err = ""
    for mf in mjs_files:
        src_rc, _, src_e, _ = _run_cmd(["node", "--check", str(mf)], timeout=30)
        if src_rc != 0:
            syn_ok = False
            syn_err = f"{mf.name}: {src_e.strip()}"
            break

    rc, out, err, tsec = _run_cmd(
        ["node", "--test", "--test-reporter=tap", str(test_file)],
        cwd=edge_root,
        env={"PYTHON": sys.executable},
        timeout=180,
    )
    tap = _parse_node_tap(out)
    ok = syn_ok and rc == 0 and tap["fail"] == 0 and tap["cancelled"] == 0
    res: dict[str, Any] = {
        "status": "PASS" if ok else "FAIL",
        "commit": _git_head(edge_root),
        "syntax_ok": syn_ok,
        "syntax_files_checked": len(mjs_files),
        "exit_code": rc,
        **tap,
        "test_wall_sec": tsec,
        "wall_sec": round(time.perf_counter() - t0, 3),
    }
    if not syn_ok:
        res["syntax_error"] = syn_err
    if rc != 0:
        res["stderr_tail"] = _tail_lines(err or out)
    return res


def stage_oracle(
    diff_root: Path,
    py_root: Path,
    ts_root: Path,
    oracle_out_dir: Path | None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    oracle_py = diff_root / "diff_oracle.py"
    if not oracle_py.is_file():
        return {"status": "FAIL", "wall_sec": 0.0, "error": f"missing diff_oracle.py at {oracle_py}"}

    baseline_path = diff_root / "diff_oracle_results.json"
    baseline_files = [
        diff_root / "diff_oracle.py",
        diff_root / "node_oracle_worker.mjs",
        diff_root / "diff_oracle_results.json",
        diff_root / "minimized_reproducers.json",
    ]
    pre_hashes = {f.name: _sha256_file(f) for f in baseline_files if f.is_file()}

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if oracle_out_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="valun-oracle-scratch-")
        scratch = Path(tmp_ctx.name)
    else:
        scratch = oracle_out_dir.resolve()
        if scratch == diff_root.resolve():
            return {
                "status": "FAIL",
                "wall_sec": 0.0,
                "error": "--oracle-out-dir must not equal valun-diff-testing baseline directory",
            }
        scratch.mkdir(parents=True, exist_ok=True)

    try:
        rc, out, err, osec = _run_cmd(
            [sys.executable, "-B", "-c", _ORACLE_WRAPPER_CODE, str(oracle_py), str(scratch)],
            cwd=REPO_ROOT,
            env={
                "VALUN_PY_SNAP": str(py_root.resolve()),
                "VALUN_SDK_TS_SRC": str((ts_root / "src").resolve()),
            },
            timeout=300,
        )
        post_hashes = {f.name: _sha256_file(f) for f in baseline_files if f.is_file()}
        baseline_untouched = pre_hashes == post_hashes

        res_file = scratch / "diff_oracle_results.json"
        meta_file = scratch / "wrapper_meta.json"
        if not res_file.is_file():
            return {
                "status": "FAIL",
                "exit_code": rc,
                "baseline_untouched": baseline_untouched,
                "wall_sec": round(time.perf_counter() - t0, 3),
                "error": "diff_oracle did not emit diff_oracle_results.json",
                "stderr_tail": _tail_lines(err or out),
            }

        raw = json.loads(res_file.read_text(encoding="utf-8"))
        summary = raw["summary"]
        meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.is_file() else {}
        p0_clusters = int(summary["clusters_by_severity"].get("P0", 0))
        p0_cases = int(summary["cases_by_severity"].get("P0", 0))
        total_cases = int(summary.get("total_cases", 0))

        # Compute exact decision mismatch splits from by_boundary
        py_acc_ts_rej = sum(int(b.get("py_accept_ts_reject", 0)) for b in summary.get("by_boundary", {}).values())
        py_rej_ts_acc = sum(int(b.get("py_reject_ts_accept", 0)) for b in summary.get("by_boundary", {}).values())

        # Compute forwarded-warrantyHeader adjusted parity (transparent reporting)
        fwd = meta.get("forwarded_txid_probe") or {}
        txid_cluster = next(
            (c for c in raw.get("clusters", []) if c["cluster_id"].startswith("X402TX-01")),
            None,
        )
        txid_ipc_diffs = int(txid_cluster["count"]) if txid_cluster else 0
        fwd_matched = fwd.get("matched")
        fwd_total = fwd.get("total")
        fwd_adjusted = None
        if isinstance(fwd_matched, int) and isinstance(fwd_total, int) and fwd_matched == fwd_total and txid_ipc_diffs > 0:
            adj_exact = int(summary["exact_matches"]) + txid_ipc_diffs
            adj_val_mm = int(summary["value_mismatches"]) - txid_ipc_diffs
            adj_clusters = int(summary["distinct_clusters"]) - 1
            adj_p1_clusters = int(summary["clusters_by_severity"].get("P1", 0)) - (
                1 if txid_cluster and txid_cluster["severity"] == "P1" else 0
            )
            adj_p1_cases = int(summary["cases_by_severity"].get("P1", 0)) - (
                txid_ipc_diffs if txid_cluster and txid_cluster["severity"] == "P1" else 0
            )
            fwd_adjusted = {
                "txid_ipc_artifact_cases": txid_ipc_diffs,
                "exact_matches": adj_exact,
                "exact_parity_rate_pct": round(100.0 * adj_exact / total_cases, 2) if total_cases else 0.0,
                "value_mismatches": adj_val_mm,
                "distinct_clusters": adj_clusters,
                "p1_clusters": adj_p1_clusters,
                "p1_cases": adj_p1_cases,
            }

        baseline_delta = None
        if baseline_path.is_file():
            bsum = json.loads(baseline_path.read_text(encoding="utf-8"))["summary"]
            baseline_delta = {
                "baseline_exact_matches": bsum["exact_matches"],
                "delta_exact_matches": summary["exact_matches"] - bsum["exact_matches"],
                "baseline_exact_parity_pct": bsum["exact_parity_rate_pct"],
                "delta_exact_parity_pct": round(
                    summary["exact_parity_rate_pct"] - bsum["exact_parity_rate_pct"], 2
                ),
                "baseline_accept_reject_pct": bsum["accept_reject_parity_rate_pct"],
                "delta_accept_reject_pct": round(
                    summary["accept_reject_parity_rate_pct"] - bsum["accept_reject_parity_rate_pct"], 2
                ),
                "baseline_decision_mismatches": bsum["decision_mismatches"],
                "delta_decision_mismatches": summary["decision_mismatches"] - bsum["decision_mismatches"],
                "baseline_value_mismatches": bsum["value_mismatches"],
                "delta_value_mismatches": summary["value_mismatches"] - bsum["value_mismatches"],
                "baseline_distinct_clusters": bsum["distinct_clusters"],
                "delta_distinct_clusters": summary["distinct_clusters"] - bsum["distinct_clusters"],
                "baseline_p0_cases": bsum["cases_by_severity"].get("P0", 0),
                "delta_p0_cases": p0_cases - bsum["cases_by_severity"].get("P0", 0),
                "baseline_p1_cases": bsum["cases_by_severity"].get("P1", 0),
                "delta_p1_cases": summary["cases_by_severity"].get("P1", 0)
                - bsum["cases_by_severity"].get("P1", 0),
                "baseline_mw_txid_diffs": bsum["x402_middleware_accepted_txid_diffs"],
                "delta_mw_txid_diffs": summary["x402_middleware_accepted_txid_diffs"]
                - bsum["x402_middleware_accepted_txid_diffs"],
            }

        # Compact cluster summary (jargon-checked; omit raw reproducer strings).
        clusters_compact = []
        for cl in raw.get("clusters", []):
            title = cl["title"] if _check_jargon_clean(cl["title"]) else "[redacted-internal-token]"
            clusters_compact.append(
                {
                    "cluster_id": cl["cluster_id"],
                    "severity": cl["severity"],
                    "count": cl["count"],
                    "mismatch_kinds": cl.get("mismatch_kinds", {}),
                    "title": title,
                }
            )

        ok = (
            rc == 0
            and p0_clusters == 0
            and p0_cases == 0
            and total_cases == 10_000
            and baseline_untouched
        )
        return {
            "status": "PASS" if ok else "FAIL",
            "exit_code": rc,
            "seed": raw["metadata"].get("seed", 20261218),
            "python_commit": _git_head(py_root),
            "ts_commit": _git_head(ts_root),
            "scratch_dir": str(scratch) if oracle_out_dir is not None else "<ephemeral-tempdir-cleaned>",
            "baseline_untouched": baseline_untouched,
            "generator_shim_hits": meta.get("generator_shim_hits", 0),
            "total_cases": total_cases,
            "exact_matches": summary["exact_matches"],
            "exact_parity_rate_pct": summary["exact_parity_rate_pct"],
            "accept_reject_matches": total_cases - summary["decision_mismatches"],
            "accept_reject_parity_rate_pct": summary["accept_reject_parity_rate_pct"],
            "decision_mismatches": summary["decision_mismatches"],
            "py_accept_ts_reject": py_acc_ts_rej,
            "py_reject_ts_accept": py_rej_ts_acc,
            "value_mismatches": summary["value_mismatches"],
            "error_reason_only_diffs": summary["error_reason_only_diffs"],
            "mw_accepted_txid_diffs": summary["x402_middleware_accepted_txid_diffs"],
            "distinct_clusters": summary["distinct_clusters"],
            "clusters_by_severity": summary["clusters_by_severity"],
            "cases_by_severity": summary["cases_by_severity"],
            "p0_clusters": p0_clusters,
            "p0_cases": p0_cases,
            "forwarded_txid_probe": meta.get("forwarded_txid_probe"),
            "forwarded_adjusted_summary": fwd_adjusted,
            "vs_drop34_baseline": baseline_delta,
            "clusters": clusters_compact,
            "oracle_wall_sec": raw["metadata"].get("wall_time_sec", osec),
            "wall_sec": round(time.perf_counter() - t0, 3),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def stage_hygiene(root: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    allowed_imports = set(sys.stdlib_module_names) | {"valun_core", "__future__"}
    py_checked = 0
    bad_imports: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        if (
            any(p.startswith(".tmp-") for p in py_file.parts)
            or ".git" in py_file.parts
            or "__pycache__" in py_file.parts
        ):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in allowed_imports:
                        bad_imports.append(f"{py_file.relative_to(root)}: import {top}")
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    top = node.module.split(".")[0]
                    if top not in allowed_imports:
                        bad_imports.append(f"{py_file.relative_to(root)}: from {top}")
        py_checked += 1

    text_exts = {".py", ".mjs", ".js", ".ts", ".go", ".mod", ".json", ".md", ".yml", ".yaml", ".txt"}
    scanned = 0
    jargon_files: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if (
            any(p.startswith(".tmp-") for p in path.parts)
            or ".git" in path.parts
            or "__pycache__" in path.parts
        ):
            continue
        if path.suffix.lower() not in text_exts and path.name not in {"LICENSE", ".gitignore"}:
            continue
        content = path.read_text(encoding="utf-8")
        if not _check_jargon_clean(content):
            jargon_files.append(str(path.relative_to(root)))
        scanned += 1

    ok = not bad_imports and not jargon_files
    return {
        "status": "PASS" if ok else "FAIL",
        "python_files_ast_checked": py_checked,
        "third_party_imports": bad_imports,
        "repo_files_scanned": scanned,
        "jargon_hit_files": jargon_files,
        "jargon_hits": len(jargon_files),
        "wall_sec": round(time.perf_counter() - t0, 3),
    }


def _print_scorecard(report: dict[str, Any]) -> None:
    stages = report["stages"]
    sep = "=" * 86
    thin = "-" * 86
    print(sep)
    print(f"VALUN 4-LANGUAGE IMMUNE GATE  |  v{report['protocol_version']}  |  {report['timestamp_utc']}")
    print(thin)
    print(f"{'STAGE':<20} {'STATUS':<7} {'TIME':>7}  DETAIL")
    print(thin)

    if "vectors" in stages:
        v = stages["vectors"]
        if v["status"] == "PASS":
            s = v["summary"]
            det = (
                f"{s['total']} vecs ({s['core_total']} core: +{s['core_positive']}/-{s['core_negative']}, "
                f"deltas {s.get('previous_documented_deltas', '?')}->{s['documented_deltas']}), "
                f"sha={v['sha256'][:12]} det=True"
            )
        else:
            det = v.get("error", "failed")
        print(f"{'1. Vectors':<20} {v['status']:<7} {v['wall_sec']:>6.2f}s  {det}")

    if "python" in stages:
        p = stages["python"]
        if "vectors" in p:
            vp = p["vectors"]
            det = f"{vp['passed']}/{vp['passed'] + vp['failed']} vecs"
            if p.get("pytest"):
                pt = p["pytest"]
                det += f" + {pt['passed']}/{pt['passed'] + pt['failed']} fuzz-pytest"
            det += f" (py {p.get('python_version', '?')}, {(p.get('commit') or '?')[:7]})"
        else:
            det = p.get("error", "failed")
        print(f"{'2. Python core':<20} {p['status']:<7} {p['wall_sec']:>6.2f}s  {det}")

    if "node" in stages:
        n = stages["node"]
        if "vectors" in n:
            vn = n["vectors"]
            det = f"{vn['passed']}/{vn['passed'] + vn['failed']} vecs ({vn['sdk_checks']} sdk+{vn['llhttp_checks']} llhttp)"
            if n.get("interop"):
                ip = n["interop"]
                det += f" + {ip['pass']}/{ip['tests']} interop"
            det += f" ({(n.get('commit') or '?')[:7]})"
        else:
            det = n.get("error", "failed")
        print(f"{'3. Node @valun/x402':<20} {n['status']:<7} {n['wall_sec']:>6.2f}s  {det}")

    if "go" in stages:
        g = stages["go"]
        if "total_pass_lines" in g:
            det = (
                f"{g['top_level_passed']} top / {g['subtests_passed']} sub "
                f"({g['total_pass_lines']} PASS, {g['failed']} fail, -race, {g['runner']})"
            )
        else:
            det = g.get("error", "failed")
        print(f"{'4. Go valun-go':<20} {g['status']:<7} {g['wall_sec']:>6.2f}s  {det}")

    if "edge" in stages:
        e = stages["edge"]
        if "tests" in e:
            det = (
                f"{e['pass']}/{e['tests']} vm.Context "
                f"({e['fail']} fail, {e['skipped']} skip, {(e.get('commit') or '?')[:7]})"
            )
        else:
            det = e.get("error", "failed")
        print(f"{'5. Edge @valun/edge':<20} {e['status']:<7} {e['wall_sec']:>6.2f}s  {det}")

    if "oracle" in stages:
        o = stages["oracle"]
        if "total_cases" in o:
            det = (
                f"P0={o['p0_clusters']}({o['p0_cases']}) | exact={o['exact_matches']}/{o['total_cases']} "
                f"({o['exact_parity_rate_pct']}%) | ar={o['accept_reject_parity_rate_pct']}% | "
                f"clusters={o['distinct_clusters']}"
            )
        else:
            det = o.get("error", "failed")
        print(f"{'6. Diff Oracle 10k':<20} {o['status']:<7} {o['wall_sec']:>6.2f}s  {det}")
        if "total_cases" in o:
            bd = o.get("vs_drop34_baseline") or {}
            fwd = o.get("forwarded_txid_probe") or {}
            adj = o.get("forwarded_adjusted_summary") or {}
            sub = (
                f"   vs Drop-34: exact {bd.get('delta_exact_matches', 0):+d} "
                f"({bd.get('delta_exact_parity_pct', 0):+.2f}pp), "
                f"P0 {bd.get('delta_p0_cases', 0):+d}, "
                f"P1 {bd.get('delta_p1_cases', 0):+d}, "
                f"mw_txid={o['mw_accepted_txid_diffs']}"
            )
            if adj:
                sub += (
                    f" | fwd-txId {fwd.get('matched')}/{fwd.get('total')} "
                    f"-> {adj['exact_matches']}/{o['total_cases']} ({adj['exact_parity_rate_pct']}%)"
                )
            print(f"{'':<36} {sub.strip()}")

    if "hygiene" in stages:
        h = stages["hygiene"]
        det = (
            f"{h['python_files_ast_checked']} py AST stdlib-only "
            f"({len(h['third_party_imports'])} 3p), "
            f"{h['repo_files_scanned']} files ({h['jargon_hits']} jargon hits)"
        )
        print(f"{'7. Hygiene & AST':<20} {h['status']:<7} {h['wall_sec']:>6.2f}s  {det}")

    print(thin)
    print(f"VERDICT: {report['verdict']}  |  TOTAL WALL: {report['total_wall_sec']:.2f}s  |  EXIT: {report['exit_code']}")
    print(sep)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valun 4-language immune CI gate.")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON scorecard report to this path")
    parser.add_argument("--oracle-out-dir", type=Path, default=None, help="Optional scratch dir for diff_oracle output")
    parser.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS, help="Conformance vectors JSON path")
    parser.add_argument("--py-root", type=Path, default=None, help="Sealed valun-core root (default C:\\tmp\\wt-v120-runtime)")
    parser.add_argument("--ts-root", type=Path, default=None, help="Sealed @valun/x402 root (default C:\\Users\\fitzd\\valun-sdk-ts)")
    parser.add_argument("--edge-root", type=Path, default=None, help="Sealed @valun/edge root (default C:\\Users\\fitzd\\valun-edge-runtime)")
    parser.add_argument("--diff-root", type=Path, default=None, help="Differential oracle root (default C:\\Users\\fitzd\\valun-diff-testing)")
    parser.add_argument("--go-bin", type=str, default=None, help="Explicit path to Go binary")
    parser.add_argument("--check-only", action="store_true", help="Verify vectors match regeneration without overwriting")
    parser.add_argument("--skip-oracle", action="store_true", help="Skip 10,000-case differential oracle stage")
    parser.add_argument("--skip-pytest", action="store_true", help="Skip Python fuzz regression pytest suite")
    parser.add_argument("--skip-sdk-interop", action="store_true", help="Skip TS SDK live interop test suite")
    parser.add_argument("--sequential", action="store_true", help="Run stages sequentially instead of in parallel")
    parser.add_argument("--only", type=str, default=None, help=f"Comma-separated subset of: {','.join(ALL_STAGES)}")
    args = parser.parse_args(argv)

    if args.only:
        selected = [s.strip() for s in args.only.split(",") if s.strip()]
        unknown = [s for s in selected if s not in ALL_STAGES]
        if unknown:
            print(f"ERROR: unknown stage(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
    else:
        selected = [s for s in ALL_STAGES if not (args.skip_oracle and s == "oracle")]

    py_root = args.py_root or _detect_default_path(
        "VALUN_PY_ROOT",
        [Path(r"C:\tmp\wt-v120-runtime"), REPO_ROOT / ".tmp-valun-snap", REPO_ROOT.parent / "wt-v120-runtime"],
    )
    ts_root = args.ts_root or _detect_default_path(
        "VALUN_TS_ROOT",
        [Path(r"C:\Users\fitzd\valun-sdk-ts"), REPO_ROOT.parent / "valun-sdk-ts"],
    )
    edge_root = args.edge_root or _detect_default_path(
        "VALUN_EDGE_ROOT",
        [Path(r"C:\Users\fitzd\valun-edge-runtime"), REPO_ROOT.parent / "valun-edge-runtime"],
    )
    diff_root = args.diff_root or _detect_default_path(
        "VALUN_DIFF_ROOT",
        [Path(r"C:\Users\fitzd\valun-diff-testing"), REPO_ROOT.parent / "valun-diff-testing"],
    )
    go_runner = _detect_go_runner(args.go_bin)

    t_all = time.perf_counter()
    results: dict[str, Any] = {}

    # 1. Regenerate / check vectors first so all downstream stages consume the same artifact.
    if "vectors" in selected:
        results["vectors"] = stage_vectors(py_root, args.vectors, args.check_only)
        if results["vectors"]["status"] != "PASS":
            # Stop early if vector file cannot be generated or drifted.
            report = {
                "schema": "valun-immune-gate-report/1",
                "protocol_version": "1.2.1",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "host_os": platform.platform(),
                "verdict": "FAIL",
                "exit_code": 1,
                "total_wall_sec": round(time.perf_counter() - t_all, 3),
                "stages": results,
            }
            _print_scorecard(report)
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return 1

    # 2. Run 4-language suites + 10,000-case differential oracle in parallel (or sequentially).
    parallel_stages = [s for s in ("python", "node", "go", "edge", "oracle") if s in selected]
    tasks = {
        "python": lambda: stage_python(py_root, args.vectors, not args.skip_pytest),
        "node": lambda: stage_node(ts_root, py_root, args.vectors, not args.skip_sdk_interop),
        "go": lambda: stage_go(go_runner),
        "edge": lambda: stage_edge(edge_root),
        "oracle": lambda: stage_oracle(diff_root, py_root, ts_root, args.oracle_out_dir),
    }

    if args.sequential or len(parallel_stages) <= 1:
        for name in parallel_stages:
            results[name] = tasks[name]()
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(parallel_stages)) as pool:
            futs = {pool.submit(tasks[name]): name for name in parallel_stages}
            for fut in concurrent.futures.as_completed(futs):
                name = futs[fut]
                try:
                    results[name] = fut.result()
                except Exception as exc:
                    results[name] = {"status": "FAIL", "wall_sec": 0.0, "error": f"unhandled exception: {exc}"}

    # 3. Hygiene check runs last across the entire repo (and also verifies emitted JSON below).
    if "hygiene" in selected:
        results["hygiene"] = stage_hygiene(REPO_ROOT)

    ordered_stages = {k: results[k] for k in ALL_STAGES if k in results}
    all_pass = all(st.get("status") == "PASS" for st in ordered_stages.values())

    report = {
        "schema": "valun-immune-gate-report/1",
        "protocol_version": "1.2.1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host_os": platform.platform(),
        "inputs": {
            "conformance_repo": str(REPO_ROOT),
            "py_root": str(py_root),
            "ts_root": str(ts_root),
            "edge_root": str(edge_root),
            "diff_root": str(diff_root),
            "vectors": str(args.vectors),
            "parallel": not args.sequential,
        },
        "verdict": "PASS" if all_pass else "FAIL",
        "exit_code": 0 if all_pass else 1,
        "total_wall_sec": round(time.perf_counter() - t_all, 3),
        "stages": ordered_stages,
    }

    if args.json_out:
        serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if not _check_jargon_clean(serialized):
            print("ERROR: emitted JSON report failed 0-jargon gate", file=sys.stderr)
            report["verdict"] = "FAIL"
            report["exit_code"] = 1
        else:
            out_path = args.json_out.resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_out = out_path.with_suffix(out_path.suffix + ".tmp")
            tmp_out.write_bytes(serialized.encode("utf-8"))
            os.replace(tmp_out, out_path)

    _print_scorecard(report)
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
