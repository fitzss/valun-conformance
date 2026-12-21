#!/usr/bin/env python3
"""Unit and live-seal integration tests for `ingest_regression_vector.py`.

Pure Python 3.12+ stdlib (`unittest`). Loads `ingest_regression_vector.py` via
`importlib.util` so AST stdlib-only hygiene stays strictly clean. All writes
go to ephemeral `tempfile.TemporaryDirectory` instances (zero mutation of
canonical vectors or sibling repositories). Zero forbidden jargon literals.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

IMMUNE_DIR = Path(__file__).resolve().parent
REPO_ROOT = IMMUNE_DIR.parent
INGEST_SCRIPT = IMMUNE_DIR / "ingest_regression_vector.py"

SEALED_PY = Path(r"C:\tmp\wt-v120-runtime")
SEALED_TS = Path(r"C:\Users\fitzd\valun-sdk-ts")
SEALED_EDGE = Path(r"C:\Users\fitzd\valun-edge-runtime")
REPRO_MAP = Path(r"C:\Users\fitzd\valun-diff-testing\minimized_reproducers.json")
UNPATCHED_PY_REF = "65301f21f631493df76898a44bc174eafb802288"
UNPATCHED_TS_REF = "9ad77293ef8b0f9ab2febfb7a55ac9b596d61eed"


def _load_ingest():
    spec = importlib.util.spec_from_file_location("valun_ingest_mod", str(INGEST_SCRIPT))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ing = _load_ingest()

# Constructed at runtime from hex so this file contains zero forbidden literals.
_BAD_TOK = bytes.fromhex("6572676f").decode("ascii")
_BAD_WORD = bytes.fromhex("657267").decode("ascii")
_BAD_CHAIN = bytes.fromhex("636861696e63617368").decode("ascii")


def _b64u_deflate(raw: bytes) -> str:
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    data = comp.compress(raw) + comp.flush()
    return "v1z." + base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestSchemaAndJargon(unittest.TestCase):
    def test_01_rejects_unknown_top_level_key(self) -> None:
        with self.assertRaises(ing.IngestError) as ctx:
            ing.validate_vector(
                "jcs_canonicalization",
                {
                    "id": "REG-BAD-KEY-01",
                    "description": "Has unknown key",
                    "expected": "reject",
                    "input_json": '{"a":1.0}',
                    "bogus": 123,
                },
            )
        self.assertEqual(ctx.exception.code, "E_UNKNOWN_KEYS")

    def test_02_rejects_invalid_id_and_suite(self) -> None:
        with self.assertRaises(ing.IngestError) as ctx:
            ing.validate_vector(
                "jcs_canonicalization",
                {"id": "lowercase-bad", "description": "x", "expected": "reject", "input_json": "{}"},
            )
        self.assertEqual(ctx.exception.code, "E_INVALID_ID")

        with self.assertRaises(ing.IngestError) as ctx2:
            ing.normalize_reproducer({"suite": "nope", "id": "REG-X-1", "description": "x", "expected": "reject"})
        self.assertEqual(ctx2.exception.code, "E_INVALID_SUITE")

    def test_03_rejects_wrong_expected_type_and_bad_base64(self) -> None:
        with self.assertRaises(ing.IngestError) as ctx:
            ing.validate_vector(
                "domain_url_redirect",
                {"id": "REG-LOOP-BAD", "kind": "loopback", "description": "x", "expected": "reject", "input": "::1"},
            )
        self.assertEqual(ctx.exception.code, "E_INVALID_SCHEMA")

        with self.assertRaises(ing.IngestError) as ctx2:
            ing.validate_vector(
                "http_strict_headers",
                {"id": "REG-HTTP-BAD", "description": "x", "expected": "reject", "raw_base64": "!!!not-b64!!!"},
            )
        self.assertEqual(ctx2.exception.code, "E_INVALID_SCHEMA")

    def test_04_rejects_jargon_in_fields_and_embedded_payloads(self) -> None:
        # In description
        with self.assertRaises(ing.IngestError) as ctx:
            ing.validate_vector(
                "jcs_canonicalization",
                {"id": "REG-JARG-1", "description": f"Mentions {_BAD_TOK} token", "expected": "reject", "input_json": '{"a":1.0}'},
            )
        self.assertEqual(ctx.exception.code, "E_FORBIDDEN_JARGON")

        # Standalone word boundary token
        with self.assertRaises(ing.IngestError) as ctx2:
            ing.validate_vector(
                "jcs_canonicalization",
                {"id": "REG-JARG-2", "description": f"Uses {_BAD_WORD.upper()} unit", "expected": "reject", "input_json": '{"a":1.0}'},
            )
        self.assertEqual(ctx2.exception.code, "E_FORBIDDEN_JARGON")

        # Expanded Drop-23 token inside compressed v1z. proof fragment
        frag = _b64u_deflate(f'{{"note":"{_BAD_CHAIN}"}}'.encode("utf-8"))
        with self.assertRaises(ing.IngestError) as ctx3:
            ing.validate_vector(
                "proof_fragment_v1z",
                {"id": "REG-JARG-3", "description": "Hidden in deflate", "expected": "reject", "input": frag},
            )
        self.assertEqual(ctx3.exception.code, "E_FORBIDDEN_JARGON")

        # Inside base64 header_b64
        hdr = base64.b64encode(f'{{"net":"{_BAD_TOK}:v1"}}'.encode("utf-8")).decode("ascii")
        with self.assertRaises(ing.IngestError) as ctx4:
            ing.validate_vector(
                "x402_v2_wire",
                {"id": "REG-JARG-4", "kind": "payment_required", "description": "Hidden in b64", "expected": "reject", "header_b64": hdr},
            )
        self.assertEqual(ctx4.exception.code, "E_FORBIDDEN_JARGON")

    def test_05_canonical_sorting_and_duplicate_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            v_z = {"suite": "jcs_canonicalization", "id": "REG-ZZZ-1", "description": "z", "expected": "reject", "input_json": '{"z":1.0}'}
            v_a = {"suite": "jcs_canonicalization", "id": "REG-AAA-1", "description": "a", "expected": "reject", "input_json": '{"a":1.0}'}

            ing.ingest_vector(v_z, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True)
            res_a = ing.ingest_vector(v_a, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True)
            doc = json.loads(staged.read_text(encoding="utf-8"))
            ids = [v["id"] for v in doc["suites"]["jcs_canonicalization"]]
            self.assertEqual(ids, ["REG-AAA-1", "REG-ZZZ-1"])
            self.assertEqual(doc["summary"]["total"], 2)
            self.assertTrue(staged.read_text(encoding="utf-8").endswith("\n"))

            # Idempotent re-ingest succeeds with identical hash
            res_idem = ing.ingest_vector(
                v_a, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True, idempotent=True
            )
            self.assertTrue(res_idem["idempotent_noop"])
            self.assertEqual(res_idem["staged_sha256"], res_a["staged_sha256"])

            # Non-idempotent duplicate fails
            with self.assertRaises(ing.IngestError) as ctx:
                ing.ingest_vector(v_a, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True)
            self.assertEqual(ctx.exception.code, "E_DUPLICATE_ID")

            # Conflicting duplicate fails even with idempotent=True
            v_a_mod = {**v_a, "description": "modified description"}
            with self.assertRaises(ing.IngestError) as ctx2:
                ing.ingest_vector(
                    v_a_mod, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True, idempotent=True
                )
            self.assertEqual(ctx2.exception.code, "E_DUPLICATE_ID")

            # Collision with canonical vector suite ID JCS-P01 fails
            v_col = {**v_a, "id": "JCS-P01"}
            with self.assertRaises(ing.IngestError) as ctx3:
                ing.ingest_vector(v_col, staged_path=staged, sealed_py_dir=SEALED_PY, sealed_ts_dir=SEALED_TS, allow_no_unpatched=True)
            self.assertEqual(ctx3.exception.code, "E_DUPLICATE_ID")


class TestLiveSealReproduction(unittest.TestCase):
    def test_06_amt02_cli_from_repro_map(self) -> None:
        pre_sha = _sha256_file(REPRO_MAP)
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            out_json = Path(tmp) / "res.json"
            cmd = [
                sys.executable,
                "-B",
                str(INGEST_SCRIPT),
                str(REPRO_MAP),
                "--cluster-key",
                "AMT-02-trailing-newline-regex-dollar",
                "--id",
                "REG-AMT-02-NEWLINE",
                "--staged",
                str(staged),
                "--unpatched-py-ref",
                UNPATCHED_PY_REF,
                "--json-out",
                str(out_json),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            res = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(res["id"], "REG-AMT-02-NEWLINE")
            self.assertEqual(res["suite"], "x402_v2_wire")
            self.assertIn(f"python@{UNPATCHED_PY_REF[:7]}", res["reproduced_by"])
            self.assertTrue(res["sealed"]["python"]["passed"])
            self.assertTrue(res["sealed"]["node"]["passed"])
            self.assertTrue(staged.is_file())
        self.assertEqual(_sha256_file(REPRO_MAP), pre_sha)

    def test_07_url02_and_proof02_reproduce_py_65301f2_and_pass_4_langs(self) -> None:
        repros = json.loads(REPRO_MAP.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            # URL-02 backslash
            r_url = ing.ingest_vector(
                repros["URL-02-backslash-accepted-in-py"],
                staged_path=staged,
                override_id="REG-URL-02-BSLASH",
                sealed_py_dir=SEALED_PY,
                sealed_ts_dir=SEALED_TS,
                unpatched_py_ref=(SEALED_PY, UNPATCHED_PY_REF),
            )
            self.assertTrue(r_url["reproduced_by"])
            self.assertTrue(r_url["wrote"])

            # PROOF-02 NaN inside v1z. verified across ALL 4 implementations (Py, TS, Go, Edge)
            r_prf = ing.ingest_vector(
                repros["PROOF-02-py-accepts-nan-infinity-in-proof"],
                staged_path=staged,
                override_id="REG-PROOF-02-NAN",
                sealed_py_dir=SEALED_PY,
                sealed_ts_dir=SEALED_TS,
                sealed_edge_dir=SEALED_EDGE,
                verify_go=True,
                verify_edge=True,
                unpatched_py_ref=(SEALED_PY, UNPATCHED_PY_REF),
            )
            self.assertTrue(r_prf["reproduced_by"])
            self.assertTrue(r_prf["sealed"]["python"]["passed"])
            self.assertTrue(r_prf["sealed"]["node"]["passed"])
            self.assertTrue(r_prf["sealed"]["go"]["passed"])
            self.assertTrue(r_prf["sealed"]["edge"]["passed"])
            self.assertFalse(r_prf["sealed"]["edge"].get("skipped", False))

    def test_08_host01_and_json02_reproduce_ts_9ad7729(self) -> None:
        repros = json.loads(REPRO_MAP.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            r_host = ing.ingest_vector(
                repros["HOST-01-ts-ipv4-mapped-prefix-bug"],
                staged_path=staged,
                override_id="REG-HOST-01-7F0",
                sealed_py_dir=SEALED_PY,
                sealed_ts_dir=SEALED_TS,
                unpatched_ts_ref=(SEALED_TS, UNPATCHED_TS_REF),
            )
            self.assertIn(f"node@{UNPATCHED_TS_REF[:7]}", r_host["reproduced_by"])

            r_json = ing.ingest_vector(
                repros["JSON-02-ts-accepts-lone-utf16-surrogates"],
                staged_path=staged,
                override_id="REG-JSON-02-SURR",
                sealed_py_dir=SEALED_PY,
                sealed_ts_dir=SEALED_TS,
                unpatched_ts_ref=(SEALED_TS, UNPATCHED_TS_REF),
            )
            self.assertIn(f"node@{UNPATCHED_TS_REF[:7]}", r_json["reproduced_by"])

    def test_09_rejects_non_reproducing_and_still_broken_vectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            # Missing unpatched target when not opted out
            with self.assertRaises(ing.IngestError) as ctx0:
                ing.ingest_vector(
                    {"suite": "jcs_canonicalization", "id": "REG-NO-UNP", "description": "x", "expected": "reject", "input_json": '{"a":1.0}'},
                    staged_path=staged,
                    sealed_py_dir=SEALED_PY,
                    sealed_ts_dir=SEALED_TS,
                )
            self.assertEqual(ctx0.exception.code, "E_NO_UNPATCHED_CHECK")
            self.assertFalse(staged.exists())

            # Already rejected by unpatched Python 65301f2 -> NOT reproduced
            with self.assertRaises(ing.IngestError) as ctx1:
                ing.ingest_vector(
                    {"suite": "x402_v2_wire", "kind": "amount", "id": "REG-NOT-REPRO", "description": "x", "expected": "reject", "input": "0"},
                    staged_path=staged,
                    sealed_py_dir=SEALED_PY,
                    sealed_ts_dir=SEALED_TS,
                    unpatched_py_ref=(SEALED_PY, UNPATCHED_PY_REF),
                )
            self.assertEqual(ctx1.exception.code, "E_NOT_REPRODUCED")
            self.assertFalse(staged.exists())

            # Valid URL marked as reject -> fails sealed runtime
            with self.assertRaises(ing.IngestError) as ctx2:
                ing.ingest_vector(
                    {"suite": "domain_url_redirect", "kind": "url", "id": "REG-BROKEN", "description": "x", "expected": "reject", "input": "https://example.com/ok"},
                    staged_path=staged,
                    sealed_py_dir=SEALED_PY,
                    sealed_ts_dir=SEALED_TS,
                    unpatched_cmd=f'"{sys.executable}" -c "raise SystemExit(1)"',
                )
            self.assertEqual(ctx2.exception.code, "E_SEALED_FAILED")
            self.assertFalse(staged.exists())

    def test_10_dry_run_and_unpatched_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged.json"
            res = ing.ingest_vector(
                {"suite": "jcs_canonicalization", "id": "REG-DRY-RUN-1", "description": "Float literal", "expected": "reject", "input_json": '{"a":1.0}'},
                staged_path=staged,
                sealed_py_dir=SEALED_PY,
                sealed_ts_dir=SEALED_TS,
                unpatched_cmd=f'"{sys.executable}" -c "raise SystemExit(1)"',
                dry_run=True,
            )
            self.assertTrue(res["dry_run"])
            self.assertFalse(res["wrote"])
            self.assertEqual(res["reproduced_by"], ["cmd"])
            self.assertFalse(staged.exists())


if __name__ == "__main__":
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
