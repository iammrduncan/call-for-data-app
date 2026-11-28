"""Comprehensive unit & HTTP-server integration tests for the 3-stage sanitizer."""

from __future__ import annotations

import http.server
import io
import json
import sys
import tarfile
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

SAN_DIR = Path(__file__).resolve().parents[1]
if str(SAN_DIR) not in sys.path:
    sys.path.insert(0, str(SAN_DIR))

import sanitize as sanitize_cli  # noqa: E402
from deterministic import passes_luhn, run_deterministic_scrub  # noqa: E402
from pipeline import PipelineConfig, is_safe_archive_path, run_sanitization_pipeline  # noqa: E402


class _MockModelServer:
    """Real local OpenAI-compatible HTTP server simulating Clef Flash & Inkling 2 Mini."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.force_scrub_error_for: set[str] = set()
        self.force_bad_span_for: set[str] = set()
        self._server = self._build_server()
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _build_server(self) -> http.server.ThreadingHTTPServer:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                model = body.get("model", "")
                user_msg = body["messages"][-1]["content"]
                parent.calls.append({"model": model, "user_msg": user_msg})

                if model == "clef-flash":
                    reply = parent._handle_clef_flash(user_msg)
                elif model == "inkling-2-mini":
                    if any(marker in user_msg for marker in parent.force_scrub_error_for):
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(b'{"error": "simulated model failure"}')
                        return
                    reply = parent._handle_inkling_scrub(user_msg)
                else:
                    self.send_response(400)
                    self.end_headers()
                    return

                payload = {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(reply),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def _handle_clef_flash(self, user_msg: str) -> dict[str, Any]:
        if "CUSTOMER_DUMP_MARKER" in user_msg:
            return {
                "decision": "QUARANTINE",
                "confidence": 0.99,
                "categories": ["CUSTOMER_DATA"],
                "rationale": "Contains bulk customer records.",
            }
        if "LOW_CONFIDENCE_FILE" in user_msg:
            # Returns CLEAN but with low confidence (0.55 < 0.85) -> must escalate to Stage 3
            return {
                "decision": "CLEAN",
                "confidence": 0.55,
                "categories": [],
                "rationale": "Uncertain whether project name is proprietary.",
            }
        if (
            "Project Hyperion" in user_msg
            or "Acme Stealth Labs" in user_msg
            or "Jane Doe" in user_msg
            or "UNMATCHABLE_FLAG" in user_msg
            or "TRIGGER_SCRUB_500" in user_msg
        ):
            return {
                "decision": "NEEDS_REDACTION",
                "confidence": 0.94,
                "categories": ["INTERNAL_CONFIDENTIAL", "PII"],
                "rationale": "Detected internal project codename and personal name.",
            }
        return {
            "decision": "CLEAN",
            "confidence": 0.98,
            "categories": [],
            "rationale": "Pure technical code and redacted placeholders.",
        }

    def _handle_inkling_scrub(self, user_msg: str) -> dict[str, Any]:
        if any(marker in user_msg for marker in self.force_bad_span_for):
            return {
                "action": "REDACT",
                "spans": [
                    {
                        "text": "nonexistent_hallucinated_span_xyz",
                        "category": "INTERNAL_CONFIDENTIAL",
                        "reason": "hallucinated",
                    }
                ],
                "summary": "Attempted redaction.",
            }
        if "LOW_CONFIDENCE_FILE" in user_msg:
            return {
                "action": "KEEP_CLEAN",
                "spans": [],
                "summary": "Verified safe open-source benchmark snippet.",
            }

        spans = []
        if "Project Hyperion" in user_msg:
            spans.append(
                {
                    "text": "Project Hyperion",
                    "category": "INTERNAL_CONFIDENTIAL",
                    "reason": "unreleased codename",
                }
            )
        if "Acme Stealth Labs" in user_msg:
            spans.append(
                {
                    "text": "Acme Stealth Labs",
                    "category": "INTERNAL_CONFIDENTIAL",
                    "reason": "private company name",
                }
            )
        if "Jane Doe" in user_msg:
            spans.append(
                {
                    "text": "Jane Doe",
                    "category": "PII",
                    "reason": "personal name",
                }
            )
        return {
            "action": "REDACT",
            "spans": spans,
            "summary": "Redacted private names and internal codenames.",
        }

    def __enter__(self) -> "_MockModelServer":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def _build_tar_gz(path: Path, files: dict[str, bytes], *, add_unsafe: bool = False) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if add_unsafe:
            traversal = tarfile.TarInfo(name="../evil-escape.txt")
            payload = b"pwned"
            traversal.size = len(payload)
            tf.addfile(traversal, io.BytesIO(payload))

            sym = tarfile.TarInfo(name="bad-symlink")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)


class TestSanitizer(unittest.TestCase):
    def test_stage1_deterministic_secrets_pii_luhn_and_benign_code(self) -> None:
        self.assertTrue(passes_luhn("4532015112830366"))
        self.assertFalse(passes_luhn("4532015112830367"))

        sample = (
            "Contact: alice.smith@privatecorp.io.\n"
            "Phone: +1 (415) 555-0199\n"
            "SSN: 123-45-6789\n"
            "Card: 4532-0151-1283-0366\n"
            "RandomNonLuhnSeed: 4532015112830367\n"
            "Host: db-prod.acme.internal and gpu01.tail1234.ts.net.\n"
            "LAN: 10.24.18.9 and 192.168.50.12. (loopback 127.0.0.1 stays)\n"
            "Path: /home/alice/kernels/gemm.cu\n"
            "Key: sk-ant-api03-TestDeterministicSecretKey0123456789ab\n"
        )
        res = run_deterministic_scrub(sample)
        self.assertNotIn("alice.smith@privatecorp.io", res.text)
        self.assertNotIn("415", res.text)
        self.assertNotIn("123-45-6789", res.text)
        self.assertNotIn("4532-0151-1283-0366", res.text)
        self.assertNotIn("db-prod.acme.internal", res.text)
        self.assertNotIn("gpu01.tail1234.ts.net", res.text)
        self.assertNotIn("10.24.18.9", res.text)
        self.assertNotIn("192.168.50.12", res.text)
        self.assertNotIn("/home/alice/", res.text)
        self.assertNotIn("TestDeterministicSecretKey", res.text)

        # Benign values preserved
        self.assertIn("4532015112830367", res.text)
        self.assertIn("127.0.0.1", res.text)
        self.assertIn("/home/user/kernels/gemm.cu", res.text)
        self.assertIn("[REDACTED:EMAIL]", res.text)
        self.assertIn("[REDACTED:PAYMENT_CARD]", res.text)
        self.assertIn("[REDACTED:GOV_ID]", res.text)
        self.assertIn("[REDACTED:PHONE]", res.text)
        self.assertIn("[REDACTED:INTERNAL_HOST]", res.text)
        self.assertIn("[REDACTED:PRIVATE_IP]", res.text)
        self.assertIn("[REDACTED:ANTHROPIC_KEY]", res.text)

    def test_safe_archive_path_validation(self) -> None:
        self.assertTrue(is_safe_archive_path("claude_projects/demo/session.jsonl"))
        self.assertFalse(is_safe_archive_path("/etc/passwd"))
        self.assertFalse(is_safe_archive_path("../escape.txt"))
        self.assertFalse(is_safe_archive_path("a/../../escape.txt"))
        self.assertFalse(is_safe_archive_path("C:\\Windows\\system32"))

    def test_full_three_stage_pipeline_with_clef_flash_and_inkling_2_mini(self) -> None:
        with tempfile.TemporaryDirectory() as td, _MockModelServer() as srv:
            root = Path(td)
            srv.force_scrub_error_for.add("TRIGGER_SCRUB_500")
            srv.force_bad_span_for.add("UNMATCHABLE_FLAG")

            trace_lines = [
                {
                    "role": "user",
                    "content": (
                        "Hi, I'm Jane Doe at Acme Stealth Labs working on Project Hyperion. "
                        "Email me at jane.doe@acmestealth.io from 10.10.0.42."
                    ),
                },
                {
                    "role": "assistant",
                    "content": "Optimizing FP8 Triton matmul kernel with BLOCK_K = 64.",
                },
            ]
            trace_jsonl = ("\n".join(json.dumps(x) for x in trace_lines) + "\n").encode("utf-8")

            in_tar = root / "uploaded-submission.tar.gz"
            _build_tar_gz(
                in_tar,
                {
                    "repo/clean_kernel.cu": b"__global__ void rms_norm(float* x) { x[threadIdx.x] *= 2.0f; }\n",
                    "claude_projects/session.jsonl": trace_jsonl,
                    "repo/low_conf.py": b"# LOW_CONFIDENCE_FILE\nx = 42\n",
                    "repo/customer_dump.csv": b"CUSTOMER_DUMP_MARKER\nid,name,ssn\n1,Bob,111-11-1111\n",
                    "repo/model_err.txt": b"TRIGGER_SCRUB_500 secret note\n",
                    "repo/span_mismatch.txt": b"UNMATCHABLE_FLAG secret note\n",
                },
                add_unsafe=True,
            )

            out_tar = root / "sanitized.tar.gz"
            quarantine_dir = root / "quarantine"
            report_json = root / "report.json"

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                rc = sanitize_cli.main(
                    [
                        "--input",
                        str(in_tar),
                        "--output",
                        str(out_tar),
                        "--quarantine-dir",
                        str(quarantine_dir),
                        "--report-json",
                        str(report_json),
                        "--fast-model",
                        "clef-flash",
                        "--fast-endpoint",
                        srv.base_url,
                        "--scrub-model",
                        "inkling-2-mini",
                        "--scrub-endpoint",
                        srv.base_url,
                        "--verify-after-scrub",
                        "--workers",
                        "2",
                    ]
                )

            self.assertEqual(rc, 0)
            self.assertTrue(out_tar.exists())
            self.assertEqual(out_tar.stat().st_mode & 0o777, 0o600)
            self.assertEqual(report_json.stat().st_mode & 0o777, 0o600)

            report_raw = report_json.read_text(encoding="utf-8")
            report = json.loads(report_raw)
            self.assertTrue(report["model_stages_enabled"])
            self.assertEqual(report["models"]["fast_decision_model"], "clef-flash")
            self.assertEqual(report["models"]["surgical_scrub_model"], "inkling-2-mini")

            # Clean files: clean_kernel.cu, session.jsonl (scrubbed), low_conf.py (kept clean by Stage 3)
            clean_names = {f["archive_path"] for f in report["clean_files"]}
            self.assertEqual(
                clean_names,
                {
                    "repo/clean_kernel.cu",
                    "claude_projects/session.jsonl",
                    "repo/low_conf.py",
                },
            )

            # Quarantined files: customer_dump.csv (Stage 2), model_err.txt (Stage 3 HTTP 500 fail-closed),
            # span_mismatch.txt (Stage 3 span mismatch fail-closed)
            quarantined_names = {f["archive_path"] for f in report["quarantined_files"]}
            self.assertEqual(
                quarantined_names,
                {
                    "repo/customer_dump.csv",
                    "repo/model_err.txt",
                    "repo/span_mismatch.txt",
                },
            )

            # Verify unsafe tar traversal + symlink were skipped cleanly
            skip_reasons = {s["path"]: s["reason"] for s in report["skipped_files"]}
            self.assertEqual(skip_reasons["../evil-escape.txt"], "unsafe_traversal_path_rejected")
            self.assertEqual(skip_reasons["bad-symlink"], "unsafe_non_regular_tar_member")

            # Inspect output archive contents: ONLY clean files + sanitization_manifest.json, zero leaks!
            with tarfile.open(out_tar, "r:gz") as tf:
                members = tf.getnames()
                self.assertIn("sanitization_manifest.json", members)
                self.assertNotIn("repo/customer_dump.csv", members)
                self.assertNotIn("repo/model_err.txt", members)
                self.assertNotIn("repo/span_mismatch.txt", members)
                self.assertNotIn("../evil-escape.txt", members)

                sess_text = tf.extractfile("claude_projects/session.jsonl").read().decode("utf-8")
                # Every JSONL line must still be valid JSON!
                parsed_lines = [json.loads(ln) for ln in sess_text.splitlines() if ln.strip()]
                self.assertEqual(len(parsed_lines), 2)
                user_text = parsed_lines[0]["content"]
                self.assertNotIn("Jane Doe", user_text)
                self.assertNotIn("Acme Stealth Labs", user_text)
                self.assertNotIn("Project Hyperion", user_text)
                self.assertNotIn("jane.doe@acmestealth.io", user_text)
                self.assertNotIn("10.10.0.42", user_text)
                self.assertIn("[REDACTED:MODEL_PII]", user_text)
                self.assertIn("[REDACTED:MODEL_INTERNAL_CONFIDENTIAL]", user_text)
                self.assertIn("[REDACTED:EMAIL]", user_text)
                self.assertIn("[REDACTED:PRIVATE_IP]", user_text)
                # Technical content untouched
                self.assertIn("BLOCK_K = 64", parsed_lines[1]["content"])

            # Clean kernel file skipped Stage 3 (cost/speed efficiency check!)
            stage3_msgs = [c["user_msg"] for c in srv.calls if c["model"] == "inkling-2-mini"]
            self.assertFalse(any("clean_kernel.cu" in m for m in stage3_msgs))
            # Low-confidence CLEAN escalated to Stage 3
            self.assertTrue(any("low_conf.py" in m for m in stage3_msgs))

            # Quarantine manifest written and contains zero raw sensitive values
            q_manifest = (quarantine_dir / "quarantine_manifest.json").read_text(encoding="utf-8")
            for forbidden in ("Jane Doe", "Acme Stealth Labs", "Project Hyperion", "jane.doe@acmestealth.io"):
                self.assertNotIn(forbidden, report_raw)
                self.assertNotIn(forbidden, q_manifest)
                self.assertNotIn(forbidden, stdout_buf.getvalue())

    def test_deterministic_only_mode_and_tar_bomb_defense(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_dir = root / "in"
            in_dir.mkdir()
            (in_dir / "trace.txt").write_text(
                "user@acme.com sk-ant-api03-DetOnlySecret1234567890abcdef\n",
                encoding="utf-8",
            )
            out_dir = root / "out"

            with redirect_stdout(io.StringIO()):
                rc = sanitize_cli.main(
                    [
                        "--input",
                        str(in_dir),
                        "--output",
                        str(out_dir),
                        "--deterministic-only",
                    ]
                )
            self.assertEqual(rc, 0)
            scrubbed = (out_dir / "trace.txt").read_text(encoding="utf-8")
            self.assertIn("[REDACTED:EMAIL]", scrubbed)
            self.assertIn("[REDACTED:ANTHROPIC_KEY]", scrubbed)

            # Tar-bomb defense: archive exceeding tiny max_uncompressed_bytes aborts
            bomb_tar = root / "bomb.tar.gz"
            _build_tar_gz(bomb_tar, {"big.txt": b"A" * 5000})
            with self.assertRaises(ValueError):
                run_sanitization_pipeline(
                    input_path=bomb_tar,
                    output_path=None,
                    quarantine_dir=None,
                    dry_run=True,
                    config=PipelineConfig(
                        deterministic_only=True,
                        max_uncompressed_bytes=1024,
                    ),
                )

    def test_stage1_preserves_json_escapes_floats_and_code_patterns(self) -> None:
        jsonl_records = [
            {
                "type": "code_and_escapes",
                "text": (
                    "import pytest\n@pytest.fixture\n@triton.jit\n"
                    "def fn(A, B, attn_weights, values, x, w):\n"
                    "    a = A@B.float()\n"
                    "    b = attn_weights@values.contiguous()\n"
                    "    c = x@w.dtype\n"
                    "    d = A@B.to(device)\n"
                    "    # remote: git@github.com:org/kernel-repo.git\n"
                    "    # layer: lane_qmm@mtp.att.o\n"
                    "    # diff decorators: +@torch.compile -@app.callback 135-@app.callback 135+@torch.compile\n"
                    "    # toolkit: cuda 10.2.89.1 and version 10.0.12.3\n"
                ),
            },
            {
                "type": "real_pii_after_escapes",
                "text": (
                    "contact\nalice.smith@privatecorp.io and alice+tag@privatecorp.io\n"
                    "host\ngpu01.tail1234.ts.net\n"
                    "tabs\tin=123-45-6789\n"
                    "tax\ntin=123-45-6789\n"
                    "Card: 4532-0151-1283-0366.\n"
                    "SpaceCard: 4532 0151 1283 0366 ok\n"
                    "lan: 10.24.18.9\n"
                ),
            },
            {
                "type": "unicode_escaped_pii",
                "text": "<bob@privatecorp.io> >10.0.0.5",
            },
            {
                "type": "high_precision_floats",
                "median": 45.4025556364076,
                "ratio": 0.4532015112830366,
                "big_float": 4532015112830366.5,
            },
        ]
        raw_lines = [
            json.dumps(jsonl_records[0]),
            json.dumps(jsonl_records[1]),
            json.dumps(jsonl_records[2]).replace("<", "\\u003c").replace(">", "\\u003e"),
            json.dumps(jsonl_records[3]),
        ]
        payload = "\n".join(raw_lines) + "\n"
        res = run_deterministic_scrub(payload)

        # Every JSONL line must parse cleanly!
        parsed = [json.loads(line) for line in res.text.splitlines() if line.strip()]
        self.assertEqual(len(parsed), 4)

        code_text = parsed[0]["text"]
        self.assertIn("\n@pytest.fixture\n@triton.jit\n", code_text)
        self.assertIn("A@B.float()", code_text)
        self.assertIn("attn_weights@values.contiguous()", code_text)
        self.assertIn("x@w.dtype", code_text)
        self.assertIn("A@B.to(device)", code_text)
        self.assertIn("git@github.com:org/kernel-repo.git", code_text)
        self.assertIn("lane_qmm@mtp.att.o", code_text)
        self.assertIn("+@torch.compile -@app.callback 135-@app.callback 135+@torch.compile", code_text)
        self.assertIn("cuda 10.2.89.1", code_text)
        self.assertIn("version 10.0.12.3", code_text)

        pii_text = parsed[1]["text"]
        self.assertIn("contact\n[REDACTED:EMAIL] and [REDACTED:EMAIL]\n", pii_text)
        self.assertIn("host\n[REDACTED:INTERNAL_HOST]\n", pii_text)
        self.assertIn("tabs\tin=123-45-6789\n", pii_text)
        self.assertIn("tax\ntin=[REDACTED:GOV_ID]\n", pii_text)
        self.assertIn("Card: [REDACTED:PAYMENT_CARD].\n", pii_text)
        self.assertIn("SpaceCard: [REDACTED:PAYMENT_CARD] ok\n", pii_text)
        self.assertIn("lan: [REDACTED:PRIVATE_IP]\n", pii_text)

        self.assertEqual(parsed[2]["text"], "<[REDACTED:EMAIL]> >[REDACTED:PRIVATE_IP]")

        # Floats with 13+ fractional digits must NEVER be corrupted by Luhn card matching!
        self.assertAlmostEqual(parsed[3]["median"], 45.4025556364076)
        self.assertAlmostEqual(parsed[3]["ratio"], 0.4532015112830366)
        self.assertAlmostEqual(parsed[3]["big_float"], 4532015112830366.5)

    def test_deterministic_only_validates_jsonl_and_handles_utf8_and_max_file_mb(self) -> None:
        # --max-file-mb flag accepted by sanitizer CLI
        args = sanitize_cli.build_arg_parser().parse_args(
            ["--input", "in.tar.gz", "--dry-run", "--max-file-mb", "32"]
        )
        self.assertEqual(args.max_file_mb, 32)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_tar = root / "edge.tar.gz"
            boundary_jsonl = (
                b'{"pad":"' + (b"a" * 8183) + "…ok".encode("utf-8") + b'"}\n'
            )
            late_binary = (b"a" * 9000) + b"\xff\xfe\n"
            _build_tar_gz(
                in_tar,
                {
                    "traces/boundary.jsonl": boundary_jsonl,
                    "traces/late_binary.txt": late_binary,
                },
            )

            report = run_sanitization_pipeline(
                input_path=in_tar,
                output_path=None,
                quarantine_dir=None,
                dry_run=True,
                config=PipelineConfig(deterministic_only=True),
            )
            clean_paths = {f["archive_path"] for f in report.clean_files}
            self.assertIn("traces/boundary.jsonl", clean_paths)
            skip_reasons = {s["path"]: s["reason"] for s in report.skipped_files}
            self.assertEqual(skip_reasons.get("traces/late_binary.txt"), "binary_content_skipped")

            # Fail-closed JSONL validation must ALSO run in deterministic_only=True mode.
            import pipeline as pipeline_mod
            from deterministic import ScrubResult
            from collections import Counter

            broken_res = ScrubResult(
                text='{"corrupted": \\[REDACTED:BAD]}\n',
                counts=Counter({"BAD": 1}),
                findings=[],
            )
            with mock.patch.object(pipeline_mod, "run_deterministic_scrub", return_value=broken_res):
                q_res = pipeline_mod.sanitize_file_text(
                    archive_path="traces/session.jsonl",
                    text='{"ok": true}\n',
                    config=PipelineConfig(deterministic_only=True),
                )
            self.assertEqual(q_res.status, "quarantined")
            self.assertEqual(q_res.quarantine_stage, "stage1_jsonl_validation")
            self.assertIn("INVALID_JSONL_AFTER_REDACTION", q_res.quarantine_categories)


if __name__ == "__main__":
    unittest.main()
