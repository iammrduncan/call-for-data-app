"""Comprehensive test suite for Call for Data local secret-scrubber CLI."""

from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

CLI_DIR = Path(__file__).resolve().parents[1]
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

import cfd_pack  # noqa: E402
from scrubber import is_probably_binary, scrub_text  # noqa: E402


def _make_synthetic_secrets() -> dict[str, str]:
    """Construct realistic synthetic secrets dynamically for leak verification."""
    return {
        "anthropic": "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-",
        "openai": "sk-proj-" + "ZxCvBnMaSdFgHjKlQwErTyUiOp1234567890",
        "github": "ghp_" + "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R",
        "aws_id": "AKIA" + "IOSFODNN7EXAMPLE",
        "aws_secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "gcp": "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
        "hf": "hf_" + "kLmNoPqRsTuVwXyZ0123456789AbCdEfGh",
        "cloudflare": "cfut_" + "9z8Y7x6W5v4U3t2S1r0Q9p8O7n6M5l4K",
        "jwt": (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Iktlcm5lbERldiJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ),
        "db_pass": "SuperS3cr3tPostgresPass!",
        "bearer": "BearerSecretTok_9876543210abcdef",
        "env_custom": "my_internal_custom_secret_value_99",
        "high_entropy": "q9Z#mK7pL2vX8nR4wT6yB1cF5hJ3dG0sA9eQ2uI".replace("#", "V"),
        "pem_body": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestsecretkeydata",
    }


class TestScrubberAndPackager(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.secrets = _make_synthetic_secrets()

        # Build realistic ~/.claude/projects-style fixture tree
        self.claude_dir = self.root / "fake_home" / ".claude" / "projects"
        proj_dir = self.claude_dir / "-home-alice-work-triton-kernels"
        proj_dir.mkdir(parents=True)

        pem_block = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            f"{self.secrets['pem_body']}\n"
            "-----END RSA PRIVATE KEY-----"
        )

        # Realistic Claude Code session JSONL with tool outputs, headers, and escaped PEM key
        trace_records = [
            {
                "type": "user",
                "sessionId": "sess-001",
                "cwd": "/home/alice/work/triton-kernels",
                "message": {
                    "role": "user",
                    "content": "Optimize the FP8 GEMM Triton kernel and benchmark against cuBLAS.",
                },
            },
            {
                "type": "assistant",
                "sessionId": "sess-001",
                "message": {
                    "role": "assistant",
                    "content": (
                        "Running profiler. Git commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904 "
                        "looks clean; checking environment variables next."
                    ),
                },
            },
            {
                "type": "tool_result",
                "sessionId": "sess-001",
                "content": (
                    f"ANTHROPIC_API_KEY={self.secrets['anthropic']}\n"
                    f"OPENAI_API_KEY=\"{self.secrets['openai']}\"\n"
                    f"Authorization: Bearer {self.secrets['bearer']}\n"
                    f"curl -H 'x-api-key: {self.secrets['cloudflare']}' https://api.example.com\n"
                    f"DATABASE_URL=postgres://admin:{self.secrets['db_pass']}@db.internal:5432/train\n"
                    f"AWS_ACCESS_KEY_ID={self.secrets['aws_id']}\n"
                    f"AWS_SECRET_ACCESS_KEY={self.secrets['aws_secret']}\n"
                    f"HF_TOKEN={self.secrets['hf']}\n"
                    f"JWT={self.secrets['jwt']}\n"
                    f"{pem_block}\n"
                    f"OPAQUE_VAL=\"{self.secrets['high_entropy']}\""
                ),
            },
        ]

        self.trace_file = proj_dir / "session-fp8-gemm.jsonl"
        self.trace_original = (
            "\n".join(json.dumps(rec) for rec in trace_records) + "\n"
        )
        self.trace_file.write_text(self.trace_original, encoding="utf-8")

        # Build realistic included kernel repo with .env, code, binary artifact, and SSH key
        self.repo_dir = self.root / "triton-kernels"
        self.repo_dir.mkdir(parents=True)

        (self.repo_dir / "fp8_gemm.py").write_text(
            "import triton\n"
            "# Benign code should stay intact\n"
            "BLOCK_M = 128\n"
            f"GITHUB_TOKEN = '{self.secrets['github']}'\n"
            f"GCP_KEY = '{self.secrets['gcp']}'\n",
            encoding="utf-8",
        )

        self.env_file = self.repo_dir / ".env"
        self.env_original = (
            "# Local secrets\n"
            f"CUSTOM_INTERNAL_FLAG={self.secrets['env_custom']}\n"
            f"CLOUDFLARE_API_TOKEN={self.secrets['cloudflare']}\n"
            f"R2_SECRET_ACCESS_KEY=\"{self.secrets['aws_secret']}\"\n"
        )
        self.env_file.write_text(self.env_original, encoding="utf-8")

        (self.repo_dir / ".env.local").write_text(
            f"DATABASE_PASSWORD={self.secrets['db_pass']}\n",
            encoding="utf-8",
        )

        # .env.example with placeholders should stay readable
        (self.repo_dir / ".env.example").write_text(
            "ANTHROPIC_API_KEY=REPLACE_WITH_KEY\n"
            "R2_BUCKET_NAME=call-for-data-raw\n",
            encoding="utf-8",
        )

        # Dangerous secret files that must be skipped completely
        (self.repo_dir / "id_ed25519").write_text(pem_block, encoding="utf-8")
        (self.repo_dir / ".dev.vars").write_text(
            f"ADMIN_API_TOKEN={self.secrets['high_entropy']}\n", encoding="utf-8"
        )

        # Binary weight file and node_modules dir that must be skipped by default
        (self.repo_dir / "weights.safetensors").write_bytes(b"\x00\x01\x02binaryweights")
        nm_dir = self.repo_dir / "node_modules" / "pkg"
        nm_dir.mkdir(parents=True)
        (nm_dir / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dry_run_reports_redactions_without_writing_archive_or_leaking_secrets(self) -> None:
        report_json = self.root / "dry-run-report.json"
        out_archive = self.root / "should-not-exist.tar.gz"
        stdout_buf = io.StringIO()

        with redirect_stdout(stdout_buf):
            rc = cfd_pack.main(
                [
                    "--claude-dir",
                    str(self.claude_dir),
                    "--include",
                    str(self.repo_dir),
                    "--dry-run",
                    "--output",
                    str(out_archive),
                    "--report-json",
                    str(report_json),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertFalse(out_archive.exists())
        self.assertTrue(report_json.exists())

        stdout_text = stdout_buf.getvalue()
        report_raw = report_json.read_text(encoding="utf-8")
        report_data = json.loads(report_raw)

        self.assertTrue(report_data["dry_run"])
        self.assertGreater(report_data["summary"]["total_redactions"], 10)
        self.assertIn("ANTHROPIC_KEY", report_data["summary"]["redactions_by_rule"])
        self.assertIn("ENV_SECRET", report_data["summary"]["redactions_by_rule"])

        # Neither stdout nor report JSON may ever contain a raw secret value!
        for name, secret in self.secrets.items():
            self.assertNotIn(secret, stdout_text, f"Raw secret {name} leaked to stdout")
            self.assertNotIn(secret, report_raw, f"Raw secret {name} leaked to report JSON")

    def test_archive_creation_zero_secret_leaks_and_valid_jsonl(self) -> None:
        out_archive = self.root / "submission.tar.gz"
        stdout_buf = io.StringIO()

        with redirect_stdout(stdout_buf):
            rc = cfd_pack.main(
                [
                    "--claude-dir",
                    str(self.claude_dir),
                    "--include",
                    str(self.repo_dir),
                    "--anonymize-home",
                    "--output",
                    str(out_archive),
                ]
            )

        self.assertEqual(rc, 0)
        self.assertTrue(out_archive.exists())
        # Archive must be owner-readable/writable only (0o600) on POSIX systems
        self.assertEqual(out_archive.stat().st_mode & 0o777, 0o600)

        # Original files on disk must NEVER be mutated!
        self.assertEqual(self.trace_file.read_text(encoding="utf-8"), self.trace_original)
        self.assertEqual(self.env_file.read_text(encoding="utf-8"), self.env_original)

        with tarfile.open(out_archive, "r:gz") as tf:
            names = tf.getnames()
            self.assertIn("manifest.json", names)

            # Dangerous files, binaries, and node_modules must be absent.
            self.assertFalse(any(n.endswith("id_ed25519") for n in names))
            self.assertFalse(any(n.endswith(".dev.vars") for n in names))
            self.assertFalse(any(n.endswith("weights.safetensors") for n in names))
            self.assertFalse(any("node_modules" in n for n in names))

            # Inspect EVERY single member in the archive for zero leaks.
            found_jsonl = False
            found_env = False
            found_py = False

            for member in tf.getmembers():
                fobj = tf.extractfile(member)
                self.assertIsNotNone(fobj)
                content = fobj.read().decode("utf-8")

                for name, secret in self.secrets.items():
                    self.assertNotIn(
                        secret,
                        content,
                        f"Secret '{name}' leaked in archive member {member.name}",
                    )

                if member.name.endswith("session-fp8-gemm.jsonl"):
                    found_jsonl = True
                    lines = [ln for ln in content.splitlines() if ln.strip()]
                    self.assertEqual(len(lines), 3)
                    parsed_lines = [json.loads(ln) for ln in lines]
                    # Home path anonymized
                    self.assertEqual(
                        parsed_lines[0]["cwd"], "/home/user/work/triton-kernels"
                    )
                    # Normal 40-char git commit SHA preserved (no false positive!)
                    self.assertIn(
                        "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                        parsed_lines[1]["message"]["content"],
                    )
                    # Redaction markers present in tool result (and no stray trailing `-`)
                    tool_text = parsed_lines[2]["content"]
                    self.assertIn("ANTHROPIC_API_KEY=[REDACTED:ANTHROPIC_KEY]\n", tool_text)
                    self.assertIn("[REDACTED:OPENAI_KEY]", tool_text)
                    self.assertIn("Authorization: Bearer [REDACTED:AUTH_HEADER]", tool_text)
                    self.assertIn("[REDACTED:PRIVATE_KEY]", tool_text)
                    self.assertIn("[REDACTED:URL_CREDENTIAL]", tool_text)
                    self.assertIn("[REDACTED:JWT_TOKEN]", tool_text)

                if member.name.endswith("/.env"):
                    found_env = True
                    self.assertIn("CUSTOM_INTERNAL_FLAG=[REDACTED:ENV_SECRET]", content)
                    self.assertIn("CLOUDFLARE_API_TOKEN=[REDACTED:ENV_SECRET]", content)

                if member.name.endswith("fp8_gemm.py"):
                    found_py = True
                    self.assertIn("BLOCK_M = 128", content)
                    self.assertIn("[REDACTED:GITHUB_TOKEN]", content)
                    self.assertIn("[REDACTED:GCP_API_KEY]", content)

            self.assertTrue(found_jsonl)
            self.assertTrue(found_env)
            self.assertTrue(found_py)

    def test_exclude_env_flag_drops_env_files_completely(self) -> None:
        out_archive = self.root / "no-env.tar.gz"
        with redirect_stdout(io.StringIO()):
            rc = cfd_pack.main(
                [
                    "--no-default-claude",
                    "--include",
                    str(self.repo_dir),
                    "--exclude-env",
                    "--output",
                    str(out_archive),
                ]
            )
        self.assertEqual(rc, 0)
        with tarfile.open(out_archive, "r:gz") as tf:
            names = tf.getnames()
            self.assertFalse(any(n.endswith("/.env") for n in names))
            self.assertFalse(any(n.endswith("/.env.local") for n in names))
            # .env.example is NOT a secret .env file so it remains included.
            self.assertTrue(any(n.endswith("/.env.example") for n in names))

    def test_benign_kernel_code_has_zero_false_positives(self) -> None:
        cuda_code = """
        // FlashAttention-style kernel snippet
        __global__ void fused_rms_norm_kernel(
            const float* __restrict__ input_tensor,
            const float* __restrict__ weight_gamma,
            float* __restrict__ output_tensor,
            int hidden_dimension_size
        ) {
            // commit 8f9a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a
            // request_id = 550e8400-e29b-41d4-a716-446655440000
            int tid = blockIdx.x * blockDim.x + threadIdx.x;
            if (tid < hidden_dimension_size) {
                output_tensor[tid] = input_tensor[tid] * weight_gamma[tid];
            }
        }
        """
        res = scrub_text(cuda_code)
        self.assertEqual(res.total_redactions, 0)
        self.assertEqual(res.text, cuda_code)

    def test_anonymize_home_handles_linux_macos_and_windows_paths(self) -> None:
        sample = (
            '{"linux": "/home/alice/proj", '
            '"mac": "/Users/bob/proj", '
            '"win_json": "C:\\\\Users\\\\charlie\\\\proj"}\n'
            r"C:\Users\charlie\proj"
        )
        res = scrub_text(sample, anonymize_home=True)
        self.assertIn("/home/user/proj", res.text)
        self.assertIn("/Users/user/proj", res.text)
        self.assertIn(r"C:\\Users\\user\\proj", res.text)
        self.assertIn(r"C:\Users\user\proj", res.text)
        self.assertNotIn("alice", res.text)
        self.assertNotIn("bob", res.text)
        self.assertNotIn("charlie", res.text)
        # First line must remain valid JSON.
        parsed = json.loads(res.text.splitlines()[0])
        self.assertEqual(parsed["win_json"], r"C:\Users\user\proj")

    def test_additional_provider_tokens_and_cli_flags_are_redacted(self) -> None:
        extras = {
            "gh_pat": "github_pat_" + "11ABCDEFG0123456789_abcdef0123456789ABCDEF",
            "gcp_oauth": "ya29." + "a0AfH6SMBxYz0123456789_-abcdef",
            "stripe": "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv",
            "slack": "xoxb-" + "1234567890-123456789012-AbCdEfGhIjKlMnOp",
            "npm": "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "groq": "gsk_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "xai": "xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "replicate": "r8_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "cli_tok": "mySuperSecretCliToken98765",
        }
        text = (
            f"GH={extras['gh_pat']}\n"
            f"OAUTH={extras['gcp_oauth']}\n"
            f"STRIPE={extras['stripe']}\n"
            f"SLACK={extras['slack']}\n"
            f"NPM={extras['npm']}\n"
            f"GROQ={extras['groq']}\n"
            f"XAI={extras['xai']}\n"
            f"REP={extras['replicate']}\n"
            f"mytool --api-key {extras['cli_tok']} --verbose\n"
        )
        res = scrub_text(text)
        for name, secret in extras.items():
            self.assertNotIn(secret, res.text, f"Extra secret {name} leaked")
        self.assertIn("--verbose", res.text)

    def test_missing_explicit_claude_dir_and_max_size_guard(self) -> None:
        rc = cfd_pack.main(
            [
                "--claude-dir",
                str(self.root / "does-not-exist"),
                "--include",
                str(self.repo_dir),
                "--dry-run",
            ]
        )
        self.assertEqual(rc, 2)

        # Tiny max-size-gb triggers archive size cap failure cleanly without leaving output file
        tiny_out = self.root / "too-big.tar.gz"
        rc_cap = cfd_pack.main(
            [
                "--no-default-claude",
                "--include",
                str(self.repo_dir),
                "--max-size-gb",
                "0.00000001",
                "--output",
                str(tiny_out),
            ]
        )
        self.assertEqual(rc_cap, 1)
        self.assertFalse(tiny_out.exists())

    def test_positional_folder_paths_and_no_implicit_home_scan(self) -> None:
        # Running with zero paths must exit 2 instead of silently scanning ~/.claude/projects.
        self.assertEqual(cfd_pack.main(["--dry-run"]), 2)

        # Positional folder path works directly (agent-agnostic staging folder workflow).
        out_archive = self.root / "positional.tar.gz"
        with redirect_stdout(io.StringIO()):
            rc = cfd_pack.main(
                [
                    str(self.repo_dir),
                    "--output",
                    str(out_archive),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(out_archive.exists())
        with tarfile.open(out_archive, "r:gz") as tf:
            names = tf.getnames()
            self.assertTrue(any(n.endswith("fp8_gemm.py") for n in names))
            # Never implicitly included claude_projects
            self.assertFalse(any(n.startswith("claude_projects/") for n in names))

        # --list-agent-dirs exits 0 cleanly without creating any archive
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_list = cfd_pack.main(["--list-agent-dirs"])
        self.assertEqual(rc_list, 0)
        self.assertIn("Detected local coding-agent trace directories", buf.getvalue())

    def test_list_agent_dirs_detects_cursor_and_aider_locations(self) -> None:
        fake_home = self.root / "agent_home"
        cursor_ws = fake_home / ".config" / "Cursor" / "User" / "workspaceStorage"
        cursor_ws.mkdir(parents=True)
        (fake_home / ".codex" / "sessions").mkdir(parents=True)
        (fake_home / ".aider.chat.history.md").write_text("# aider global\n", encoding="utf-8")

        repo_with_aider = fake_home / "github" / "triton-ops"
        repo_with_aider.mkdir(parents=True)
        (repo_with_aider / ".aider.chat.history.md").write_text("# aider repo\n", encoding="utf-8")

        buf = io.StringIO()
        rc = cfd_pack.list_detected_agent_dirs(
            buf,
            home=fake_home,
            search_roots=[fake_home / "github"],
        )
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Cursor workspace storage (Linux)", out)
        self.assertIn("Codex CLI sessions", out)
        self.assertIn("Aider global chat history", out)
        self.assertIn("Aider repo chat history", out)
        self.assertIn(str(repo_with_aider / ".aider.chat.history.md"), out)

    def test_json_escape_boundaries_never_corrupt_jsonl(self) -> None:
        npm_tok = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        rep_tok = "r8_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        ant_tok = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-"
        high_ent = "q9ZVmK7pL2vX8nR4wT6yB1cF5hJ3dG0sA9eQ2uI"

        records = [
            {
                "case": "escape_plus_suffix_not_eaten",
                "text": (
                    "line1\npm_aaaaaaaaaaaaaaaaaaaaaaaaaa\n"
                    "line2\r8_aaaaaaaaaaaaaaaaaaaaaaaaaa\n"
                    "line3\npm_AbCdEfGhIjKlMnOpQrStUvWxYz012345\n"
                    "sym\n_Z13mul_mat_q4_K_f32_warp32_vec4_abc12345\n"
                ),
            },
            {
                "case": "unicode_escape_and_real_tokens",
                "text": (
                    f"header\n{npm_tok}\n{rep_tok}\n{high_ent}\n"
                    f"ellipsis\u2026_attn_ext_vec_k4q8_f32_x9y8z7w6v5\n"
                    "pua\ue20284739201abcdefABCDEF9876543210xy\n"
                ),
            },
            {
                "case": "unicode_escaped_angle_brackets",
                "text": f"<{ant_tok}>",
            },
        ]
        # Force explicit \u003c / \u2026 / \ue202 JSON escapes as seen in real agent traces.
        raw_lines = [
            json.dumps(records[0], ensure_ascii=True),
            json.dumps(records[1], ensure_ascii=True),
            json.dumps(records[2], ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e"),
        ]
        payload = "\n".join(raw_lines) + "\n"
        res = scrub_text(payload)

        # Every line MUST remain valid JSON (no `\[REDACTED:...]` invalid escapes!)
        parsed = [json.loads(line) for line in res.text.splitlines() if line.strip()]
        self.assertEqual(len(parsed), 3)
        self.assertIn("\npm_aaaaaaaaaaaaaaaaaaaaaaaaaa\n", parsed[0]["text"])
        self.assertIn("\r8_aaaaaaaaaaaaaaaaaaaaaaaaaa\n", parsed[0]["text"])
        self.assertIn("line3\n[REDACTED:HIGH_ENTROPY_SECRET]\n", parsed[0]["text"])
        self.assertIn("_Z13mul_mat_q4_K_f32_warp32_vec4_abc12345", parsed[0]["text"])
        self.assertNotIn(npm_tok, res.text)
        self.assertNotIn(rep_tok, res.text)
        self.assertNotIn(high_ent, res.text)
        self.assertNotIn(ant_tok, res.text)
        self.assertIn("[REDACTED:NPM_TOKEN]", parsed[1]["text"])
        self.assertIn("[REDACTED:REPLICATE_TOKEN]", parsed[1]["text"])
        self.assertIn("[REDACTED:HIGH_ENTROPY_SECRET]", parsed[1]["text"])
        self.assertIn("\u2026_attn_ext_vec_k4q8_f32_x9y8z7w6v5", parsed[1]["text"])
        self.assertEqual(parsed[2]["text"], "<[REDACTED:ANTHROPIC_KEY]>")

    def test_pem_rules_never_swallow_across_json_fields_or_lines(self) -> None:
        cross_field = json.dumps(
            {
                "a": "snippet -----BEGIN RSA PRIVATE KEY-----",
                "b": "footer -----END RSA PRIVATE KEY-----",
            }
        )
        cross_line = (
            json.dumps({"line": 1, "msg": "start -----BEGIN EC PRIVATE KEY-----"})
            + "\n"
            + json.dumps({"line": 2, "msg": "end -----END EC PRIVATE KEY-----"})
            + "\n"
        )
        same_string = json.dumps(
            {
                "key": (
                    "-----BEGIN RSA PRIVATE KEY-----\n"
                    f"{self.secrets['pem_body']}\n"
                    "-----END RSA PRIVATE KEY-----"
                )
            }
        )
        literal_pem = (
            "before\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"{self.secrets['pem_body']}\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
            "after\n"
        )

        # Cross-field & cross-line JSONL must stay valid JSON and untouched.
        res_field = scrub_text(cross_field)
        self.assertEqual(json.loads(res_field.text), json.loads(cross_field))
        self.assertEqual(res_field.counts["PRIVATE_KEY"], 0)

        res_line = scrub_text(cross_line)
        parsed_lines = [json.loads(ln) for ln in res_line.text.splitlines() if ln.strip()]
        self.assertEqual(len(parsed_lines), 2)
        self.assertEqual(res_line.counts["PRIVATE_KEY"], 0)

        # Real single-string JSON-escaped PEM & literal PEM are still redacted.
        res_same = scrub_text(same_string)
        self.assertEqual(json.loads(res_same.text)["key"], "[REDACTED:PRIVATE_KEY]")
        self.assertNotIn(self.secrets["pem_body"], res_same.text)

        res_lit = scrub_text(literal_pem)
        self.assertEqual(res_lit.text, "before\n[REDACTED:PRIVATE_KEY]\nafter\n")

        # Double-escaped JSON-in-JSONL PEM (e.g. `cat service-account.json` captured in a JSONL trace)
        nested_sa = json.dumps(
            {
                "type": "service_account",
                "private_key": (
                    "-----BEGIN PRIVATE KEY-----\n"
                    f"{self.secrets['pem_body']}\n"
                    "-----END PRIVATE KEY-----\n"
                ),
            }
        )
        double_escaped_jsonl = json.dumps({"tool_output": nested_sa})
        res_double = scrub_text(double_escaped_jsonl)
        self.assertNotIn(self.secrets["pem_body"], res_double.text)
        outer = json.loads(res_double.text)
        inner = json.loads(outer["tool_output"])
        self.assertEqual(inner["private_key"], "[REDACTED:PRIVATE_KEY]\n")

        # Double-escaped cross-field nested JSON must still NOT swallow across fields.
        nested_cross = json.dumps(
            {
                "tool_output": json.dumps(
                    {
                        "a": "-----BEGIN RSA PRIVATE KEY-----",
                        "b": "-----END RSA PRIVATE KEY-----",
                    }
                )
            }
        )
        res_nested_cross = scrub_text(nested_cross)
        self.assertEqual(res_nested_cross.counts["PRIVATE_KEY"], 0)
        self.assertEqual(
            json.loads(json.loads(res_nested_cross.text)["tool_output"]),
            {"a": "-----BEGIN RSA PRIVATE KEY-----", "b": "-----END RSA PRIVATE KEY-----"},
        )

    def test_home_path_boundaries_preserve_relative_paths_and_urls(self) -> None:
        raw_doc = (
            "repo: src/components/home/Hero.astro\n"
            "url: https://example.com/home/about\n"
            "cmd: cd /home/alice; ls | cat /home/bob/out\n"
            "uri: file:///home/alice/x\n"
            "sentence: Located in /home/alice.\n"
            "ellipsis_raw: /home/mbench\u2026\n"
        )
        json_line = json.dumps(
            {
                "text": "line1\n/home/alice/k\nC:\\Users\\charlie\\k\n/home/mbench\u2026",
            },
            ensure_ascii=True,
        )
        combined = raw_doc + json_line + "\n"
        res = scrub_text(combined, anonymize_home=True)

        # Relative repo paths & URLs must stay intact!
        self.assertIn("repo: src/components/home/Hero.astro", res.text)
        self.assertIn("url: https://example.com/home/about", res.text)

        # Real home paths with shell/URL/punctuation/JSON-escape boundaries are anonymized.
        self.assertIn("cmd: cd /home/user; ls | cat /home/user/out", res.text)
        self.assertIn("uri: file:///home/user/x", res.text)
        self.assertIn("sentence: Located in /home/user.", res.text)
        self.assertIn("ellipsis_raw: /home/user\u2026", res.text)

        parsed_json = json.loads(res.text.splitlines()[-1])
        self.assertEqual(
            parsed_json["text"],
            "line1\n/home/user/k\nC:\\Users\\user\\k\n/home/user\u2026",
        )
        self.assertNotIn("alice", res.text)
        self.assertNotIn("bob", res.text)
        self.assertNotIn("charlie", res.text)
        self.assertNotIn("mbench", res.text)

        # Strictly idempotent on re-run.
        res_again = scrub_text(res.text, anonymize_home=True)
        self.assertEqual(res_again.counts["HOME_PATH"], 0)
        self.assertEqual(res_again.text, res.text)

    def test_cpp_mangled_symbols_extra_tokens_and_idempotent_home(self) -> None:
        openrouter = "sk-or-v1-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        op_tok = "ops_eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9AbCdEfGh123456"
        ts_key = "tskey-auth-" + "k123456CNTRL-AbCdEfGhIjKlMnOp12345"
        sha512 = "a1b2c3d4e5f60718" * 8
        mangled_1 = "_ZN7cutlass4gemm6kernel19DefaultGemmUniversalI14half_t9RowMajor_1234567890"
        mangled_2 = "_Z24flash_fwd_splitkv_kernelILi128ELi64ELb1EEvP6Params_9a8b7c6d"

        sample = (
            f"OR={openrouter}\n"
            f"OP={op_tok}\n"
            f"TS={ts_key}\n"
            f"SHA512={sha512}\n"
            f"SYM1={mangled_1}\n"
            f"SYM2={mangled_2}\n"
            "BENIGN=sk-learn sk-1-p4f2a8b1c ops_fused_attention_backward_pass\n"
            'PATHS=["/home/alice/k", "/Users/bob/k"]\n'
        )
        res = scrub_text(sample, anonymize_home=True)
        self.assertNotIn(openrouter, res.text)
        self.assertNotIn(op_tok, res.text)
        self.assertNotIn(ts_key, res.text)
        self.assertIn("[REDACTED:OPENROUTER_KEY]", res.text)
        self.assertIn("[REDACTED:OP_TOKEN]", res.text)
        self.assertIn("[REDACTED:TAILSCALE_KEY]", res.text)

        # Zero false positives on C++ symbols, SHA-512, benign sk-/ops_ identifiers
        self.assertIn(sha512, res.text)
        self.assertIn(mangled_1, res.text)
        self.assertIn(mangled_2, res.text)
        self.assertIn("sk-learn sk-1-p4f2a8b1c ops_fused_attention_backward_pass", res.text)
        self.assertEqual(res.counts["HIGH_ENTROPY_SECRET"], 0)
        self.assertEqual(res.counts["HOME_PATH"], 2)
        self.assertIn('PATHS=["/home/user/k", "/Users/user/k"]', res.text)

        # Re-running with anonymize_home=True must be strictly idempotent (0 new HOME_PATH hits).
        res_again = scrub_text(res.text, anonymize_home=True)
        self.assertEqual(res_again.counts["HOME_PATH"], 0)
        self.assertEqual(res_again.text, res.text)

    def test_utf8_boundary_8192_and_post_8192_invalid_bytes(self) -> None:
        # 3-byte UTF-8 ellipsis straddling byte 8192 (starts at byte 8191)
        valid_boundary = (b"a" * 8191) + "…ok\n".encode("utf-8")
        self.assertFalse(is_probably_binary(valid_boundary))

        # Invalid UTF-8 appearing AFTER byte 8192 must be classified as binary, not crash decode()
        late_invalid = (b"a" * 9000) + b"\xff\xfe\n"
        self.assertTrue(is_probably_binary(late_invalid))

        staging = self.root / "utf8_staging"
        staging.mkdir()
        (staging / "boundary.txt").write_bytes(valid_boundary)
        (staging / "late_binary.txt").write_bytes(late_invalid)

        out_archive = self.root / "utf8_test.tar.gz"
        with redirect_stdout(io.StringIO()):
            rc = cfd_pack.main([str(staging), "-o", str(out_archive)])
        self.assertEqual(rc, 0)
        with tarfile.open(out_archive, "r:gz") as tf:
            names = tf.getnames()
            self.assertIn("utf8_staging/boundary.txt", names)
            self.assertNotIn("utf8_staging/late_binary.txt", names)

    def test_archive_manifest_hides_local_paths_and_64mb_default(self) -> None:
        # Default --max-file-mb aligns with offline sanitizer (64 MiB).
        parsed_defaults = cfd_pack.build_arg_parser().parse_args([])
        self.assertEqual(parsed_defaults.max_file_mb, 64.0)

        out_archive = self.root / "privacy-manifest.tar.gz"
        with redirect_stdout(io.StringIO()):
            rc = cfd_pack.main([str(self.repo_dir), "-o", str(out_archive)])
        self.assertEqual(rc, 0)

        with tarfile.open(out_archive, "r:gz") as tf:
            manifest_raw = tf.extractfile("manifest.json").read().decode("utf-8")
            manifest = json.loads(manifest_raw)

        # In-archive manifest must never expose local paths or skipped secret filenames.
        self.assertEqual(manifest["root_labels"], ["triton-kernels"])
        self.assertNotIn("roots", manifest)
        self.assertNotIn("skipped_files", manifest)
        self.assertNotIn("output_path", manifest["summary"])
        self.assertIn("skipped_counts_by_reason", manifest["summary"])
        self.assertGreaterEqual(
            manifest["summary"]["skipped_counts_by_reason"].get("sensitive_secret_file_skipped", 0),
            2,
        )
        for entry in manifest["included_files"]:
            self.assertNotIn("source_path", entry)
            self.assertIn("archive_path", entry)
        self.assertNotIn(str(self.root), manifest_raw)
        self.assertNotIn("id_ed25519", manifest_raw)
        self.assertNotIn(".dev.vars", manifest_raw)


if __name__ == "__main__":
    unittest.main()
