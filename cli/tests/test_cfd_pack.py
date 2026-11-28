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
from scrubber import scrub_text  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
