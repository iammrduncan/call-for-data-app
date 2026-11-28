#!/usr/bin/env python3
"""Call for Data — Local Secret-Scrubbing & Archive Packaging CLI.

Scrubs API keys, credentials, private keys, and `.env` values from explicit
folder(s) or file(s) you choose to share (coding-agent traces from Claude Code,
Codex, OpenCode, Cursor, Aider, custom harnesses, and/or repositories) without
mutating source files, prints an audit report (`--dry-run`), and builds a clean
`.tar.gz` ready to upload to the Call for Data portal.

SAFETY DEFAULT: This tool NEVER scans `~/.claude` or any home directory
automatically. You explicitly choose which folder(s) to scrub and pack.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fnmatch
import io
import json
import os
import sys
import tarfile
from collections import Counter
from pathlib import Path
from typing import Any

# Support running both as `python3 cli/cfd_pack.py` and as an installed module.
_CLI_DIR = Path(__file__).resolve().parent
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

from scrubber import (  # noqa: E402
    is_probably_binary,
    is_strict_env_file,
    scrub_text,
    summarize_findings,
)

CLI_VERSION = "1.0.0"

DEFAULT_SKIP_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".wrangler",
    ".next",
    ".nuxt",
    ".cache",
    "dist",
    "build",
    "target",
    ".tox",
    ".eggs",
}

# Sensitive credential / private-key filenames that are always skipped by default.
DANGEROUS_FILE_PATTERNS = (
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "id_dsa",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".dev.vars",
    "credentials.json",
    "service-account*.json",
    "*kubeconfig*",
)

# Binary/model-weight extensions skipped by default unless --include-binaries is set.
SKIP_BINARY_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".o",
    ".a",
    ".class",
    ".wasm",
    ".pt",
    ".pth",
    ".ckpt",
    ".safetensors",
    ".gguf",
    ".bin",
    ".onnx",
    ".h5",
    ".parquet",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".mp4",
    ".mov",
    ".mp3",
    ".wav",
}


@dataclasses.dataclass
class FileEntryReport:
    archive_path: str
    source_path: str
    original_bytes: int
    redacted_bytes: int
    redactions_by_rule: dict[str, int]
    redacted_lines_by_rule: dict[str, list[int]]


@dataclasses.dataclass
class SkippedEntry:
    source_path: str
    reason: str


@dataclasses.dataclass
class PackReport:
    cli_version: str
    created_at: str
    dry_run: bool
    roots: list[str]
    included_files: list[FileEntryReport]
    skipped_files: list[SkippedEntry]
    total_original_bytes: int
    total_redacted_bytes: int
    redactions_by_rule: dict[str, int]
    output_path: str | None = None
    output_archive_bytes: int | None = None

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_rule.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "cli_version": self.cli_version,
            "created_at": self.created_at,
            "dry_run": self.dry_run,
            "roots": self.roots,
            "summary": {
                "included_file_count": len(self.included_files),
                "skipped_file_count": len(self.skipped_files),
                "total_original_bytes": self.total_original_bytes,
                "total_redacted_bytes": self.total_redacted_bytes,
                "total_redactions": self.total_redactions,
                "redactions_by_rule": self.redactions_by_rule,
                "output_path": self.output_path,
                "output_archive_bytes": self.output_archive_bytes,
            },
            "included_files": [dataclasses.asdict(f) for f in self.included_files],
            "skipped_files": [dataclasses.asdict(s) for s in self.skipped_files],
        }

    def to_archive_manifest(self) -> dict[str, Any]:
        """Privacy-safe manifest embedded inside the uploaded `.tar.gz`.

        Omits local filesystem paths (`source_path`, local `roots`, `output_path`)
        and skipped filenames (which may reveal local `.env` or private-key names).
        """
        skip_counts = dict(sorted(Counter(s.reason for s in self.skipped_files).items()))
        return {
            "cli_version": self.cli_version,
            "created_at": self.created_at,
            "root_labels": [r.split(" <- ", 1)[0] for r in self.roots],
            "summary": {
                "included_file_count": len(self.included_files),
                "skipped_file_count": len(self.skipped_files),
                "skipped_counts_by_reason": skip_counts,
                "total_original_bytes": self.total_original_bytes,
                "total_redacted_bytes": self.total_redacted_bytes,
                "total_redactions": self.total_redactions,
                "redactions_by_rule": self.redactions_by_rule,
            },
            "included_files": [
                {
                    "archive_path": f.archive_path,
                    "original_bytes": f.original_bytes,
                    "redacted_bytes": f.redacted_bytes,
                    "redactions_by_rule": f.redactions_by_rule,
                    "redacted_lines_by_rule": f.redacted_lines_by_rule,
                }
                for f in self.included_files
            ],
        }


def _matches_any(name: str, rel_posix: str, patterns: tuple[str, ...] | list[str]) -> bool:
    lower_name = name.lower()
    lower_rel = rel_posix.lower()
    for pat in patterns:
        p = pat.lower()
        if fnmatch.fnmatch(lower_name, p) or fnmatch.fnmatch(lower_rel, p):
            return True
    return False


def _sanitize_root_label(label: str, used: set[str]) -> str:
    clean = "".join(c if c.isalnum() or c in "._-" else "_" for c in label).strip("._-")
    if not clean:
        clean = "included"
    candidate = clean
    idx = 2
    while candidate in used:
        candidate = f"{clean}_{idx}"
        idx += 1
    used.add(candidate)
    return candidate


def collect_sources(
    *,
    claude_dir: Path | None,
    include_paths: list[Path],
    exclude_patterns: list[str],
    exclude_env: bool,
    include_binaries: bool,
    max_file_bytes: int,
    skip_exact_paths: set[Path] | None = None,
) -> tuple[list[tuple[Path, str]], list[SkippedEntry], list[str]]:
    """Discover files from Claude Code projects and user-included paths."""
    roots_spec: list[tuple[str, Path]] = []
    used_labels: set[str] = set()
    exact_skips = skip_exact_paths or set()

    if claude_dir is not None and claude_dir.exists():
        roots_spec.append((_sanitize_root_label("claude_projects", used_labels), claude_dir))

    for p in include_paths:
        resolved = p.expanduser().resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Included path does not exist: {p}")
        label = _sanitize_root_label(resolved.name, used_labels)
        roots_spec.append((label, resolved))

    files: list[tuple[Path, str]] = []
    skipped: list[SkippedEntry] = []
    root_descriptions: list[str] = []

    for label, root in roots_spec:
        root_descriptions.append(f"{label} <- {root}")
        if root.is_file():
            if root.resolve() in exact_skips:
                continue
            reason = _check_file_skip_reason(
                root,
                root.name,
                exclude_patterns=exclude_patterns,
                exclude_env=exclude_env,
                include_binaries=include_binaries,
                max_file_bytes=max_file_bytes,
            )
            if reason:
                skipped.append(SkippedEntry(source_path=str(root), reason=reason))
            else:
                files.append((root, f"{label}/{root.name}"))
            continue

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(root)

            # Prune skipped directories in-place (deterministic sorted order).
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                rel_child = (rel_dir / d).as_posix()
                if d in DEFAULT_SKIP_DIRS:
                    skipped.append(
                        SkippedEntry(
                            source_path=str(current_dir / d),
                            reason="default_excluded_dir",
                        )
                    )
                    continue
                if d == ".git" or rel_child.startswith(".git/"):
                    skipped.append(
                        SkippedEntry(
                            source_path=str(current_dir / d),
                            reason="git_internal_dir",
                        )
                    )
                    continue
                if _matches_any(d, rel_child, exclude_patterns):
                    skipped.append(
                        SkippedEntry(
                            source_path=str(current_dir / d),
                            reason="user_excluded",
                        )
                    )
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = current_dir / fname
                if fpath.is_symlink():
                    skipped.append(
                        SkippedEntry(source_path=str(fpath), reason="symlink_skipped")
                    )
                    continue
                if fpath.resolve() in exact_skips:
                    skipped.append(
                        SkippedEntry(source_path=str(fpath), reason="output_path_skipped")
                    )
                    continue
                rel_posix = (rel_dir / fname).as_posix()
                reason = _check_file_skip_reason(
                    fpath,
                    rel_posix,
                    exclude_patterns=exclude_patterns,
                    exclude_env=exclude_env,
                    include_binaries=include_binaries,
                    max_file_bytes=max_file_bytes,
                )
                if reason:
                    skipped.append(SkippedEntry(source_path=str(fpath), reason=reason))
                    continue
                files.append((fpath, f"{label}/{rel_posix}"))

    return files, skipped, root_descriptions


def _check_file_skip_reason(
    fpath: Path,
    rel_posix: str,
    *,
    exclude_patterns: list[str],
    exclude_env: bool,
    include_binaries: bool,
    max_file_bytes: int,
) -> str | None:
    name = fpath.name
    if _matches_any(name, rel_posix, DANGEROUS_FILE_PATTERNS):
        return "sensitive_secret_file_skipped"
    if exclude_env and is_strict_env_file(fpath):
        return "env_file_excluded"
    if _matches_any(name, rel_posix, exclude_patterns):
        return "user_excluded"
    if not include_binaries and fpath.suffix.lower() in SKIP_BINARY_EXTENSIONS:
        return "binary_extension_skipped"
    try:
        size = fpath.stat().st_size
    except OSError:
        return "unreadable_file"
    if size > max_file_bytes:
        return f"exceeds_max_file_bytes ({size} > {max_file_bytes})"
    return None


def _add_bytes_to_tar(tar: tarfile.TarFile, arcname: str, data: bytes, mtime: int) -> None:
    if arcname.startswith("/") or ".." in Path(arcname).parts:
        raise ValueError(f"Refusing unsafe archive member path: {arcname}")
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mtime = mtime
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tar.addfile(info, io.BytesIO(data))


def run_pack(
    *,
    claude_dir: Path | None,
    include_paths: list[Path],
    output_path: Path | None,
    dry_run: bool,
    exclude_patterns: list[str],
    exclude_env: bool,
    include_binaries: bool,
    anonymize_home: bool,
    max_file_bytes: int,
    max_size_bytes: int,
) -> PackReport:
    skip_exact: set[Path] = set()
    if output_path is not None:
        resolved_out = output_path.expanduser().resolve()
        skip_exact.add(resolved_out)
        skip_exact.add(resolved_out.with_suffix(resolved_out.suffix + ".tmp"))

    files, skipped, roots = collect_sources(
        claude_dir=claude_dir,
        include_paths=include_paths,
        exclude_patterns=exclude_patterns,
        exclude_env=exclude_env,
        include_binaries=include_binaries,
        max_file_bytes=max_file_bytes,
        skip_exact_paths=skip_exact,
    )

    now = dt.datetime.now(dt.timezone.utc)
    now_iso = now.isoformat().replace("+00:00", "Z")
    fixed_mtime = int(now.timestamp())

    included_reports: list[FileEntryReport] = []
    total_counts: Counter[str] = Counter()
    total_original_bytes = 0
    total_redacted_bytes = 0

    tar: tarfile.TarFile | None = None
    tmp_output: Path | None = None

    if not dry_run:
        if output_path is None:
            raise ValueError("output_path is required when dry_run is False")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_output = output_path.with_suffix(output_path.suffix + ".tmp")
        tar = tarfile.open(tmp_output, mode="w:gz", compresslevel=6)

    try:
        for src_path, arcname in files:
            try:
                raw = src_path.read_bytes()
            except OSError:
                skipped.append(
                    SkippedEntry(source_path=str(src_path), reason="read_error")
                )
                continue

            if is_probably_binary(raw):
                if not include_binaries:
                    skipped.append(
                        SkippedEntry(
                            source_path=str(src_path),
                            reason="binary_content_skipped",
                        )
                    )
                    continue
                payload = raw
                redactions_by_rule: dict[str, int] = {}
                redacted_lines: dict[str, list[int]] = {}
            else:
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    if not include_binaries:
                        skipped.append(
                            SkippedEntry(
                                source_path=str(src_path),
                                reason="binary_content_skipped",
                            )
                        )
                        continue
                    payload = raw
                    redactions_by_rule = {}
                    redacted_lines = {}
                else:
                    scrubbed = scrub_text(
                        text,
                        path=src_path,
                        anonymize_home=anonymize_home,
                    )
                    payload = scrubbed.text.encode("utf-8")
                    redactions_by_rule = dict(sorted(scrubbed.counts.items()))
                    redacted_lines = summarize_findings(scrubbed.findings)
                    total_counts.update(scrubbed.counts)

            total_original_bytes += len(raw)
            total_redacted_bytes += len(payload)

            included_reports.append(
                FileEntryReport(
                    archive_path=arcname,
                    source_path=str(src_path),
                    original_bytes=len(raw),
                    redacted_bytes=len(payload),
                    redactions_by_rule=redactions_by_rule,
                    redacted_lines_by_rule=redacted_lines,
                )
            )

            if tar is not None:
                _add_bytes_to_tar(tar, arcname, payload, fixed_mtime)

        report = PackReport(
            cli_version=CLI_VERSION,
            created_at=now_iso,
            dry_run=dry_run,
            roots=roots,
            included_files=included_reports,
            skipped_files=skipped,
            total_original_bytes=total_original_bytes,
            total_redacted_bytes=total_redacted_bytes,
            redactions_by_rule=dict(sorted(total_counts.items())),
            output_path=str(output_path) if (output_path and not dry_run) else None,
        )

        if tar is not None and tmp_output is not None and output_path is not None:
            manifest_bytes = (
                json.dumps(report.to_archive_manifest(), indent=2) + "\n"
            ).encode("utf-8")
            _add_bytes_to_tar(tar, "manifest.json", manifest_bytes, fixed_mtime)
            tar.close()
            tar = None

            archive_size = tmp_output.stat().st_size
            if archive_size > max_size_bytes:
                tmp_output.unlink(missing_ok=True)
                raise ValueError(
                    f"Output archive size ({archive_size} bytes) exceeds limit ({max_size_bytes} bytes)."
                )
            os.chmod(tmp_output, 0o600)
            tmp_output.replace(output_path)
            report.output_archive_bytes = archive_size

        return report
    except Exception:
        if tar is not None:
            tar.close()
        if tmp_output is not None and tmp_output.exists():
            tmp_output.unlink(missing_ok=True)
        raise


def format_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{num} B"


def print_report(report: PackReport, stream: Any = None) -> None:
    out = stream or sys.stdout
    mode = "DRY RUN (no archive written)" if report.dry_run else "ARCHIVE CREATED"
    print(f"\n=== Call for Data Packager v{report.cli_version} — {mode} ===", file=out)
    print(f"Roots scanned ({len(report.roots)}):", file=out)
    for r in report.roots:
        print(f"  - {r}", file=out)

    print(
        f"\nFiles included : {len(report.included_files)} "
        f"({format_bytes(report.total_redacted_bytes)} scrubbed text)",
        file=out,
    )
    print(f"Files skipped  : {len(report.skipped_files)}", file=out)
    print(f"Total redactions: {report.total_redactions}", file=out)

    if report.redactions_by_rule:
        print("\nRedactions by category:", file=out)
        for rule, count in report.redactions_by_rule.items():
            print(f"  - {rule}: {count}", file=out)

        print("\nFiles containing redacted secrets (line numbers only, no raw values):", file=out)
        for entry in report.included_files:
            if entry.redactions_by_rule:
                details = ", ".join(
                    f"{rule}@L{','.join(str(l) for l in lines[:8])}"
                    + ("…" if len(lines) > 8 else "")
                    for rule, lines in entry.redacted_lines_by_rule.items()
                )
                print(f"  - {entry.archive_path}: {details}", file=out)

    if report.skipped_files:
        skip_counts = Counter(s.reason for s in report.skipped_files)
        print("\nSkipped entries by reason:", file=out)
        for reason, count in sorted(skip_counts.items()):
            print(f"  - {reason}: {count}", file=out)

    if not report.dry_run and report.output_path:
        size_str = (
            format_bytes(report.output_archive_bytes)
            if report.output_archive_bytes is not None
            else "unknown"
        )
        print(f"\nOutput archive : {report.output_path} ({size_str})", file=out)
        print(
            "Next step      : Upload this .tar.gz via the Call for Data web portal and save your Submission ID receipt.",
            file=out,
        )
    elif report.dry_run:
        print(
            "\nDry run complete. Re-run without --dry-run (and with --output <file.tar.gz>) to build the archive.",
            file=out,
        )


# Common local coding-agent trace locations checked ONLY when --list-agent-dirs is run.
def get_known_agent_dirs(home: Path | None = None) -> list[tuple[str, Path]]:
    h = home or Path.home()
    return [
        ("Claude Code projects", h / ".claude" / "projects"),
        ("Codex CLI sessions", h / ".codex" / "sessions"),
        ("OpenCode storage (Linux/XDG)", h / ".local" / "share" / "opencode"),
        ("OpenCode storage (macOS)", h / "Library" / "Application Support" / "opencode"),
        ("Cursor workspace storage (macOS)", h / "Library" / "Application Support" / "Cursor" / "User" / "workspaceStorage"),
        ("Cursor workspace storage (Linux)", h / ".config" / "Cursor" / "User" / "workspaceStorage"),
        ("Cursor workspace storage (Windows)", h / "AppData" / "Roaming" / "Cursor" / "User" / "workspaceStorage"),
        ("Cursor user directory", h / ".cursor"),
        ("Aider global chat history", h / ".aider.chat.history.md"),
        ("Cline / Roo Code (macOS)", h / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev"),
        ("Cline / Roo Code (Linux)", h / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev"),
        ("Gemini CLI tmp/sessions", h / ".gemini" / "tmp"),
        ("Antigravity brain", h / ".gemini" / "antigravity" / "brain"),
    ]


def find_repo_aider_histories(search_roots: list[Path], max_depth: int = 3) -> list[Path]:
    """Find per-repo `.aider.chat.history.md` files up to max_depth under search_roots."""
    found: list[Path] = []
    for root in search_roots:
        if not root.exists() or not root.is_dir():
            continue
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            cur = Path(dirpath)
            depth = len(cur.parts) - root_depth
            dirnames[:] = [
                d for d in sorted(dirnames)
                if d not in DEFAULT_SKIP_DIRS and d != ".git" and depth < max_depth
            ]
            if ".aider.chat.history.md" in filenames:
                found.append(cur / ".aider.chat.history.md")
    return sorted(found)


def list_detected_agent_dirs(
    stream: Any = None,
    *,
    home: Path | None = None,
    search_roots: list[Path] | None = None,
) -> int:
    """Read-only helper showing which local coding-agent trace folders exist."""
    out = stream or sys.stdout
    h = home or Path.home()
    print("Detected local coding-agent trace directories (read-only; nothing packed):", file=out)
    found_any = False
    for label, path in get_known_agent_dirs(h):
        if path.exists():
            found_any = True
            print(f"  - {label}: {path}", file=out)

    # Aider stores `.aider.chat.history.md` inside individual git repositories.
    aider_roots = search_roots if search_roots is not None else [
        p for p in (Path.cwd(), h / "github", h / "code", h / "work", h / "projects", h / "src")
        if p.exists()
    ]
    seen_aider: set[Path] = set()
    for hist in find_repo_aider_histories(aider_roots):
        resolved = hist.resolve()
        if resolved in seen_aider:
            continue
        seen_aider.add(resolved)
        found_any = True
        print(f"  - Aider repo chat history: {hist}", file=out)

    if not found_any:
        print("  (none of the default agent trace paths were found)", file=out)
    print(
        "\nNote: Aider saves `.aider.chat.history.md` inside individual git repositories,\n"
        "and Cursor stores per-workspace transcripts under its `workspaceStorage` directory.\n"
        "\nCopy ONLY the sessions/repos you want to donate into a staging folder (e.g. ./inkling-export),\n"
        "then run:\n"
        "  python3 cli/cfd_pack.py ./inkling-export --dry-run\n"
        "  python3 cli/cfd_pack.py ./inkling-export --anonymize-home -o submission.tar.gz",
        file=out,
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfd-pack",
        description=(
            "Scrub secrets from explicit folder(s) or file(s) of coding-agent traces "
            "and repositories, inspect redactions with --dry-run, and package a clean "
            ".tar.gz for the Inkling 2 Mini Call for Data portal. Never scans your "
            "home directory automatically."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Folder(s) or file(s) to scrub and pack (e.g. ./inkling-export ./my-kernel-repo).",
    )
    parser.add_argument(
        "-i",
        "--include",
        type=Path,
        action="append",
        default=[],
        help="Additional folder or file to scrub and include (repeatable; equivalent to positional paths).",
    )
    parser.add_argument(
        "--claude-dir",
        type=Path,
        default=None,
        help="Optional explicit path to a Claude Code projects directory (not scanned unless specified).",
    )
    parser.add_argument(
        "--no-default-claude",
        action="store_true",
        help="Deprecated no-op kept for compatibility (default never scans ~/.claude/projects).",
    )
    parser.add_argument(
        "--list-agent-dirs",
        action="store_true",
        help="List detected local coding-agent trace folders (read-only) and exit.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional filename or relative-path glob pattern to skip (repeatable).",
    )
    parser.add_argument(
        "--exclude-env",
        action="store_true",
        help="Skip .env and .env.* files completely instead of redacting their values in place.",
    )
    parser.add_argument(
        "--include-binaries",
        action="store_true",
        help="Include binary files as-is (default skips binaries & model weights).",
    )
    parser.add_argument(
        "--anonymize-home",
        action="store_true",
        help="Replace /home/<username> and /Users/<username> path prefixes with /home/user and /Users/user.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Scan and print a full redaction audit report without creating an archive.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output .tar.gz path (default: call-for-data-<timestamp>.tar.gz when not in --dry-run).",
    )
    parser.add_argument(
        "--report-json",
        type=Path,
        default=None,
        help="Optional path to write a structured JSON audit report (contains no raw secrets).",
    )
    parser.add_argument(
        "--max-size-gb",
        type=float,
        default=10.0,
        help="Fail if the compressed output archive exceeds this limit in GiB (default: 10.0).",
    )
    parser.add_argument(
        "--max-file-mb",
        type=float,
        default=64.0,
        help="Skip individual files larger than this size in MiB (default: 64.0, matching the offline sanitizer per-file limit).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {CLI_VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.list_agent_dirs:
        return list_detected_agent_dirs()

    claude_dir: Path | None = None
    if args.claude_dir is not None and not args.no_default_claude:
        candidate = args.claude_dir.expanduser()
        if not candidate.exists():
            print(
                f"Error: Specified --claude-dir does not exist: {args.claude_dir}",
                file=sys.stderr,
            )
            return 2
        claude_dir = candidate.resolve()

    include_paths: list[Path] = [*args.paths, *args.include]

    if claude_dir is None and not include_paths:
        print(
            "Error: Specify at least one folder or file to scrub and pack.\n"
            "Example:\n"
            "  python3 cli/cfd_pack.py ./inkling-export --dry-run\n"
            "  python3 cli/cfd_pack.py ./inkling-export --anonymize-home -o submission.tar.gz\n"
            "Tip: run with --list-agent-dirs to see where local coding agents store session logs.",
            file=sys.stderr,
        )
        return 2

    output_path: Path | None = args.output
    if not args.dry_run and output_path is None:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        output_path = Path(f"call-for-data-{stamp}.tar.gz")

    max_size_bytes = int(args.max_size_gb * 1024 * 1024 * 1024)
    max_file_bytes = int(args.max_file_mb * 1024 * 1024)

    try:
        report = run_pack(
            claude_dir=claude_dir,
            include_paths=include_paths,
            output_path=output_path,
            dry_run=args.dry_run,
            exclude_patterns=args.exclude,
            exclude_env=args.exclude_env,
            include_binaries=args.include_binaries,
            anonymize_home=args.anonymize_home,
            max_file_bytes=max_file_bytes,
            max_size_bytes=max_size_bytes,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.report_json is not None:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(
            json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        os.chmod(args.report_json, 0o600)

    print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
