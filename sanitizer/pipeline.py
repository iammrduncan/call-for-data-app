"""Multi-stage sanitization pipeline for uploaded `.tar.gz` archives and directories.

Stage 1: Static deterministic scrubbing (secrets, credentials, PII, hosts, paths)
Stage 2: Fast decision model triage (e.g., Clef Flash)
Stage 3: Small model surgical span scrubbing (e.g., Inkling 2 Mini) + fail-closed quarantine
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import datetime as dt
import hashlib
import io
import json
import os
import tarfile
from collections import Counter
from pathlib import Path
from typing import Any

from deterministic import (
    DeterministicOptions,
    is_probably_binary,
    run_deterministic_scrub,
)
from models import (
    FastDecisionModel,
    RedactionSpan,
    SurgicalScrubModel,
)
from prompts import FAST_DECISION_SYSTEM_PROMPT, SCRUB_SPAN_SYSTEM_PROMPT

PIPELINE_VERSION = "1.0.0"

# Protect against corrupting JSON framing or common trivial tokens via model spans.
FORBIDDEN_SPAN_EXACT = {
    "{",
    "}",
    "[",
    "]",
    ":",
    ",",
    '"',
    "true",
    "false",
    "null",
    "none",
    "user",
    "assistant",
    "system",
    "content",
    "message",
    "role",
    "type",
}


@dataclasses.dataclass
class PipelineConfig:
    deterministic_only: bool = False
    fast_model_name: str = "clef-flash"
    scrub_model_name: str = "inkling-2-mini"
    fast_clean_threshold: float = 0.85
    verify_after_scrub: bool = False
    chunk_chars: int = 4000
    workers: int = 4
    max_file_bytes: int = 64 * 1024 * 1024  # 64 MiB per member
    max_uncompressed_bytes: int = 20 * 1024 * 1024 * 1024  # 20 GiB total tar-bomb cap
    deterministic_options: DeterministicOptions = dataclasses.field(
        default_factory=DeterministicOptions
    )


@dataclasses.dataclass
class FileSanitizationResult:
    archive_path: str
    status: str  # "clean" | "quarantined" | "skipped"
    original_bytes: int
    sanitized_bytes: int
    stage1_redactions: dict[str, int]
    stage2_decisions: dict[str, int]
    stage3_redactions: dict[str, int]
    stage3_invocations: int
    stage3_keep_clean_overrides: int
    quarantine_reason: str | None = None
    quarantine_stage: str | None = None
    quarantine_categories: list[str] = dataclasses.field(default_factory=list)
    sanitized_text: str | None = None


@dataclasses.dataclass
class PipelineReport:
    pipeline_version: str
    created_at: str
    input_path: str
    output_path: str | None
    dry_run: bool
    model_stages_enabled: bool
    fast_model: str | None
    scrub_model: str | None
    prompt_hashes: dict[str, str]
    fast_clean_threshold: float
    verify_after_scrub: bool
    clean_files: list[dict[str, Any]]
    quarantined_files: list[dict[str, Any]]
    skipped_files: list[dict[str, Any]]
    stage1_totals: dict[str, int]
    stage2_totals: dict[str, int]
    stage3_totals: dict[str, int]
    stage3_invocations_total: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline_version": self.pipeline_version,
            "created_at": self.created_at,
            "input_path": self.input_path,
            "output_path": self.output_path,
            "dry_run": self.dry_run,
            "model_stages_enabled": self.model_stages_enabled,
            "models": {
                "fast_decision_model": self.fast_model,
                "surgical_scrub_model": self.scrub_model,
                "fast_clean_threshold": self.fast_clean_threshold,
                "verify_after_scrub": self.verify_after_scrub,
                "prompt_sha256": self.prompt_hashes,
            },
            "summary": {
                "clean_file_count": len(self.clean_files),
                "quarantined_file_count": len(self.quarantined_files),
                "skipped_file_count": len(self.skipped_files),
                "stage1_redactions_total": sum(self.stage1_totals.values()),
                "stage1_redactions_by_rule": self.stage1_totals,
                "stage2_decisions": self.stage2_totals,
                "stage3_invocations": self.stage3_invocations_total,
                "stage3_redactions_total": sum(self.stage3_totals.values()),
                "stage3_redactions_by_category": self.stage3_totals,
            },
            "clean_files": self.clean_files,
            "quarantined_files": self.quarantined_files,
            "skipped_files": self.skipped_files,
        }


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def is_safe_archive_path(name: str) -> bool:
    """Reject path traversal, absolute paths, Windows drive prefixes, or null bytes."""
    if not name or "\x00" in name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return False
    if len(normalized) >= 2 and normalized[1] == ":":
        return False
    parts = Path(normalized).parts
    if any(p in ("..", "") for p in parts):
        return False
    return True


def split_into_chunks(text: str, chunk_chars: int) -> list[str]:
    """Split text into line-aligned chunks (preserving JSONL lines intact whenever possible)."""
    if not text:
        return []
    if len(text) <= chunk_chars:
        return [text]

    chunks: list[str] = []
    buf: list[str] = []
    buf_len = 0

    for line in text.splitlines(keepends=True):
        if len(line) > chunk_chars:
            if buf:
                chunks.append("".join(buf))
                buf = []
                buf_len = 0
            # Split single oversized line safely into slices.
            for start in range(0, len(line), chunk_chars):
                chunks.append(line[start : start + chunk_chars])
            continue

        if buf and buf_len + len(line) > chunk_chars:
            chunks.append("".join(buf))
            buf = [line]
            buf_len = len(line)
        else:
            buf.append(line)
            buf_len += len(line)

    if buf:
        chunks.append("".join(buf))
    return chunks


def _is_valid_jsonl(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            json.loads(stripped)
        except json.JSONDecodeError:
            return False
    return True


def apply_model_spans(
    chunk_text: str,
    spans: list[RedactionSpan],
    *,
    is_json_like: bool,
) -> tuple[str, Counter[str], int]:
    """Deterministically apply verbatim model-identified spans without rewriting code."""
    # Longest spans first to avoid partial shadowing when one span contains another.
    ordered = sorted(spans, key=lambda s: len(s.text), reverse=True)
    updated = chunk_text
    counts: Counter[str] = Counter()
    applied = 0

    for span in ordered:
        raw = span.text
        if not raw or len(raw.strip()) < 3:
            continue
        if raw.strip().lower() in FORBIDDEN_SPAN_EXACT:
            continue
        if "[REDACTED:" in raw:
            continue

        marker = f"[REDACTED:MODEL_{span.category}]"

        if raw in updated:
            occurrences = updated.count(raw)
            updated = updated.replace(raw, marker)
            counts[span.category] += occurrences
            applied += occurrences
            continue

        # Inside .jsonl/.json strings, model may return unescaped text while file has JSON-escaped form.
        if is_json_like:
            escaped = json.dumps(raw)[1:-1]
            if escaped != raw and escaped in updated:
                occurrences = updated.count(escaped)
                updated = updated.replace(escaped, marker)
                counts[span.category] += occurrences
                applied += occurrences

    return updated, counts, applied


def sanitize_file_text(
    *,
    archive_path: str,
    text: str,
    config: PipelineConfig,
    fast_model: FastDecisionModel | None = None,
    scrub_model: SurgicalScrubModel | None = None,
) -> FileSanitizationResult:
    """Run Stage 1 -> Stage 2 (Clef Flash) -> Stage 3 (Inkling 2 Mini) on one text file."""
    orig_bytes = len(text.encode("utf-8"))
    is_jsonl = archive_path.lower().endswith(".jsonl")
    is_json_like = is_jsonl or archive_path.lower().endswith(".json")
    was_valid_jsonl = is_jsonl and _is_valid_jsonl(text)

    # Stage 1: Static deterministic secret & PII scrubbing
    det_res = run_deterministic_scrub(
        text,
        path=Path(archive_path),
        options=config.deterministic_options,
    )
    stage1_counts = dict(sorted(det_res.counts.items()))
    stage1_text = det_res.text

    # Guarantee JSONL structural integrity even in Stage 1 / deterministic-only mode.
    if was_valid_jsonl and not _is_valid_jsonl(stage1_text):
        return FileSanitizationResult(
            archive_path=archive_path,
            status="quarantined",
            original_bytes=orig_bytes,
            sanitized_bytes=0,
            stage1_redactions=stage1_counts,
            stage2_decisions={},
            stage3_redactions={},
            stage3_invocations=0,
            stage3_keep_clean_overrides=0,
            quarantine_stage="stage1_jsonl_validation",
            quarantine_reason="Stage 1 deterministic redaction corrupted JSONL syntax; quarantined fail-closed.",
            quarantine_categories=["INVALID_JSONL_AFTER_REDACTION"],
            sanitized_text=None,
        )

    if config.deterministic_only:
        return FileSanitizationResult(
            archive_path=archive_path,
            status="clean",
            original_bytes=orig_bytes,
            sanitized_bytes=len(stage1_text.encode("utf-8")),
            stage1_redactions=stage1_counts,
            stage2_decisions={},
            stage3_redactions={},
            stage3_invocations=0,
            stage3_keep_clean_overrides=0,
            sanitized_text=stage1_text,
        )

    if fast_model is None or scrub_model is None:
        raise ValueError(
            "Both fast_model (Stage 2) and scrub_model (Stage 3) are required unless deterministic_only=True"
        )

    chunks = split_into_chunks(stage1_text, config.chunk_chars)
    total_chunks = len(chunks)

    stage2_decisions: Counter[str] = Counter()
    stage3_redactions: Counter[str] = Counter()
    stage3_invocations = 0
    stage3_overrides = 0

    def _process_chunk(
        idx: int, chunk: str
    ) -> tuple[
        int,
        str,
        str | None,
        str | None,
        list[str],
        str,
        Counter[str],
        int,
        int,
    ]:
        # Returns:
        # (idx, new_chunk, quarantine_stage, quarantine_reason, quarantine_cats,
        #  stage2_label, stage3_counts, stage3_calls, stage3_keep_clean)
        decision = fast_model.classify_chunk(
            archive_path=archive_path,
            chunk_index=idx,
            total_chunks=total_chunks,
            chunk_text=chunk,
        )

        if decision.decision == "QUARANTINE":
            return (
                idx,
                chunk,
                "stage2_fast_decision",
                decision.rationale or "Quarantined by fast decision model.",
                decision.categories,
                "QUARANTINE",
                Counter(),
                0,
                0,
            )

        needs_stage3 = (
            decision.decision == "NEEDS_REDACTION"
            or decision.confidence < config.fast_clean_threshold
            or decision.error is not None
        )

        if not needs_stage3:
            return (
                idx,
                chunk,
                None,
                None,
                [],
                "CLEAN",
                Counter(),
                0,
                0,
            )

        stage2_label = (
            "LOW_CONFIDENCE_ESCALATED"
            if decision.decision == "CLEAN"
            else ("ERROR_ESCALATED" if decision.error else "NEEDS_REDACTION")
        )

        # Stage 3: Small model surgical span scrubbing (Inkling 2 Mini)
        scrub_res = scrub_model.scrub_chunk(
            archive_path=archive_path,
            chunk_index=idx,
            total_chunks=total_chunks,
            chunk_text=chunk,
            flagged_categories=decision.categories,
        )

        if scrub_res.action == "QUARANTINE" or scrub_res.error is not None:
            return (
                idx,
                chunk,
                "stage3_surgical_scrub",
                scrub_res.summary or "Quarantined fail-closed by surgical scrubber.",
                decision.categories or ["STAGE3_QUARANTINE"],
                stage2_label,
                Counter(),
                1,
                0,
            )

        if scrub_res.action == "KEEP_CLEAN":
            return (
                idx,
                chunk,
                None,
                None,
                [],
                stage2_label,
                Counter(),
                1,
                1,
            )

        # Apply exact spans returned by Stage 3
        redacted_chunk, span_counts, applied = apply_model_spans(
            chunk, scrub_res.spans, is_json_like=is_json_like
        )

        # Fail closed if Stage 3 requested REDACT but none of its spans matched the text.
        if applied == 0:
            return (
                idx,
                chunk,
                "stage3_span_mismatch",
                "Surgical scrubber requested REDACT but no verbatim spans matched; quarantined fail-closed.",
                decision.categories or ["SPAN_MISMATCH"],
                stage2_label,
                Counter(),
                1,
                0,
            )

        # Stage 1 post-verification pass on redacted chunk
        post_det = run_deterministic_scrub(
            redacted_chunk,
            path=Path(archive_path),
            options=config.deterministic_options,
        )
        redacted_chunk = post_det.text

        # Optional Stage 2 verification loop: confirm chunk is now CLEAN after scrubbing
        if config.verify_after_scrub:
            verify = fast_model.classify_chunk(
                archive_path=archive_path,
                chunk_index=idx,
                total_chunks=total_chunks,
                chunk_text=redacted_chunk,
            )
            if (
                verify.error is not None
                or verify.decision != "CLEAN"
                or verify.confidence < config.fast_clean_threshold
            ):
                return (
                    idx,
                    redacted_chunk,
                    "stage2_post_scrub_verify",
                    verify.rationale
                    or "Chunk failed post-scrub verification; quarantined fail-closed.",
                    verify.categories or ["VERIFY_FAILED"],
                    stage2_label,
                    span_counts,
                    1,
                    0,
                )

        return (
            idx,
            redacted_chunk,
            None,
            None,
            [],
            stage2_label,
            span_counts,
            1,
            0,
        )

    ordered_chunks: list[str] = [""] * total_chunks
    quarantine_info: tuple[str, str, list[str]] | None = None

    if total_chunks <= 1 or config.workers <= 1:
        results = [_process_chunk(i, c) for i, c in enumerate(chunks)]
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(config.workers, total_chunks)
        ) as pool:
            futs = [pool.submit(_process_chunk, i, c) for i, c in enumerate(chunks)]
            results = [f.result() for f in futs]

    for (
        idx,
        new_chunk,
        q_stage,
        q_reason,
        q_cats,
        s2_label,
        s3_counts,
        s3_calls,
        s3_keep,
    ) in results:
        stage2_decisions[s2_label] += 1
        stage3_redactions.update(s3_counts)
        stage3_invocations += s3_calls
        stage3_overrides += s3_keep
        ordered_chunks[idx] = new_chunk
        if q_stage is not None and quarantine_info is None:
            quarantine_info = (q_stage, q_reason or "Quarantined", q_cats)

    if quarantine_info is not None:
        return FileSanitizationResult(
            archive_path=archive_path,
            status="quarantined",
            original_bytes=orig_bytes,
            sanitized_bytes=0,
            stage1_redactions=stage1_counts,
            stage2_decisions=dict(sorted(stage2_decisions.items())),
            stage3_redactions=dict(sorted(stage3_redactions.items())),
            stage3_invocations=stage3_invocations,
            stage3_keep_clean_overrides=stage3_overrides,
            quarantine_stage=quarantine_info[0],
            quarantine_reason=quarantine_info[1],
            quarantine_categories=quarantine_info[2],
            sanitized_text=None,
        )

    final_text = "".join(ordered_chunks)

    # Guarantee JSONL structural integrity after model span redaction.
    if was_valid_jsonl and not _is_valid_jsonl(final_text):
        return FileSanitizationResult(
            archive_path=archive_path,
            status="quarantined",
            original_bytes=orig_bytes,
            sanitized_bytes=0,
            stage1_redactions=stage1_counts,
            stage2_decisions=dict(sorted(stage2_decisions.items())),
            stage3_redactions=dict(sorted(stage3_redactions.items())),
            stage3_invocations=stage3_invocations,
            stage3_keep_clean_overrides=stage3_overrides,
            quarantine_stage="post_jsonl_validation",
            quarantine_reason="Model span redaction corrupted JSONL syntax; quarantined fail-closed.",
            quarantine_categories=["INVALID_JSONL_AFTER_REDACTION"],
            sanitized_text=None,
        )

    return FileSanitizationResult(
        archive_path=archive_path,
        status="clean",
        original_bytes=orig_bytes,
        sanitized_bytes=len(final_text.encode("utf-8")),
        stage1_redactions=stage1_counts,
        stage2_decisions=dict(sorted(stage2_decisions.items())),
        stage3_redactions=dict(sorted(stage3_redactions.items())),
        stage3_invocations=stage3_invocations,
        stage3_keep_clean_overrides=stage3_overrides,
        sanitized_text=final_text,
    )


def _read_bounded_stream(stream: io.BufferedReader | Any, limit_bytes: int) -> bytes | None:
    """Read stream up to limit_bytes; return None if stream exceeds limit (tar-bomb defense)."""
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = stream.read(65536)
        if not piece:
            break
        total += len(piece)
        if total > limit_bytes:
            return None
        chunks.append(piece)
    return b"".join(chunks)


def _add_tar_bytes(tar: tarfile.TarFile, arcname: str, data: bytes, mtime: int) -> None:
    if not is_safe_archive_path(arcname):
        raise ValueError(f"Refusing unsafe tar member name: {arcname}")
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mtime = mtime
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tar.addfile(info, io.BytesIO(data))


def _iter_input_members(
    input_path: Path, config: PipelineConfig
) -> tuple[list[tuple[str, bytes]], list[dict[str, Any]]]:
    """Safely load text candidate files from an untrusted `.tar.gz` archive or directory."""
    entries: list[tuple[str, bytes]] = []
    skipped: list[dict[str, Any]] = []
    total_uncompressed = 0

    if input_path.is_file():
        with tarfile.open(input_path, mode="r:*") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    skipped.append(
                        {"path": member.name, "reason": "unsafe_non_regular_tar_member"}
                    )
                    continue
                if not is_safe_archive_path(member.name):
                    skipped.append(
                        {"path": member.name, "reason": "unsafe_traversal_path_rejected"}
                    )
                    continue
                if member.size > config.max_file_bytes:
                    skipped.append(
                        {
                            "path": member.name,
                            "reason": f"exceeds_max_file_bytes ({member.size})",
                        }
                    )
                    continue
                remaining_budget = config.max_uncompressed_bytes - total_uncompressed
                if remaining_budget <= 0:
                    raise ValueError(
                        f"Archive exceeded total uncompressed budget ({config.max_uncompressed_bytes} bytes); aborted (decompression bomb defense)."
                    )
                fobj = tf.extractfile(member)
                if fobj is None:
                    skipped.append({"path": member.name, "reason": "unreadable_member"})
                    continue
                raw = _read_bounded_stream(
                    fobj, min(config.max_file_bytes, remaining_budget)
                )
                if raw is None:
                    raise ValueError(
                        f"Archive member {member.name} exceeded safe uncompressed byte limit (decompression bomb defense)."
                    )
                total_uncompressed += len(raw)
                entries.append((member.name, raw))
        return entries, skipped

    if input_path.is_dir():
        for dirpath, dirnames, filenames in os.walk(input_path, followlinks=False):
            dirnames.sort()
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(input_path)
            for fname in sorted(filenames):
                fpath = current_dir / fname
                rel_posix = (rel_dir / fname).as_posix()
                if fpath.is_symlink():
                    skipped.append({"path": rel_posix, "reason": "symlink_skipped"})
                    continue
                size = fpath.stat().st_size
                if size > config.max_file_bytes:
                    skipped.append(
                        {"path": rel_posix, "reason": f"exceeds_max_file_bytes ({size})"}
                    )
                    continue
                if total_uncompressed + size > config.max_uncompressed_bytes:
                    raise ValueError(
                        f"Input directory exceeded total uncompressed budget ({config.max_uncompressed_bytes} bytes)."
                    )
                raw = fpath.read_bytes()
                total_uncompressed += len(raw)
                entries.append((rel_posix, raw))
        return entries, skipped

    raise FileNotFoundError(f"Input path does not exist: {input_path}")


def run_sanitization_pipeline(
    *,
    input_path: Path,
    output_path: Path | None,
    quarantine_dir: Path | None,
    dry_run: bool,
    config: PipelineConfig,
    fast_model: FastDecisionModel | None = None,
    scrub_model: SurgicalScrubModel | None = None,
) -> PipelineReport:
    """Sanitize an uploaded `.tar.gz` archive or directory end-to-end."""
    now = dt.datetime.now(dt.timezone.utc)
    now_iso = now.isoformat().replace("+00:00", "Z")
    fixed_mtime = int(now.timestamp())

    raw_entries, skipped_files = _iter_input_members(input_path, config)

    clean_records: list[dict[str, Any]] = []
    quarantined_records: list[dict[str, Any]] = []
    clean_payloads: list[tuple[str, bytes]] = []

    stage1_totals: Counter[str] = Counter()
    stage2_totals: Counter[str] = Counter()
    stage3_totals: Counter[str] = Counter()
    stage3_invocations_total = 0

    for arcname, raw_bytes in raw_entries:
        if is_probably_binary(raw_bytes):
            skipped_files.append({"path": arcname, "reason": "binary_content_skipped"})
            continue

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            skipped_files.append({"path": arcname, "reason": "binary_content_skipped"})
            continue
        res = sanitize_file_text(
            archive_path=arcname,
            text=text,
            config=config,
            fast_model=fast_model,
            scrub_model=scrub_model,
        )

        stage1_totals.update(res.stage1_redactions)
        stage2_totals.update(res.stage2_decisions)
        stage3_totals.update(res.stage3_redactions)
        stage3_invocations_total += res.stage3_invocations

        meta = {
            "archive_path": res.archive_path,
            "status": res.status,
            "original_bytes": res.original_bytes,
            "sanitized_bytes": res.sanitized_bytes,
            "stage1_redactions": res.stage1_redactions,
            "stage2_decisions": res.stage2_decisions,
            "stage3_redactions": res.stage3_redactions,
            "stage3_invocations": res.stage3_invocations,
            "stage3_keep_clean_overrides": res.stage3_keep_clean_overrides,
        }

        if res.status == "clean" and res.sanitized_text is not None:
            clean_records.append(meta)
            clean_payloads.append((arcname, res.sanitized_text.encode("utf-8")))
        else:
            meta["quarantine_stage"] = res.quarantine_stage
            meta["quarantine_reason"] = res.quarantine_reason
            meta["quarantine_categories"] = res.quarantine_categories
            quarantined_records.append(meta)

    report = PipelineReport(
        pipeline_version=PIPELINE_VERSION,
        created_at=now_iso,
        input_path=str(input_path),
        output_path=str(output_path) if (output_path and not dry_run) else None,
        dry_run=dry_run,
        model_stages_enabled=not config.deterministic_only,
        fast_model=None if config.deterministic_only else config.fast_model_name,
        scrub_model=None if config.deterministic_only else config.scrub_model_name,
        prompt_hashes={
            "fast_decision_system_prompt": _sha256_short(FAST_DECISION_SYSTEM_PROMPT),
            "scrub_span_system_prompt": _sha256_short(SCRUB_SPAN_SYSTEM_PROMPT),
        },
        fast_clean_threshold=config.fast_clean_threshold,
        verify_after_scrub=config.verify_after_scrub,
        clean_files=clean_records,
        quarantined_files=quarantined_records,
        skipped_files=skipped_files,
        stage1_totals=dict(sorted(stage1_totals.items())),
        stage2_totals=dict(sorted(stage2_totals.items())),
        stage3_totals=dict(sorted(stage3_totals.items())),
        stage3_invocations_total=stage3_invocations_total,
    )

    if quarantine_dir is not None and not dry_run:
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        q_manifest = quarantine_dir / "quarantine_manifest.json"
        q_manifest.write_text(
            json.dumps(
                {
                    "created_at": now_iso,
                    "input_path": str(input_path),
                    "quarantined_count": len(quarantined_records),
                    "quarantined_files": quarantined_records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(q_manifest, 0o600)

    if not dry_run:
        if output_path is None:
            raise ValueError("output_path is required when dry_run is False")

        manifest_bytes = (json.dumps(report.to_dict(), indent=2) + "\n").encode("utf-8")

        if output_path.name.endswith((".tar.gz", ".tgz")):
            output_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_out = output_path.with_suffix(output_path.suffix + ".tmp")
            try:
                with tarfile.open(tmp_out, mode="w:gz", compresslevel=6) as tf:
                    for arcname, payload in clean_payloads:
                        _add_tar_bytes(tf, arcname, payload, fixed_mtime)
                    _add_tar_bytes(
                        tf, "sanitization_manifest.json", manifest_bytes, fixed_mtime
                    )
                os.chmod(tmp_out, 0o600)
                tmp_out.replace(output_path)
            except Exception:
                tmp_out.unlink(missing_ok=True)
                raise
        else:
            output_path.mkdir(parents=True, exist_ok=True)
            for arcname, payload in clean_payloads:
                if not is_safe_archive_path(arcname):
                    continue
                dest = output_path / arcname
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
                os.chmod(dest, 0o600)
            manifest_file = output_path / "sanitization_manifest.json"
            manifest_file.write_bytes(manifest_bytes)
            os.chmod(manifest_file, 0o600)

    return report
