#!/usr/bin/env python3
"""Call for Data — Multi-Stage Offline Data Sanitizer CLI.

Runs 3 stages against uploaded archives/directories before post-training:
  Stage 1: Static deterministic scrubbing (secrets, credentials, PII, internal hosts, paths)
  Stage 2: Fast decision model triage (default: clef-flash) -> CLEAN / NEEDS_REDACTION / QUARANTINE
  Stage 3: Small model surgical scrubbing (default: inkling-2-mini) -> exact span redaction + fail-closed quarantine
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_SAN_DIR = Path(__file__).resolve().parent
if str(_SAN_DIR) not in sys.path:
    sys.path.insert(0, str(_SAN_DIR))

from deterministic import DeterministicOptions  # noqa: E402
from models import (  # noqa: E402
    FastDecisionModel,
    ModelEndpointConfig,
    OpenAICompatibleChatClient,
    SurgicalScrubModel,
)
from pipeline import (  # noqa: E402
    PIPELINE_VERSION,
    PipelineConfig,
    PipelineReport,
    run_sanitization_pipeline,
)


def print_summary(report: PipelineReport, stream: Any = None) -> None:
    out = stream or sys.stdout
    mode = "DRY RUN" if report.dry_run else "SANITIZED"
    stages = (
        f"Stage 1 (Deterministic) + Stage 2 ({report.fast_model}) + Stage 3 ({report.scrub_model})"
        if report.model_stages_enabled
        else "Stage 1 (Deterministic ONLY)"
    )
    print(f"\n=== Call for Data Sanitizer v{report.pipeline_version} — {mode} ===", file=out)
    print(f"Stages           : {stages}", file=out)
    print(f"Clean files      : {len(report.clean_files)}", file=out)
    print(f"Quarantined files: {len(report.quarantined_files)}", file=out)
    print(f"Skipped files    : {len(report.skipped_files)}", file=out)

    print(f"\nStage 1 deterministic redactions: {sum(report.stage1_totals.values())}", file=out)
    for rule, count in report.stage1_totals.items():
        print(f"  - {rule}: {count}", file=out)

    if report.model_stages_enabled:
        print("\nStage 2 fast decision decisions:", file=out)
        for label, count in report.stage2_totals.items():
            print(f"  - {label}: {count}", file=out)

        print(
            f"\nStage 3 surgical scrubber invocations: {report.stage3_invocations_total} "
            f"(spans redacted: {sum(report.stage3_totals.values())})",
            file=out,
        )
        for cat, count in report.stage3_totals.items():
            print(f"  - {cat}: {count}", file=out)

    if report.quarantined_files:
        print("\nQuarantined files (excluded from clean output):", file=out)
        for q in report.quarantined_files:
            print(
                f"  - {q['archive_path']} [{q.get('quarantine_stage')}]: "
                f"{q.get('quarantine_reason')}",
                file=out,
            )

    if report.output_path and not report.dry_run:
        print(f"\nClean sanitized output written to: {report.output_path}", file=out)


def _load_json_config(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfd-sanitize",
        description=(
            "Three-stage sensitive-data sanitizer combining static deterministic rules, "
            "fast decision triage (Clef Flash), and small-model surgical span scrubbing "
            "(Inkling 2 Mini) with fail-closed quarantine."
        ),
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        required=True,
        help="Input `.tar.gz` submission archive or directory to sanitize.",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Output clean `.tar.gz` archive or directory (required unless --dry-run).",
    )
    parser.add_argument(
        "--quarantine-dir",
        type=Path,
        default=None,
        help="Optional directory to write `quarantine_manifest.json` for quarantined files.",
    )
    parser.add_argument(
        "--report-json",
        type=Path,
        default=None,
        help="Optional path to write full structured sanitization audit report JSON (no raw secrets).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional JSON config file (see sanitizer/config.example.json).",
    )
    parser.add_argument(
        "--deterministic-only",
        action="store_true",
        help="Run Stage 1 static deterministic scrubbing only (skip Stage 2/3 LLM endpoints).",
    )
    parser.add_argument(
        "--fast-model",
        default=None,
        help="Stage 2 fast decision model name (default: clef-flash or SANITIZER_FAST_MODEL).",
    )
    parser.add_argument(
        "--fast-endpoint",
        default=None,
        help="OpenAI-compatible base URL for Stage 2 model (or SANITIZER_FAST_ENDPOINT).",
    )
    parser.add_argument(
        "--fast-api-key-env",
        default=None,
        help="Env var name containing Stage 2 bearer API key (default: SANITIZER_FAST_API_KEY).",
    )
    parser.add_argument(
        "--scrub-model",
        default=None,
        help="Stage 3 surgical scrubbing model name (default: inkling-2-mini or SANITIZER_SCRUB_MODEL).",
    )
    parser.add_argument(
        "--scrub-endpoint",
        default=None,
        help="OpenAI-compatible base URL for Stage 3 model (or SANITIZER_SCRUB_ENDPOINT).",
    )
    parser.add_argument(
        "--scrub-api-key-env",
        default=None,
        help="Env var name containing Stage 3 bearer API key (default: SANITIZER_SCRUB_API_KEY).",
    )
    parser.add_argument(
        "--fast-clean-threshold",
        type=float,
        default=None,
        help="Minimum Stage 2 CLEAN confidence before skipping Stage 3 (default: 0.85).",
    )
    parser.add_argument(
        "--verify-after-scrub",
        action="store_true",
        help="Re-run Stage 2 fast decision model after Stage 3 redaction; quarantine if still flagged.",
    )
    parser.add_argument(
        "--chunk-chars",
        type=int,
        default=None,
        help="Target character size per model triage chunk (default: 4000).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Parallel chunk worker threads for model calls (default: 4).",
    )
    parser.add_argument(
        "--max-file-mb",
        type=int,
        default=None,
        help="Maximum uncompressed bytes in MiB allowed per individual file (default: 64 MiB).",
    )
    parser.add_argument(
        "--max-uncompressed-mb",
        type=int,
        default=None,
        help="Maximum total uncompressed bytes allowed from input archive (default: 20480 MiB).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run all configured stages and print/write report without writing --output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {PIPELINE_VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    cfg_file = _load_json_config(args.config)

    if not args.dry_run and args.output is None:
        print("Error: --output is required unless --dry-run is set.", file=sys.stderr)
        return 2

    deterministic_only = bool(
        args.deterministic_only or cfg_file.get("deterministic_only", False)
    )

    fast_model_name = (
        args.fast_model
        or os.environ.get("SANITIZER_FAST_MODEL")
        or cfg_file.get("fast_model", {}).get("model")
        or "clef-flash"
    )
    fast_endpoint = (
        args.fast_endpoint
        or os.environ.get("SANITIZER_FAST_ENDPOINT")
        or cfg_file.get("fast_model", {}).get("endpoint")
        or ""
    )
    fast_api_key_env = (
        args.fast_api_key_env
        or cfg_file.get("fast_model", {}).get("api_key_env")
        or "SANITIZER_FAST_API_KEY"
    )

    scrub_model_name = (
        args.scrub_model
        or os.environ.get("SANITIZER_SCRUB_MODEL")
        or cfg_file.get("scrub_model", {}).get("model")
        or "inkling-2-mini"
    )
    scrub_endpoint = (
        args.scrub_endpoint
        or os.environ.get("SANITIZER_SCRUB_ENDPOINT")
        or cfg_file.get("scrub_model", {}).get("endpoint")
        or ""
    )
    scrub_api_key_env = (
        args.scrub_api_key_env
        or cfg_file.get("scrub_model", {}).get("api_key_env")
        or "SANITIZER_SCRUB_API_KEY"
    )

    fast_threshold = (
        args.fast_clean_threshold
        if args.fast_clean_threshold is not None
        else float(cfg_file.get("fast_clean_threshold", 0.85))
    )
    chunk_chars = (
        args.chunk_chars
        if args.chunk_chars is not None
        else int(cfg_file.get("chunk_chars", 4000))
    )
    workers = (
        args.workers
        if args.workers is not None
        else int(cfg_file.get("workers", 4))
    )
    max_file_mb = (
        args.max_file_mb
        if args.max_file_mb is not None
        else int(cfg_file.get("max_file_mb", 64))
    )
    max_uncompressed_mb = (
        args.max_uncompressed_mb
        if args.max_uncompressed_mb is not None
        else int(cfg_file.get("max_uncompressed_mb", 20480))
    )
    verify_after_scrub = bool(
        args.verify_after_scrub or cfg_file.get("verify_after_scrub", False)
    )

    fast_model: FastDecisionModel | None = None
    scrub_model: SurgicalScrubModel | None = None

    if not deterministic_only:
        if not fast_endpoint or not scrub_endpoint:
            print(
                "Error: Both --fast-endpoint (Clef Flash) and --scrub-endpoint (Inkling 2 Mini) "
                "are required unless --deterministic-only is passed.",
                file=sys.stderr,
            )
            return 2

        fast_client = OpenAICompatibleChatClient(
            ModelEndpointConfig(
                model=fast_model_name,
                endpoint=fast_endpoint,
                api_key_env=fast_api_key_env,
                timeout_seconds=float(
                    cfg_file.get("fast_model", {}).get("timeout_seconds", 30.0)
                ),
                max_tokens=int(cfg_file.get("fast_model", {}).get("max_tokens", 512)),
            )
        )
        scrub_client = OpenAICompatibleChatClient(
            ModelEndpointConfig(
                model=scrub_model_name,
                endpoint=scrub_endpoint,
                api_key_env=scrub_api_key_env,
                timeout_seconds=float(
                    cfg_file.get("scrub_model", {}).get("timeout_seconds", 60.0)
                ),
                max_tokens=int(cfg_file.get("scrub_model", {}).get("max_tokens", 1536)),
            )
        )
        fast_model = FastDecisionModel(fast_client)
        scrub_model = SurgicalScrubModel(scrub_client)

    pipeline_config = PipelineConfig(
        deterministic_only=deterministic_only,
        fast_model_name=fast_model_name,
        scrub_model_name=scrub_model_name,
        fast_clean_threshold=fast_threshold,
        verify_after_scrub=verify_after_scrub,
        chunk_chars=chunk_chars,
        workers=workers,
        max_file_bytes=max_file_mb * 1024 * 1024,
        max_uncompressed_bytes=max_uncompressed_mb * 1024 * 1024,
        deterministic_options=DeterministicOptions(),
    )

    try:
        report = run_sanitization_pipeline(
            input_path=args.input,
            output_path=args.output,
            quarantine_dir=args.quarantine_dir,
            dry_run=args.dry_run,
            config=pipeline_config,
            fast_model=fast_model,
            scrub_model=scrub_model,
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

    print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
