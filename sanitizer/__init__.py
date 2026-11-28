"""Multi-stage sensitive-data sanitizer for Call for Data submissions.

Pipeline stages:
  1. Static deterministic checks (secrets, credentials, PII, internal hosts, paths)
  2. Fast decision model triage (e.g., Clef Flash) -> CLEAN / NEEDS_REDACTION / QUARANTINE
  3. Small surgical scrubbing model (e.g., Inkling 2 Mini) -> exact span redaction + verification
"""

__version__ = "1.0.0"
