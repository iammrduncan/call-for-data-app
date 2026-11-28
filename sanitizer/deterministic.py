"""Stage 1: Static deterministic secret & PII scrubbing.

Reuses the shared contributor secret-redaction rules from `cli/scrubber.py` and
adds deeper server-side deterministic PII, internal infrastructure, payment-card
(Luhn-verified), government-ID, phone, email, and OS home-path redactions.
"""

from __future__ import annotations

import dataclasses
import re
import sys
from collections import Counter
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CLI_DIR = _REPO_ROOT / "cli"
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

from scrubber import (  # noqa: E402
    REDACTED_PREFIX,
    RedactionFinding,
    ScrubResult,
    _LineCounter,
    _has_escape_aware_boundary,
    is_probably_binary,
    scrub_text,
    summarize_findings,
)

# JSON-escape-aware boundary (handles literal \n, \r, \t, \b, \f, \uXXXX inside .jsonl strings
# without consuming the escape letter itself).
_TS = r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9_\\]))"
_DET_TS_FORBIDDEN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_\\"
)
_IP_START_FORBIDDEN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.\\"
)

# Email addresses (preserves RFC 2606 example/test domains only if opted out; by default redacts all personal emails)
EMAIL_RE = re.compile(
    r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9._%+\\-]))"
    r"([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})"
    r"(?!(?:[A-Za-z0-9_%+-]|\.[A-Za-z0-9]))"
)

SAFE_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "invalid",
    "localhost",
    "users.noreply.github.com",
}

# Common PyTorch / NumPy / Python attributes & decorators that look like
# `<lhs>@<obj>.<attr>` in unspaced matrix multiplication (`A@B.float()`, `x@w.dtype`).
_NON_EMAIL_CODE_ATTRS = frozenset(
    {
        "float",
        "half",
        "double",
        "int",
        "long",
        "bool",
        "bfloat16",
        "float16",
        "float32",
        "float64",
        "contiguous",
        "transpose",
        "reshape",
        "view",
        "shape",
        "dtype",
        "device",
        "ndim",
        "size",
        "stride",
        "strides",
        "data",
        "grad",
        "numel",
        "item",
        "numpy",
        "detach",
        "clone",
        "copy",
        "cuda",
        "cpu",
        "squeeze",
        "unsqueeze",
        "permute",
        "flatten",
        "matmul",
        "fixture",
        "mark",
        "jit",
        "autotune",
        "heuristics",
        "param",
        "parametrize",
    }
)

# Public forge SSH remote user@host prefixes (e.g. git@github.com:org/repo.git)
_PUBLIC_GIT_SSH_HOSTS = frozenset(
    {
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "ssh.github.com",
    }
)

# Private RFC1918 IPv4 addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x).
# Leading boundary verified via `_has_escape_aware_boundary` to preserve C prefix scanning.
PRIVATE_IPV4_RE = re.compile(
    r"(?:"
    r"10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|"
    r"192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r")"
    r"(?!(?:[A-Za-z0-9]|\.\d))"
)

# Version-context prefix used to avoid redacting 4-part version strings like `cuda 10.2.89.1`
_VERSION_PREFIX_RE = re.compile(
    r"(?i)\b(?:cuda|cudnn|rocm|hip|sycl|triton|llvm|clang|gcc|cmake|"
    r"driver|toolkit|sdk|release|version|ver|build|windows|macos)\s*[-:=]?\s*$"
)

# Fast literal-dot pre-check before running full INTERNAL_HOST_RE across large files.
_INTERNAL_HOST_TLD_RE = re.compile(
    r"\.(?:internal|corp|intranet|lan|localdomain|ts\.net)(?!(?:[A-Za-z0-9-]|\.[A-Za-z0-9]))",
    re.IGNORECASE,
)

# Internal corporate / tailnet hostnames (e.g., prod-db.corp.acme.internal, box.tail1234.ts.net)
INTERNAL_HOST_RE = re.compile(
    r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9.\\-]))"
    r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*"
    r"\.(?:internal|corp|intranet|lan|localdomain|ts\.net))"
    r"(?!(?:[A-Za-z0-9-]|\.[A-Za-z0-9]))",
    re.IGNORECASE,
)

# Contextual US SSN / government ID pattern (leading boundary checked at match time)
SSN_CONTEXT_RE = re.compile(
    r"(?i)((?:ssn|social[_ -]?security(?:[_ -]?number)?|tax[_ -]?id|tin)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)(\d{3}-\d{2}-\d{4})"
)

# Contextual phone numbers (E.164 or North American / international formatted)
PHONE_CONTEXT_RE = re.compile(
    r"(?i)((?:phone|mobile|cell|tel|telephone|whatsapp|contact[_ -]?number)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)"
    r"(\+?\d[\d\s().-]{7,18}\d)"
)

# Candidate payment card numbers (13-19 digits separated by optional spaces or dashes, Luhn-verified).
# Excludes `.` in lookbehind and `.\d` in lookahead so high-precision JSON floats like
# `45.4025556364076` are never mistaken for card numbers.
CARD_CANDIDATE_RE = re.compile(
    r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9_.\\-]))"
    r"((?:\d[ -]?){12,18}\d)"
    r"(?!(?:[A-Za-z0-9_-]|\.\d))"
)


def passes_luhn(digits: str) -> bool:
    """Return True if digit string satisfies the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000
    if len(set(digits)) <= 2:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _looks_like_card_prefix(digits: str) -> bool:
    """Check standard major card IIN prefixes (Visa, Mastercard, Amex, Discover)."""
    if digits.startswith("4") and len(digits) in (13, 16, 19):
        return True
    if len(digits) == 16 and (
        51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720
    ):
        return True
    if len(digits) == 15 and digits[:2] in ("34", "37"):
        return True
    if len(digits) == 16 and (
        digits.startswith("6011") or digits.startswith("65")
    ):
        return True
    return False


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


@dataclasses.dataclass
class DeterministicOptions:
    anonymize_home: bool = True
    redact_emails: bool = True
    redact_private_ips: bool = True
    redact_internal_hosts: bool = True
    redact_payment_cards: bool = True
    redact_pii_context: bool = True
    allow_example_emails: bool = False


def run_deterministic_scrub(
    text: str,
    *,
    path: Path | None = None,
    options: DeterministicOptions | None = None,
) -> ScrubResult:
    """Run Stage 1 static deterministic secret + PII scrubbing."""
    opts = options or DeterministicOptions()

    # Step 1A: Run shared secret/credential/env/PEM/entropy scrubber from cli/scrubber.py.
    base = scrub_text(text, path=path, anonymize_home=opts.anonymize_home)
    current = base.text
    counts: Counter[str] = Counter(base.counts)
    findings: list[RedactionFinding] = list(base.findings)

    # Step 1B: Redact email addresses
    if opts.redact_emails and "@" in current:
        email_lc = _LineCounter(current)

        def _email_repl(m: re.Match[str]) -> str:
            addr = m.group(1)
            local_part, domain = addr.rsplit("@", 1)
            domain_lower = domain.lower()
            tld = domain_lower.rsplit(".", 1)[-1]
            if opts.allow_example_emails and domain_lower in SAFE_EMAIL_DOMAINS:
                return addr
            # Preserve diff/code decorator lines like `+@torch.compile` or `135-@app.callback`
            if (
                not local_part
                or local_part[-1] in ("+", "-")
                or not any(ch.isalnum() for ch in local_part)
            ):
                return addr
            # Preserve public git SSH remotes (e.g. git@github.com:org/repo.git)
            if local_part.lower() == "git" and domain_lower in _PUBLIC_GIT_SSH_HOSTS:
                return addr
            # Preserve unspaced Python matrix multiplication / code expressions
            # (e.g. A@B.float(), q@k.to(device), x@w.dtype)
            if tld in _NON_EMAIL_CODE_ATTRS:
                return addr
            if m.end() < len(current) and current[m.end()] == "(":
                return addr
            counts["EMAIL"] += 1
            findings.append(
                RedactionFinding(rule="EMAIL", line=email_lc.line_at(m.start()))
            )
            return "[REDACTED:EMAIL]"

        current = EMAIL_RE.sub(_email_repl, current)

    # Step 1C: Redact Luhn-verified payment card numbers
    if opts.redact_payment_cards:
        card_lc = _LineCounter(current)

        def _card_repl(m: re.Match[str]) -> str:
            raw = m.group(1)
            digits = re.sub(r"[ -]", "", raw)
            if not _looks_like_card_prefix(digits) or not passes_luhn(digits):
                return raw
            counts["PAYMENT_CARD"] += 1
            findings.append(
                RedactionFinding(
                    rule="PAYMENT_CARD", line=card_lc.line_at(m.start())
                )
            )
            return "[REDACTED:PAYMENT_CARD]"

        current = CARD_CANDIDATE_RE.sub(_card_repl, current)

    # Step 1D: Redact contextual SSN / phone numbers
    if opts.redact_pii_context:
        ssn_lc = _LineCounter(current)
        ssn_src = current

        def _ssn_repl(m: re.Match[str]) -> str:
            if not _has_escape_aware_boundary(ssn_src, m.start(), _DET_TS_FORBIDDEN):
                return m.group(0)
            counts["GOV_ID"] += 1
            findings.append(
                RedactionFinding(rule="GOV_ID", line=ssn_lc.line_at(m.start()))
            )
            return f"{m.group(1)}[REDACTED:GOV_ID]"

        current = SSN_CONTEXT_RE.sub(_ssn_repl, current)

        phone_lc = _LineCounter(current)
        phone_src = current

        def _phone_repl(m: re.Match[str]) -> str:
            if not _has_escape_aware_boundary(phone_src, m.start(), _DET_TS_FORBIDDEN):
                return m.group(0)
            val = m.group(2)
            if val.startswith(REDACTED_PREFIX):
                return m.group(0)
            digit_count = sum(ch.isdigit() for ch in val)
            if digit_count < 10 or digit_count > 15:
                return m.group(0)
            counts["PHONE"] += 1
            findings.append(
                RedactionFinding(rule="PHONE", line=phone_lc.line_at(m.start()))
            )
            return f"{m.group(1)}[REDACTED:PHONE]"

        current = PHONE_CONTEXT_RE.sub(_phone_repl, current)

    # Step 1E: Redact internal corporate / Tailscale hostnames
    if opts.redact_internal_hosts and _INTERNAL_HOST_TLD_RE.search(current):
        host_lc = _LineCounter(current)

        def _host_repl(m: re.Match[str]) -> str:
            counts["INTERNAL_HOST"] += 1
            findings.append(
                RedactionFinding(
                    rule="INTERNAL_HOST", line=host_lc.line_at(m.start())
                )
            )
            return "[REDACTED:INTERNAL_HOST]"

        current = INTERNAL_HOST_RE.sub(_host_repl, current)

    # Step 1F: Redact private RFC1918 IPv4 addresses
    if opts.redact_private_ips:
        ip_lc = _LineCounter(current)
        ip_src = current

        def _ip_repl(m: re.Match[str]) -> str:
            if not _has_escape_aware_boundary(ip_src, m.start(), _IP_START_FORBIDDEN):
                return m.group(0)
            ip = m.group(0)
            if ip.startswith("10."):
                prefix = ip_src[max(0, m.start() - 24) : m.start()]
                if _VERSION_PREFIX_RE.search(prefix):
                    return ip
            counts["PRIVATE_IP"] += 1
            findings.append(
                RedactionFinding(rule="PRIVATE_IP", line=ip_lc.line_at(m.start()))
            )
            return "[REDACTED:PRIVATE_IP]"

        current = PRIVATE_IPV4_RE.sub(_ip_repl, current)

    return ScrubResult(text=current, counts=counts, findings=findings)


__all__ = [
    "DeterministicOptions",
    "RedactionFinding",
    "ScrubResult",
    "is_probably_binary",
    "passes_luhn",
    "run_deterministic_scrub",
    "summarize_findings",
]
