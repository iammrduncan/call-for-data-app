"""Secret scanning and redaction engine for Call for Data submissions.

Zero third-party dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import dataclasses
import math
import re
from collections import Counter
from pathlib import Path
from typing import Iterable

REDACTED_PREFIX = "[REDACTED:"


@dataclasses.dataclass
class RedactionFinding:
    rule: str
    line: int
    count: int = 1


@dataclasses.dataclass
class ScrubResult:
    text: str
    counts: Counter[str]
    findings: list[RedactionFinding]

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


# Placeholder values that should not be flagged by contextual assignment rules.
PLACEHOLDER_VALUES = {
    "",
    "null",
    "none",
    "true",
    "false",
    "undefined",
    "changeme",
    "change_me",
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_token_here",
    "your-token-here",
    "dummy",
    "test",
    "localhost",
}

PLACEHOLDER_PREFIXES = (
    "[REDACTED:",
    "REPLACE_WITH_",
    "YOUR_",
    "<YOUR_",
    "${",
    "$ENV",
    "process.env.",
    "os.environ",
    "env.",
)


# JSON-escape-aware token boundaries: inside .jsonl strings, lines often start
# right after literal `\n`, `\r`, or `\t` (where `n`/`r`/`t` would defeat `\b`).
_TS = r"(?:(?<=\\[nrt])|(?<![A-Za-z0-9_-]))"
_TE = r"(?![A-Za-z0-9_-])"
_TE_ALNUM = r"(?![A-Za-z0-9])"

# Provider-specific and structural patterns (ordered most-specific first).
PATTERN_RULES: list[tuple[str, re.Pattern[str], str]] = [
    # Multi-line PEM private keys (literal newlines)
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # JSON-escaped multi-line PEM private keys inside .jsonl / .json strings
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|[^\"])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Anthropic API keys
    (
        "ANTHROPIC_KEY",
        re.compile(rf"{_TS}sk-ant-(?:api\d{{2}}-|admin\d{{2}}-)?[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:ANTHROPIC_KEY]",
    ),
    # OpenAI API keys (modern sk-proj- / sk-svcacct- and legacy sk-...)
    (
        "OPENAI_KEY",
        re.compile(rf"{_TS}sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        "OPENAI_KEY",
        re.compile(rf"{_TS}sk-[A-Za-z0-9]{{20,}}(?:T3BlbkFJ[A-Za-z0-9]{{10,}})?{_TE_ALNUM}"),
        "[REDACTED:OPENAI_KEY]",
    ),
    # GitHub personal access tokens & fine-grained PATs
    (
        "GITHUB_TOKEN",
        re.compile(rf"{_TS}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(rf"{_TS}github_pat_[A-Za-z0-9_]{{22,}}(?![A-Za-z0-9_])"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    # AWS access key IDs
    (
        "AWS_ACCESS_KEY",
        re.compile(rf"{_TS}(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{{16}}{_TE_ALNUM}"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    # Google / GCP API keys & OAuth tokens
    (
        "GCP_API_KEY",
        re.compile(rf"{_TS}AIza[0-9A-Za-z_-]{{35}}{_TE}"),
        "[REDACTED:GCP_API_KEY]",
    ),
    (
        "GCP_OAUTH_TOKEN",
        re.compile(rf"{_TS}ya29\.[0-9A-Za-z_-]{{20,}}{_TE}"),
        "[REDACTED:GCP_OAUTH_TOKEN]",
    ),
    # Hugging Face tokens
    (
        "HUGGINGFACE_TOKEN",
        re.compile(rf"{_TS}hf_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:HUGGINGFACE_TOKEN]",
    ),
    # Stripe keys
    (
        "STRIPE_KEY",
        re.compile(rf"{_TS}(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{{16,}}{_TE_ALNUM}"),
        "[REDACTED:STRIPE_KEY]",
    ),
    # Slack tokens & webhooks
    (
        "SLACK_TOKEN",
        re.compile(rf"{_TS}xox[baprs]-[0-9A-Za-z-]{{10,}}{_TE}"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        "SLACK_WEBHOOK",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
        ),
        "[REDACTED:SLACK_WEBHOOK]",
    ),
    # Discord webhooks
    (
        "DISCORD_WEBHOOK",
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
        ),
        "[REDACTED:DISCORD_WEBHOOK]",
    ),
    # Package registry & AI inference provider tokens
    (
        "NPM_TOKEN",
        re.compile(rf"{_TS}npm_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:NPM_TOKEN]",
    ),
    (
        "PYPI_TOKEN",
        re.compile(rf"{_TS}pypi-AgEI[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:PYPI_TOKEN]",
    ),
    (
        "GROQ_KEY",
        re.compile(rf"{_TS}gsk_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:GROQ_KEY]",
    ),
    (
        "XAI_KEY",
        re.compile(rf"{_TS}xai-[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:XAI_KEY]",
    ),
    (
        "REPLICATE_TOKEN",
        re.compile(rf"{_TS}r8_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:REPLICATE_TOKEN]",
    ),
    (
        "CLOUDFLARE_TOKEN",
        re.compile(rf"{_TS}cfut_[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:CLOUDFLARE_TOKEN]",
    ),
    # JSON Web Tokens (3 base64url segments starting with eyJ)
    (
        "JWT_TOKEN",
        re.compile(
            rf"{_TS}eyJ[A-Za-z0-9_-]{{10,}}\.eyJ[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}}{_TE}"
        ),
        "[REDACTED:JWT_TOKEN]",
    ),
]

# Credential-bearing URLs (e.g., postgres://user:pass@host, https://user:token@host)
CREDENTIAL_URL_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:/@\"'\\<>]+):([^\s/@\"'\\<>]+)@"
)

# HTTP Authorization / API-key headers (supports normal and JSON-escaped strings)
AUTH_HEADER_RE = re.compile(
    rf"(?i)({_TS}(?:authorization|proxy-authorization)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{{10,}})"
)

X_API_KEY_HEADER_RE = re.compile(
    rf"(?i)({_TS}(?:x-api-key|x-auth-token|x-upload-token)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)([A-Za-z0-9._~+/=-]{{12,}})"
)

# Contextual secret key-value assignments across .env, shell, YAML, TOML, JSON, and code.
SENSITIVE_KEY_NAMES = (
    r"(?:[A-Za-z0-9_.-]*?"
    r"(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?key(?:[_-]?id)?|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|"
    r"password|passwd|client[_-]?secret|signing[_-]?(?:key|secret)|"
    r"webhook[_-]?secret|cloudflare[_-]?(?:api[_-]?)?token|cf[_-]?api[_-]?(?:key|token)|"
    r"r2[_-]?(?:access[_-]?key[_-]?id|secret[_-]?access[_-]?key)|"
    r"turnstile[_-]?secret[_-]?key|admin[_-]?api[_-]?token|"
    r"bearer[_-]?token|session[_-]?secret|jwt[_-]?secret|hf[_-]?token|wandb[_-]?api[_-]?key))"
)

# Matches quoted (including JSON-escaped \") values for sensitive keys.
CONTEXTUAL_QUOTED_RE = re.compile(
    rf"(?i)({_TS}(?:\\?[\"'])?{SENSITIVE_KEY_NAMES}(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"']))([^\"'\r\n\\]{{8,}})((?:\\?[\"']))"
)

# Matches unquoted values for sensitive keys (e.g. export MY_API_KEY=secret12345 or --api-key secret12345).
CONTEXTUAL_UNQUOTED_RE = re.compile(
    rf"(?i)({_TS}{SENSITIVE_KEY_NAMES}\s*=\s*)([^\s\"'#,;\\}}{{}}()<>]{{8,}})"
)

CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(--(?:api-key|apikey|token|auth-token|secret|password|passwd|access-key|secret-key)(?:=|\s+))([^\s\"'\\]{8,})"
)

# .env line matcher: optional `export `, key name, `=`, value
ENV_ASSIGNMENT_RE = re.compile(
    r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(.+?)\s*$"
)

# High-entropy opaque token fallback (used inside quoted strings or env-like contexts).
HIGH_ENTROPY_CANDIDATE_RE = re.compile(
    r"(?:(?<=\\[nrt])|(?<![A-Za-z0-9_/-]))([A-Za-z0-9+/_-]{32,})(?![A-Za-z0-9_/-])"
)
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# OS home-directory anonymization patterns (opt-in via --anonymize-home).
HOME_PATH_PATTERNS = [
    (re.compile(r"/home/[A-Za-z0-9._-]+(?=/|$|[\s\"'\\:,)])"), "/home/user"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+(?=/|$|[\s\"'\\:,)])"), "/Users/user"),
    (re.compile(r"C:\\\\Users\\\\[A-Za-z0-9._-]+"), r"C:\\Users\\user"),
    (re.compile(r"C:\\Users\\[A-Za-z0-9._-]+"), r"C:\Users\user"),
]

ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def is_strict_env_file(path: Path) -> bool:
    """Return True if path is a real .env file (e.g., .env, .env.local, .env.production)."""
    name = path.name.lower()
    if name == ".env":
        return True
    if name.startswith(".env."):
        return not any(name.endswith(sfx) for sfx in ENV_EXAMPLE_SUFFIXES)
    return False


def _is_placeholder(value: str) -> bool:
    stripped = value.strip().strip("\"'")
    lower = stripped.lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    if any(stripped.startswith(p) for p in PLACEHOLDER_PREFIXES):
        return True
    if stripped.startswith("$") and len(stripped) < 40 and " " not in stripped:
        return True
    return False


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    freq = Counter(token)
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _char_classes(token: str) -> int:
    classes = 0
    if any("a" <= c <= "z" for c in token):
        classes += 1
    if any("A" <= c <= "Z" for c in token):
        classes += 1
    if any("0" <= c <= "9" for c in token):
        classes += 1
    if any(c in "+/_-=" for c in token):
        classes += 1
    return classes


def _is_high_entropy_secret(token: str) -> bool:
    if len(token) < 32 or len(token) > 256:
        return False
    if token.startswith("REDACTED") or _is_placeholder(token):
        return False
    # Skip standard git SHAs (40-char hex), MD5/SHA256 digests, and UUIDs.
    if HEX_ONLY_RE.match(token) or UUID_RE.match(token):
        return False
    # Skip path-like segments or snake_case identifiers with many underscores.
    if "/" in token and token.count("/") >= 2:
        return False
    if token.count("_") >= 4 and token.islower():
        return False
    if _char_classes(token) < 3:
        return False
    # Must contain at least one digit to avoid normal PascalCase/camelCase symbol names.
    if not any(c.isdigit() for c in token):
        return False
    return shannon_entropy(token) >= 4.4


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _scrub_env_file_lines(
    text: str,
    counts: Counter[str],
    findings: list[RedactionFinding],
) -> str:
    out_lines: list[str] = []
    for idx, line in enumerate(text.splitlines(keepends=True), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue

        line_ending = ""
        if line.endswith("\r\n"):
            body = line[:-2]
            line_ending = "\r\n"
        elif line.endswith("\n"):
            body = line[:-1]
            line_ending = "\n"
        else:
            body = line

        match = ENV_ASSIGNMENT_RE.match(body)
        if not match:
            out_lines.append(line)
            continue

        prefix, raw_value = match.group(1), match.group(2)
        unquoted = raw_value.strip()
        if not unquoted or unquoted in ('""', "''") or unquoted.startswith(REDACTED_PREFIX):
            out_lines.append(line)
            continue

        # Preserve quote style if quoted, replace inner value completely.
        if (
            len(unquoted) >= 2
            and unquoted[0] == unquoted[-1]
            and unquoted[0] in ('"', "'")
        ):
            q = unquoted[0]
            replaced = f"{prefix}{q}[REDACTED:ENV_SECRET]{q}{line_ending}"
        else:
            replaced = f"{prefix}[REDACTED:ENV_SECRET]{line_ending}"

        counts["ENV_SECRET"] += 1
        findings.append(RedactionFinding(rule="ENV_SECRET", line=idx))
        out_lines.append(replaced)

    return "".join(out_lines)


def scrub_text(
    text: str,
    *,
    path: Path | None = None,
    anonymize_home: bool = False,
) -> ScrubResult:
    """Redact all detected secrets from text without mutating original files."""
    counts: Counter[str] = Counter()
    findings: list[RedactionFinding] = []
    current = text

    # 1. Strict .env file mode redacts every value on KEY=VALUE lines first.
    if path is not None and is_strict_env_file(path):
        current = _scrub_env_file_lines(current, counts, findings)

    # 2. Provider & structural patterns (PEM keys, Anthropic/OpenAI/GitHub/AWS/GCP/HF/JWT/etc.)
    for rule_name, regex, replacement in PATTERN_RULES:
        def _repl(m: re.Match[str], rname: str = rule_name, rep: str = replacement) -> str:
            counts[rname] += 1
            findings.append(
                RedactionFinding(rule=rname, line=_line_number_at(current, m.start()))
            )
            return rep

        current = regex.sub(_repl, current)

    # 3. Credential-bearing URLs (postgres://user:pass@host, https://user:tok@host)
    def _url_repl(m: re.Match[str]) -> str:
        password = m.group(3)
        if password.startswith(REDACTED_PREFIX) or _is_placeholder(password):
            return m.group(0)
        counts["URL_CREDENTIAL"] += 1
        findings.append(
            RedactionFinding(
                rule="URL_CREDENTIAL", line=_line_number_at(current, m.start())
            )
        )
        return f"{m.group(1)}{m.group(2)}:[REDACTED:URL_CREDENTIAL]@"

    current = CREDENTIAL_URL_RE.sub(_url_repl, current)

    # 4. Authorization / API key headers
    def _auth_repl(m: re.Match[str]) -> str:
        val = m.group(2)
        if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
            return m.group(0)
        counts["AUTH_HEADER"] += 1
        findings.append(
            RedactionFinding(
                rule="AUTH_HEADER", line=_line_number_at(current, m.start())
            )
        )
        return f"{m.group(1)}[REDACTED:AUTH_HEADER]"

    current = AUTH_HEADER_RE.sub(_auth_repl, current)
    current = X_API_KEY_HEADER_RE.sub(_auth_repl, current)

    # 5. Contextual sensitive key assignments (quoted, JSON-escaped, unquoted, CLI flags)
    def _ctx_quoted_repl(m: re.Match[str]) -> str:
        val = m.group(2)
        if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
            return m.group(0)
        counts["CONTEXTUAL_SECRET"] += 1
        findings.append(
            RedactionFinding(
                rule="CONTEXTUAL_SECRET", line=_line_number_at(current, m.start())
            )
        )
        return f"{m.group(1)}[REDACTED:CONTEXTUAL_SECRET]{m.group(3)}"

    current = CONTEXTUAL_QUOTED_RE.sub(_ctx_quoted_repl, current)

    def _ctx_unquoted_repl(m: re.Match[str]) -> str:
        val = m.group(2)
        if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
            return m.group(0)
        counts["CONTEXTUAL_SECRET"] += 1
        findings.append(
            RedactionFinding(
                rule="CONTEXTUAL_SECRET", line=_line_number_at(current, m.start())
            )
        )
        return f"{m.group(1)}[REDACTED:CONTEXTUAL_SECRET]"

    current = CONTEXTUAL_UNQUOTED_RE.sub(_ctx_unquoted_repl, current)
    current = CLI_SECRET_FLAG_RE.sub(_ctx_unquoted_repl, current)

    # 6. High-entropy secret fallback for unknown custom API keys / tokens
    def _entropy_repl(m: re.Match[str]) -> str:
        token = m.group(1)
        if not _is_high_entropy_secret(token):
            return token
        counts["HIGH_ENTROPY_SECRET"] += 1
        findings.append(
            RedactionFinding(
                rule="HIGH_ENTROPY_SECRET", line=_line_number_at(current, m.start())
            )
        )
        return "[REDACTED:HIGH_ENTROPY_SECRET]"

    current = HIGH_ENTROPY_CANDIDATE_RE.sub(_entropy_repl, current)

    # 7. Optional home-directory username anonymization
    if anonymize_home:
        for pat, rep in HOME_PATH_PATTERNS:
            current, n = pat.subn(lambda _m, r=rep: r, current)
            if n > 0:
                counts["HOME_PATH"] += n

    return ScrubResult(text=current, counts=counts, findings=findings)


def is_probably_binary(raw: bytes) -> bool:
    """Heuristic check for binary files (null bytes or non-UTF8 content)."""
    sample = raw[:8192]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def summarize_findings(findings: Iterable[RedactionFinding]) -> dict[str, list[int]]:
    """Group redacted line numbers by rule without exposing any raw secret values."""
    by_rule: dict[str, set[int]] = {}
    for f in findings:
        by_rule.setdefault(f.rule, set()).add(f.line)
    return {rule: sorted(lines) for rule, lines in sorted(by_rule.items())}
