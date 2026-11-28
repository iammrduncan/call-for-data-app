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
# right after literal `\n`, `\r`, `\t`, `\b`, `\f`, or `\uXXXX` (where the
# escape character must NOT be consumed as the start of a token).
_TS = r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9_\\-]))"
_TE = r"(?![A-Za-z0-9_-])"
_TE_ALNUM = r"(?![A-Za-z0-9])"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_TOKEN_START_FORBIDDEN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_\\-"
)
_HOME_START_FORBIDDEN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)
_WIN_START_FORBIDDEN = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)


def _has_escape_aware_boundary(
    text: str, pos: int, forbidden: frozenset[str]
) -> bool:
    """Fast equivalent of `(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![<forbidden>]))`.

    Checking the boundary in Python after a literal-prefix regex match preserves
    CPython's C-level literal prefix scan (`memchr`), speeding up multi-100MB scans
    by >20x with identical boundary semantics.
    """
    if pos == 0:
        return True
    prev = text[pos - 1]
    if prev not in forbidden:
        return True
    if pos >= 2 and text[pos - 2] == "\\" and prev in "bfnrt":
        return True
    if (
        pos >= 6
        and text[pos - 6] == "\\"
        and text[pos - 5] == "u"
        and all(c in _HEX_CHARS for c in text[pos - 4 : pos])
    ):
        return True
    return False


# Rules in PATTERN_RULES that do NOT enforce a leading token-start boundary.
_UNBOUNDED_PATTERN_RULES = frozenset({"PRIVATE_KEY", "SLACK_WEBHOOK", "DISCORD_WEBHOOK"})

# Provider-specific and structural patterns (ordered most-specific first).
# Literal prefixes are kept at the start of each pattern so CPython uses fast C
# prefix scanning; `_has_escape_aware_boundary` enforces `_TS` at match time.
PATTERN_RULES: list[tuple[str, re.Pattern[str], str]] = [
    # JSON-escaped (and double-escaped JSON-in-JSONL) multi-line PEM private keys inside
    # a single string (run first and bounded so an unclosed BEGIN never swallows across JSON fields/lines).
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\+[rn]|[^\"\r\n\\]){0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Multi-line PEM private keys (literal newlines; never crosses JSON quotes/braces/backslashes)
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\"{}\\]{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Anthropic API keys
    (
        "ANTHROPIC_KEY",
        re.compile(rf"sk-ant-(?:api\d{{2}}-|admin\d{{2}}-)?[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:ANTHROPIC_KEY]",
    ),
    # OpenRouter API keys
    (
        "OPENROUTER_KEY",
        re.compile(rf"sk-or-v1-[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:OPENROUTER_KEY]",
    ),
    # OpenAI API keys (modern sk-proj- / sk-svcacct- and legacy sk-...)
    (
        "OPENAI_KEY",
        re.compile(rf"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        "OPENAI_KEY",
        re.compile(rf"sk-[A-Za-z0-9]{{20,}}(?:T3BlbkFJ[A-Za-z0-9]{{10,}})?{_TE_ALNUM}"),
        "[REDACTED:OPENAI_KEY]",
    ),
    # GitHub personal access tokens & fine-grained PATs
    (
        "GITHUB_TOKEN",
        re.compile(rf"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(rf"github_pat_[A-Za-z0-9_]{{22,}}(?![A-Za-z0-9_])"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    # AWS access key IDs
    (
        "AWS_ACCESS_KEY",
        re.compile(rf"(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{{16}}{_TE_ALNUM}"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    # Google / GCP API keys & OAuth tokens
    (
        "GCP_API_KEY",
        re.compile(rf"AIza[0-9A-Za-z_-]{{35}}{_TE}"),
        "[REDACTED:GCP_API_KEY]",
    ),
    (
        "GCP_OAUTH_TOKEN",
        re.compile(rf"ya29\.[0-9A-Za-z_-]{{20,}}{_TE}"),
        "[REDACTED:GCP_OAUTH_TOKEN]",
    ),
    # Hugging Face tokens
    (
        "HUGGINGFACE_TOKEN",
        re.compile(rf"hf_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:HUGGINGFACE_TOKEN]",
    ),
    # Stripe keys
    (
        "STRIPE_KEY",
        re.compile(rf"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{{16,}}{_TE_ALNUM}"),
        "[REDACTED:STRIPE_KEY]",
    ),
    # Slack tokens & webhooks
    (
        "SLACK_TOKEN",
        re.compile(rf"xox[baprs]-[0-9A-Za-z-]{{10,}}{_TE}"),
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
        re.compile(rf"npm_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:NPM_TOKEN]",
    ),
    (
        "PYPI_TOKEN",
        re.compile(rf"pypi-AgEI[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:PYPI_TOKEN]",
    ),
    (
        "GROQ_KEY",
        re.compile(rf"gsk_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:GROQ_KEY]",
    ),
    (
        "XAI_KEY",
        re.compile(rf"xai-[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:XAI_KEY]",
    ),
    (
        "REPLICATE_TOKEN",
        re.compile(rf"r8_[A-Za-z0-9]{{20,}}{_TE_ALNUM}"),
        "[REDACTED:REPLICATE_TOKEN]",
    ),
    (
        "CLOUDFLARE_TOKEN",
        re.compile(rf"cfut_[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:CLOUDFLARE_TOKEN]",
    ),
    # 1Password service account tokens (always ops_ + base64url JSON starting with eyJ)
    (
        "OP_TOKEN",
        re.compile(rf"ops_eyJ[A-Za-z0-9_-]{{20,}}{_TE}"),
        "[REDACTED:OP_TOKEN]",
    ),
    # Tailscale auth / API / client keys
    (
        "TAILSCALE_KEY",
        re.compile(
            rf"tskey-(?:(?:auth|api|client|ephemeral|k)-)?[A-Za-z0-9_-]{{10,}}{_TE}"
        ),
        "[REDACTED:TAILSCALE_KEY]",
    ),
    # JSON Web Tokens (3 base64url segments starting with eyJ)
    (
        "JWT_TOKEN",
        re.compile(
            rf"eyJ[A-Za-z0-9_-]{{10,}}\.eyJ[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}}{_TE}"
        ),
        "[REDACTED:JWT_TOKEN]",
    ),
]

# Credential-bearing URLs (e.g., postgres://user:pass@host, https://user:token@host)
CREDENTIAL_URL_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:/@\"'\\<>]+):([^\s/@\"'\\<>]+)@"
)

# HTTP Authorization / API-key headers (supports normal and JSON-escaped strings;
# leading token boundary verified via `_has_escape_aware_boundary`).
AUTH_HEADER_RE = re.compile(
    r"(?i)((?:authorization|proxy-authorization)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{10,})"
)

X_API_KEY_HEADER_RE = re.compile(
    r"(?i)((?:x-api-key|x-auth-token|x-upload-token)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)([A-Za-z0-9._~+/=-]{12,})"
)

# Contextual secret key-value assignments across .env, shell, YAML, TOML, JSON, and code.
SENSITIVE_KEY_CORE = (
    r"(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?key(?:[_-]?id)?|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|"
    r"password|passwd|client[_-]?secret|signing[_-]?(?:key|secret)|"
    r"webhook[_-]?secret|cloudflare[_-]?(?:api[_-]?)?token|cf[_-]?api[_-]?(?:key|token)|"
    r"r2[_-]?(?:access[_-]?key[_-]?id|secret[_-]?access[_-]?key)|"
    r"turnstile[_-]?secret[_-]?key|admin[_-]?api[_-]?token|"
    r"bearer[_-]?token|session[_-]?secret|jwt[_-]?secret|hf[_-]?token|wandb[_-]?api[_-]?key)"
)
SENSITIVE_KEY_NAMES = rf"(?:[A-Za-z0-9_.-]*?{SENSITIVE_KEY_CORE})"

# Matches quoted (including JSON-escaped \") values for sensitive keys.
CONTEXTUAL_QUOTED_RE = re.compile(
    rf"(?i)({SENSITIVE_KEY_CORE}(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"']))([^\"'\r\n\\]{{8,}})((?:\\?[\"']))"
)

# Matches unquoted values for sensitive keys (e.g. export MY_API_KEY=secret12345).
CONTEXTUAL_UNQUOTED_RE = re.compile(
    rf"(?i)({SENSITIVE_KEY_CORE}\s*=\s*)([^\s\"'#,;\\}}{{}}()<>]{{8,}})"
)

# Single-pass combined matcher for quoted & unquoted contextual assignments.
_CONTEXTUAL_COMBINED_RE = re.compile(
    rf"(?i)({SENSITIVE_KEY_CORE})"
    r"(?:"
    r"((?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"']))([^\"'\r\n\\]{8,})((?:\\?[\"']))"
    r"|"
    r"(\s*=\s*)([^\s\"'#,;\\}{()<>]{8,})"
    r")"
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
    r"(?:(?<=\\[bfnrt])|(?<=\\u[0-9a-fA-F]{4})|(?<![A-Za-z0-9_/\\-]))"
    r"([A-Za-z0-9+/_-]{32,})"
    r"(?![A-Za-z0-9_/-])"
)
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
CPP_MANGLED_RE = re.compile(r"^_Z[A-Za-z0-9_]+$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# OS home-directory anonymization patterns (opt-in via --anonymize-home).
# Literal prefixes stay at the start of each regex for fast C prefix scanning;
# leading path-start boundaries are verified via `_has_escape_aware_boundary`
# so relative paths (`src/components/home/Hero.astro`) and URLs
# (`https://example.com/home/about`) are preserved, while terminating cleanly
# before any shell/JSON/Unicode delimiter (`;`, `|`, `…`, `\u2026`, `.`, etc.).
_HOME_USER = r"[A-Za-z0-9_-](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?"
_HOME_END = r"(?!(?:[A-Za-z0-9_-]|\.[A-Za-z0-9_-]))"

HOME_PATH_PATTERNS = [
    (re.compile(rf"/home/{_HOME_USER}{_HOME_END}"), "/home/user"),
    (re.compile(rf"/Users/{_HOME_USER}{_HOME_END}"), "/Users/user"),
    (re.compile(rf"C:\\\\Users\\\\{_HOME_USER}{_HOME_END}"), r"C:\\Users\\user"),
    (re.compile(rf"C:\\Users\\{_HOME_USER}{_HOME_END}"), r"C:\Users\user"),
]
_HOME_FORBIDDEN_BY_INDEX = (
    _HOME_START_FORBIDDEN,
    _HOME_START_FORBIDDEN,
    _WIN_START_FORBIDDEN,
    _WIN_START_FORBIDDEN,
)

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
    # Skip standard git SHAs (40-char hex), MD5/SHA256/SHA512 digests, UUIDs,
    # and C++ Itanium-mangled symbol names (common in nvcc/CUDA/CUTLASS traces).
    if HEX_ONLY_RE.match(token) or UUID_RE.match(token) or CPP_MANGLED_RE.match(token):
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


class _LineCounter:
    """O(N) monotonic 1-based line-number lookup across regex.sub callbacks."""

    __slots__ = ("_text", "_pos", "_line")

    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0
        self._line = 1

    def line_at(self, pos: int) -> int:
        if pos >= self._pos:
            self._line += self._text.count("\n", self._pos, pos)
        else:
            self._line = self._text.count("\n", 0, pos) + 1
        self._pos = pos
        return self._line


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
        lc = _LineCounter(current)
        check_boundary = rule_name not in _UNBOUNDED_PATTERN_RULES
        src = current

        def _repl(
            m: re.Match[str],
            rname: str = rule_name,
            rep: str = replacement,
            counter: _LineCounter = lc,
            needs_boundary: bool = check_boundary,
            text_ref: str = src,
        ) -> str:
            if needs_boundary and not _has_escape_aware_boundary(
                text_ref, m.start(), _TOKEN_START_FORBIDDEN
            ):
                return m.group(0)
            counts[rname] += 1
            findings.append(RedactionFinding(rule=rname, line=counter.line_at(m.start())))
            return rep

        current = regex.sub(_repl, current)

    # 3. Credential-bearing URLs (postgres://user:pass@host, https://user:tok@host)
    if "://" in current and "@" in current:
        url_lc = _LineCounter(current)

        def _url_repl(m: re.Match[str]) -> str:
            password = m.group(3)
            if password.startswith(REDACTED_PREFIX) or _is_placeholder(password):
                return m.group(0)
            counts["URL_CREDENTIAL"] += 1
            findings.append(
                RedactionFinding(rule="URL_CREDENTIAL", line=url_lc.line_at(m.start()))
            )
            return f"{m.group(1)}{m.group(2)}:[REDACTED:URL_CREDENTIAL]@"

        current = CREDENTIAL_URL_RE.sub(_url_repl, current)

    # 4. Authorization / API key headers
    for header_re in (AUTH_HEADER_RE, X_API_KEY_HEADER_RE):
        hdr_lc = _LineCounter(current)
        hdr_src = current

        def _auth_repl(
            m: re.Match[str],
            counter: _LineCounter = hdr_lc,
            text_ref: str = hdr_src,
        ) -> str:
            if not _has_escape_aware_boundary(
                text_ref, m.start(), _TOKEN_START_FORBIDDEN
            ):
                return m.group(0)
            val = m.group(2)
            if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
                return m.group(0)
            counts["AUTH_HEADER"] += 1
            findings.append(
                RedactionFinding(rule="AUTH_HEADER", line=counter.line_at(m.start()))
            )
            return f"{m.group(1)}[REDACTED:AUTH_HEADER]"

        current = header_re.sub(_auth_repl, current)

    # 5. Contextual sensitive key assignments (quoted, JSON-escaped, unquoted, CLI flags)
    ctx_lc = _LineCounter(current)

    def _ctx_combined_repl(m: re.Match[str]) -> str:
        key_name = m.group(1)
        if m.group(3) is not None:
            sep, val, close_q = m.group(2), m.group(3), m.group(4)
            if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
                return m.group(0)
            counts["CONTEXTUAL_SECRET"] += 1
            findings.append(
                RedactionFinding(
                    rule="CONTEXTUAL_SECRET", line=ctx_lc.line_at(m.start())
                )
            )
            return f"{key_name}{sep}[REDACTED:CONTEXTUAL_SECRET]{close_q}"
        sep, val = m.group(5), m.group(6)
        if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
            return m.group(0)
        counts["CONTEXTUAL_SECRET"] += 1
        findings.append(
            RedactionFinding(
                rule="CONTEXTUAL_SECRET", line=ctx_lc.line_at(m.start())
            )
        )
        return f"{key_name}{sep}[REDACTED:CONTEXTUAL_SECRET]"

    current = _CONTEXTUAL_COMBINED_RE.sub(_ctx_combined_repl, current)

    if "--" in current:
        cli_lc = _LineCounter(current)

        def _cli_flag_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if val.startswith(REDACTED_PREFIX) or _is_placeholder(val):
                return m.group(0)
            counts["CONTEXTUAL_SECRET"] += 1
            findings.append(
                RedactionFinding(
                    rule="CONTEXTUAL_SECRET", line=cli_lc.line_at(m.start())
                )
            )
            return f"{m.group(1)}[REDACTED:CONTEXTUAL_SECRET]"

        current = CLI_SECRET_FLAG_RE.sub(_cli_flag_repl, current)

    # 6. High-entropy secret fallback for unknown custom API keys / tokens
    ent_lc = _LineCounter(current)

    def _entropy_repl(m: re.Match[str]) -> str:
        token = m.group(1)
        if not _is_high_entropy_secret(token):
            return token
        counts["HIGH_ENTROPY_SECRET"] += 1
        findings.append(
            RedactionFinding(
                rule="HIGH_ENTROPY_SECRET", line=ent_lc.line_at(m.start())
            )
        )
        return "[REDACTED:HIGH_ENTROPY_SECRET]"

    current = HIGH_ENTROPY_CANDIDATE_RE.sub(_entropy_repl, current)

    # 7. Optional home-directory username anonymization (idempotent)
    if anonymize_home:
        for (pat, rep), forbidden in zip(HOME_PATH_PATTERNS, _HOME_FORBIDDEN_BY_INDEX):
            home_src = current

            def _home_repl(
                m: re.Match[str],
                r: str = rep,
                forb: frozenset[str] = forbidden,
                text_ref: str = home_src,
            ) -> str:
                if not _has_escape_aware_boundary(text_ref, m.start(), forb):
                    return m.group(0)
                if m.group(0) == r:
                    return r
                counts["HOME_PATH"] += 1
                return r

            current = pat.sub(_home_repl, current)

    return ScrubResult(text=current, counts=counts, findings=findings)


def is_probably_binary(raw: bytes) -> bool:
    """Return True if raw bytes contain NUL bytes or are not valid UTF-8 text."""
    if b"\x00" in raw[:8192] or b"\x00" in raw:
        return True
    try:
        raw.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def summarize_findings(findings: Iterable[RedactionFinding]) -> dict[str, list[int]]:
    """Group redacted line numbers by rule without exposing any raw secret values."""
    by_rule: dict[str, set[int]] = {}
    for f in findings:
        by_rule.setdefault(f.rule, set()).add(f.line)
    return {rule: sorted(lines) for rule, lines in sorted(by_rule.items())}
