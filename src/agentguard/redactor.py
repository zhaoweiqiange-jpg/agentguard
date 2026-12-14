"""Secret and PII redaction utilities."""

import re

from .models import RedactionRecord

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
]

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone_number", re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("cn_mobile_number", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
]


def redact_sensitive(
    text: str,
    *,
    redact_secrets: bool = True,
    redact_pii: bool = True,
) -> tuple[str, list[RedactionRecord]]:
    """Redact secrets and optionally PII from text, returning cleaned text and counts."""
    if not text:
        return text, []

    records: list[RedactionRecord] = []
    cleaned = text

    patterns: list[tuple[str, re.Pattern[str]]] = []
    if redact_secrets:
        patterns.extend(_SECRET_PATTERNS)
    if redact_pii:
        patterns.extend(_PII_PATTERNS)

    for kind, pattern in patterns:
        cleaned, count = pattern.subn(f"[REDACTED:{kind.upper()}]", cleaned)
        if count > 0:
            records.append(RedactionRecord(kind=kind, count=count))

    return cleaned, records
