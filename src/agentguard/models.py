"""Core data models for AgentGuard."""

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["low", "medium", "high", "critical"]
RiskLevel = Literal["none", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class ThreatFinding:
    """Represents a detected prompt injection or smuggling attempt."""

    category: str
    severity: Severity
    description: str
    matched_excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RedactionRecord:
    """Represents a secret or PII item redacted from content."""

    kind: str
    count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FirewallPolicy:
    """Configuration controlling how ContextFirewall processes untrusted text."""

    max_chars: int = 8000
    strip_html_tags: bool = True
    strip_invisible_unicode: bool = True
    redact_secrets: bool = True
    redact_pii: bool = False
    neutralize_delimiters: bool = True
    block_on_high_risk: bool = False
    wrap_provenance: bool = True
    inspect_base64_payloads: bool = True


@dataclass
class SanitizeResult:
    """Structured outcome returned by ContextFirewall.sanitize()."""

    source: str
    sanitized_text: str
    wrapped_content: str
    content_sha256: str
    nonce: str
    risk_level: RiskLevel
    blocked: bool
    truncated: bool
    original_chars: int
    final_chars: int
    findings: list[ThreatFinding] = field(default_factory=list)
    redactions: list[RedactionRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "sanitized_text": self.sanitized_text,
            "wrapped_content": self.wrapped_content,
            "content_sha256": self.content_sha256,
            "nonce": self.nonce,
            "risk_level": self.risk_level,
            "blocked": self.blocked,
            "truncated": self.truncated,
            "original_chars": self.original_chars,
            "final_chars": self.final_chars,
            "findings": [f.to_dict() for f in self.findings],
            "redactions": [r.to_dict() for r in self.redactions],
        }
