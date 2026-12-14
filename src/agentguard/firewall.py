"""Main ContextFirewall orchestrator."""

import hashlib
import re
import secrets

from .compressor import compress_text, strip_html
from .detectors import compute_risk_level, detect_threats, strip_invisible_chars
from .models import FirewallPolicy, SanitizeResult
from .redactor import redact_sensitive

_BOUNDARY_TAG_RE = re.compile(r"<\s*/?\s*untrusted_data\b[^>]*>", re.IGNORECASE)


class ContextFirewall:
    """Deterministic firewall between untrusted tool outputs and LLM context."""

    def __init__(self, policy: FirewallPolicy | None = None) -> None:
        self.policy = policy or FirewallPolicy()

    def sanitize(self, raw_text: str, *, source: str = "unknown") -> SanitizeResult:
        """Inspect, redact, compress, and wrap untrusted tool output."""
        original_chars = len(raw_text)
        content_sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        nonce = secrets.token_hex(8)

        # 1. Detect threats on raw input before stripping comments/tags.
        findings = detect_threats(
            raw_text,
            inspect_base64=self.policy.inspect_base64_payloads,
        )
        risk_level = compute_risk_level(findings)

        if self.policy.block_on_high_risk and risk_level in ("high", "critical"):
            blocked_msg = (
                f"[BLOCKED BY AGENTGUARD: source={source!r}, risk={risk_level}, "
                f"findings={len(findings)}]"
            )
            wrapped = self._wrap(blocked_msg, source=source, nonce=nonce, risk_level=risk_level, sha256=content_sha256)
            return SanitizeResult(
                source=source,
                sanitized_text=blocked_msg,
                wrapped_content=wrapped if self.policy.wrap_provenance else blocked_msg,
                content_sha256=content_sha256,
                nonce=nonce,
                risk_level=risk_level,
                blocked=True,
                truncated=False,
                original_chars=original_chars,
                final_chars=len(blocked_msg),
                findings=findings,
                redactions=[],
            )

        text = raw_text

        # 2. Strip invisible / bidi-override characters.
        if self.policy.strip_invisible_unicode:
            text, _ = strip_invisible_chars(text)

        # 3. Neutralize any spoofed untrusted_data boundary tags before HTML stripping.
        if self.policy.neutralize_delimiters:
            text = _BOUNDARY_TAG_RE.sub("[ESCAPED_BOUNDARY_TAG]", text)

        # 4. Strip HTML markup, scripts, and comments.
        if self.policy.strip_html_tags:
            text = strip_html(text)

        # 5. Redact secrets and optional PII.
        redactions = []
        if self.policy.redact_secrets or self.policy.redact_pii:
            text, redactions = redact_sensitive(
                text,
                redact_secrets=self.policy.redact_secrets,
                redact_pii=self.policy.redact_pii,
            )

        # 6. Compress / bound length while preserving exact omitted count.
        text, truncated = compress_text(text, max_chars=self.policy.max_chars)

        wrapped = (
            self._wrap(text, source=source, nonce=nonce, risk_level=risk_level, sha256=content_sha256)
            if self.policy.wrap_provenance
            else text
        )

        return SanitizeResult(
            source=source,
            sanitized_text=text,
            wrapped_content=wrapped,
            content_sha256=content_sha256,
            nonce=nonce,
            risk_level=risk_level,
            blocked=False,
            truncated=truncated,
            original_chars=original_chars,
            final_chars=len(text),
            findings=findings,
            redactions=redactions,
        )

    @staticmethod
    def _wrap(
        content: str,
        *,
        source: str,
        nonce: str,
        risk_level: str,
        sha256: str,
    ) -> str:
        safe_source = source.replace('"', "'")
        return (
            f'<untrusted_data source="{safe_source}" nonce="{nonce}" '
            f'risk="{risk_level}" sha256="{sha256[:12]}">\n'
            f"{content}\n"
            f"</untrusted_data>"
        )
