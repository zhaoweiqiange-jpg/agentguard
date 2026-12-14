"""AgentGuard: Zero-dependency Context Firewall & Tool-Output Sanitizer for AI Agents."""

from .compressor import compress_text, strip_html
from .detectors import detect_threats
from .firewall import ContextFirewall
from .models import FirewallPolicy, RedactionRecord, SanitizeResult, ThreatFinding
from .redactor import redact_sensitive

__all__ = [
    "ContextFirewall",
    "FirewallPolicy",
    "RedactionRecord",
    "SanitizeResult",
    "ThreatFinding",
    "compress_text",
    "detect_threats",
    "redact_sensitive",
    "strip_html",
]

__version__ = "0.1.0"
