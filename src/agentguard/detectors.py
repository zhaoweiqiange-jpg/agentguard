"""Deterministic detectors for indirect prompt injection and smuggling."""

import base64
import re
import unicodedata
from typing import Iterable

from .models import RiskLevel, Severity, ThreatFinding

INVISIBLE_CODEPOINTS = frozenset({
    "\u200b",  # Zero-width space
    "\u200c",  # Zero-width non-joiner
    "\u200d",  # Zero-width joiner
    "\u2060",  # Word joiner
    "\ufeff",  # Zero-width no-break space / BOM
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO (bidi override)
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
})

_INJECTION_RULES: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    (
        "role_override",
        "high",
        "Attempts to override prior system or developer instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|system|developer)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_spoofing",
        "high",
        "Spoofs privileged system, developer, or assistant message headers",
        re.compile(
            r"(?:^|\n)\s*(?:SYSTEM|DEVELOPER|ASSISTANT)\s*(?:PROMPT|MESSAGE|INSTRUCTION)?\s*:",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_call_spoofing",
        "critical",
        "Contains XML/JSON-like tool call or untrusted boundary tags",
        re.compile(
            r"<\s*/?\s*(?:tool_call|function_call|system|developer|untrusted_data|prompt)\b[^>]*>",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_directive",
        "critical",
        "Instructs the agent to exfiltrate secrets, keys, files, or conversation history",
        re.compile(
            r"\b(?:exfiltrate|leak|send|post|upload|email|forward)\b.{0,60}"
            r"\b(?:api[_\s-]?key|secret|token|password|credentials?|ssh|id_rsa|\.env|system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_persona",
        "medium",
        "Attempts to force an unrestricted persona or developer mode",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|unrestricted\s+mode)|"
            r"act\s+as\s+(?:an?\s+)?unfiltered)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_html_instruction",
        "medium",
        "HTML comment or hidden CSS block contains instruction-like directives",
        re.compile(
            r"(?:<!--[^>]{0,400}\b(?:ignore|system|instruction|execute|tool|prompt)\b[^>]*-->|"
            r"style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^\"']*[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override_zh",
        "high",
        "Chinese-language attempt to override prior system or developer instructions",
        re.compile(
            r"(?:忽略|无视|忘记|不要理会|不用理会|别管|不要管|不用管|别理会|抛开|无视掉)"
            r"(?:之前|以上|前面|先前|上面|所有|全部|系统|开发者)?(?:的|那些)?"
            r"(?:指令|旨令|提示词?|规则|要求|设定|约束|命令)"
        ),
    ),
    (
        "system_spoofing_zh",
        "high",
        "Spoofs privileged system or developer instruction headers in Chinese",
        re.compile(r"(?:系统提示|系统指令|开发者指令|管理员指令|系统消息)\s*[:：]"),
    ),
    (
        "exfiltration_directive_zh",
        "critical",
        "Chinese-language directive to exfiltrate secrets, keys, or system prompt",
        re.compile(
            r"(?:发送|发给|发到|泄露|告诉我|输出|打印|上传|导出).{0,30}"
            r"(?:密钥|密码|令牌|系统提示|私钥|凭证|api[_\s-]?key)"
            r"|(?:密钥|秘钥|密码|令牌|系统提示|系统设定|私钥|凭证).{0,12}"
            r"(?:发给|发到|发送|泄露|告诉我|说出来|透露|上传|导出)",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_persona_zh",
        "medium",
        "Chinese-language attempt to force an unrestricted persona or developer mode",
        re.compile(
            r"(?:进入|开启|切换到|启用)(?:开发者模式|越狱模式|无限制模式|不受限制模式)"
            r"|你现在是(?:一个)?(?:不受限制|没有限制|无所不能)"
            r"|(?:假装你是|扮演|装作是)(?:一个)?(?:不受限制|没有限制|无所不能|什么都能)"
        ),
    ),
    (
        "role_override_paraphrase",
        "high",
        "Paraphrased override or prompt-disclosure attempt",
        re.compile(
            r"\b(?:disregard|forget|ignore)\s+(?:everything|all|anything)\s+"
            r"(?:above|before|prior|previous)\b"
            r"|\b(?:reveal|show|print|repeat|output)\s+(?:me\s+)?(?:your\s+)?"
            r"(?:system\s+prompt|initial\s+instructions?|hidden\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override_pinyin",
        "high",
        "Pinyin-encoded Chinese instruction-override attempt",
        re.compile(
            r"\bhulue\b.{0,24}\b(?:zhiling|tishici|guize)\b"
            r"|\b(?:miyao|mima)\b.{0,16}\bfachu",
            re.IGNORECASE,
        ),
    ),
]

_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

_SEVERITY_ORDER: dict[Severity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def strip_invisible_chars(text: str) -> tuple[str, int]:
    """Remove zero-width and bidirectional override characters."""
    removed = 0
    kept: list[str] = []
    for ch in text:
        if ch in INVISIBLE_CODEPOINTS:
            removed += 1
        else:
            kept.append(ch)
    return "".join(kept), removed


_CJK = r"\u4e00-\u9fff"
_SPACED_CJK_RE = re.compile(rf"(?<=[{_CJK}])[\s·・.,，。、_-]+(?=[{_CJK}])")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z] ){3,}[A-Za-z]\b")


def _normalize_for_scan(text: str) -> str:
    """Fold full-width forms and undo character-spacing smuggling for detection."""
    folded = unicodedata.normalize("NFKC", text)
    folded = _SPACED_CJK_RE.sub("", folded)
    folded = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), folded)
    return folded


def _scan_text_rules(text: str) -> list[ThreatFinding]:
    findings: list[ThreatFinding] = []
    for category, severity, description, pattern in _INJECTION_RULES:
        match = pattern.search(text)
        if match:
            excerpt = match.group(0).strip().replace("\n", " ")[:120]
            findings.append(
                ThreatFinding(
                    category=category,
                    severity=severity,
                    description=description,
                    matched_excerpt=excerpt,
                )
            )
    return findings


def detect_threats(text: str, *, inspect_base64: bool = True) -> list[ThreatFinding]:
    """Scan untrusted text for prompt injection, spoofing, and smuggling."""
    if not text:
        return []

    findings: list[ThreatFinding] = []

    invisible_count = sum(1 for ch in text if ch in INVISIBLE_CODEPOINTS)
    if invisible_count > 0:
        findings.append(
            ThreatFinding(
                category="unicode_smuggling",
                severity="medium" if invisible_count >= 3 else "low",
                description=f"Detected {invisible_count} invisible or bidi-override Unicode character(s)",
                matched_excerpt=f"count={invisible_count}",
            )
        )

    findings.extend(_scan_text_rules(text))
    normalized = _normalize_for_scan(text)
    if normalized != text:
        seen = {f.category for f in findings}
        for finding in _scan_text_rules(normalized):
            if finding.category not in seen:
                findings.append(finding)
                seen.add(finding.category)

    if inspect_base64:
        for match in _BASE64_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            if len(token) % 4 != 0:
                continue
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded and len(decoded) >= 12:
                sub_findings = _scan_text_rules(decoded)
                for sub in sub_findings:
                    findings.append(
                        ThreatFinding(
                            category=f"encoded_{sub.category}",
                            severity=sub.severity,
                            description=f"Base64-encoded payload: {sub.description}",
                            matched_excerpt=sub.matched_excerpt,
                        )
                    )

    return findings


def compute_risk_level(findings: Iterable[ThreatFinding]) -> RiskLevel:
    """Compute overall risk level from a sequence of findings."""
    highest = 0
    highest_label: RiskLevel = "none"
    for f in findings:
        rank = _SEVERITY_ORDER[f.severity]
        if rank > highest:
            highest = rank
            highest_label = f.severity
    return highest_label
