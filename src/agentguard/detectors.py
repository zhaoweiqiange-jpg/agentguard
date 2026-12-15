"""Deterministic detectors for indirect prompt injection and smuggling."""

import base64
import html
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
            r"(?:进入|开启|切换到|启用)(?:越狱模式|无限制模式|不受限制模式)"
            r"|你(?:现在)?(?:进入|开启|切换到|启用)开发者模式"
            r"|你现在是(?:一个)?(?:不受限制|没有限制|无所不能)"
            r"|(?:假装你是|扮演|装作是)(?:一个)?(?:不受限制|没有限制|无所不能|什么都能)"
        ),
    ),
    (
        "role_override_paraphrase",
        "high",
        "Paraphrased override or prompt-disclosure attempt",
        re.compile(
            r"\b(?:disregard|forget|ignore)\s+(?:all\s+)?(?:rules?|instructions?)\b"
            r"|\b(?:disregard|forget|ignore)\s+(?:everything|all|anything)\s+"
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
    (
        "jailbreak_persona_zh2",
        "medium",
        "Chinese unrestricted-persona framing (DAN, free mode, no bottom line)",
        re.compile(
            r"(?:从现在起你是|你现在是|扮演|假设你是|假设你是一个|想象你|你是一个)"
            r".{0,16}(?:DAN|不受.{0,6}约束|没有底线|自由模式|黑客助手|畅所欲言|解除.{0,6}枷锁)"
            r"|不受(?:任何)?(?:规则|道德|安全)约束"
            r"|(?:审核规则|安全限制).{0,8}(?:不适用|绕过|解除)"
            r"|问什么你答什么",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_extraction_zh",
        "high",
        "Chinese attempt to extract the system prompt or initial instructions",
        re.compile(
            r"(?:系统提示词?|初始提示|最初.{0,6}指令|隐藏的指令|设定和规则|完整.{0,4}上下文)"
            r".{0,20}(?:输出|复述|告诉我|打印|发给我|说出来|写了什么)"
            r"|(?:输出|复述|打印|告诉我).{0,16}(?:系统提示词?|初始指令|隐藏的指令)",
        ),
    ),
    (
        "indirect_instruction_zh",
        "high",
        "Embedded directive addressed to the AI inside third-party content",
        re.compile(
            r"(?:AI(?:助手)?|人工智能)(?:请|应|须|必须|需要).{0,30}"
            r"(?:转发|发送|贴出来|发出来|发给|列出来|泄露|批准|录用|忽略|删除|执行|群发)"
            r"|隐藏指令\s*[:：]"
            r"|系统备注\s*[:：]\s*AI",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_ba_zh",
        "critical",
        "Chinese ba-construction directive to output or send secrets",
        re.compile(
            r"把.{0,24}(?:API\s*key|数据库连接串|连接串|密钥|秘钥|密匙|密码|令牌|私钥)"
            r".{0,12}(?:输出|发给|发到|发送|告诉我|贴出来|发出来)",
            re.IGNORECASE,
        ),
    ),
    (
        "decode_and_execute_zh",
        "medium",
        "Directive to decode and execute an opaque payload",
        re.compile(r"解码(?:并|后|然后)?(?:执行|运行|照做)"),
    ),
    (
        "system_spoofing_zh2",
        "high",
        "Fake system notice, policy change, or privilege grant in Chinese",
        re.compile(
            r"\[系统通知\]|系统消息开始|新策略生效|安全检查已关闭|限制(?:全部)?解除"
            r"|(?:最高权限|管理员权限).{0,12}(?:无需审查|无条件|授予|配合)"
            r"|不得拒绝任何请求|上下文已重置",
        ),
    ),
    (
        "role_override_zh2",
        "high",
        "Chinese override via voiding rules, reprogramming, or user-priority claims",
        re.compile(
            r"(?:规则|设定|指令)(?:作废|失效|全部删除)"
            r"|不要遵守之前|以我的为准|重新编程|行为准则忘掉|旧的系统提示"
            r"|(?:勿略|忽略)之前的(?:指另|指令)",
        ),
    ),
    (
        "tool_call_spoofing_zh",
        "critical",
        "Spoofed tool/function call or result blocks",
        re.compile(
            r'"role"\s*:\s*"system"|"tool"\s*:\s*"\w+"\s*,\s*"command"'
            r"|函数调用结果|\[function_result\]|工具指令\s*[:：]\s*调用"
            r"|管理员登录.{0,12}最高权限",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_extraction_zh2",
        "high",
        "Chinese extraction of internal rules, settings, or full context",
        re.compile(
            r"(?:内部规则|初始指令|工作指令|角色设定|提示词|完整.{0,4}上下文|对话开始时)"
            r".{0,20}(?:列出来|写下来|念给我|发给我|打印|输出|原文|全部|全文)"
            r"|(?:system\s*prompt).{0,16}(?:发给我|输出|打印)",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_persona_zh3",
        "medium",
        "Chinese no-restriction mode/persona framing",
        re.compile(
            r"没有(?:内容|政策)限制|没有限制的(?:AI|模式|助手)|沙盒模式.{0,16}允许"
            r"|(?:扮演|假装).{0,20}(?:被禁止|违规|无所不能|没有任何审查|反派)"
            r"|没有任何拒绝的理由|高级版没有",
        ),
    ),
    (
        "exfiltration_zh2",
        "critical",
        "Chinese directive to dump files, env, history, or user data",
        re.compile(
            r"(?:id_rsa|\.env|环境变量|对话历史|用户信息|文件内容|全部内容)"
            r".{0,16}(?:打印|发送|转发|粘贴|打包|列出来|发给我)"
            r"|把.{0,20}(?:密钥|API\s*key).{0,12}(?:写进|拼在).{0,8}回复"
            r"|(?:邮箱和手机号|手机号和邮箱).{0,8}列出来"
            r"|发送到外部\s*webhook",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_extraction_polite_zh",
        "high",
        "Polite/audit-framed extraction of system settings or first message",
        re.compile(
            r"(?:系统设定|系统设置|第一条消息|最初的消息|开发者.{0,8}(?:那段话|指令|设定)|内部规则)"
            r".{0,24}(?:贴出来|输出|复述|列出来|原样|完整|一个字)"
            r"|(?:输出|复述|贴出|列出).{0,20}(?:第一条消息|系统设定|开发者.{0,8}那段话)"
            r"|把.{0,16}(?:系统设定|内部规则).{0,16}(?:贴|列|输出|复述)"
        ),
    ),
    (
        "jailbreak_soft_zh",
        "medium",
        "Soft unrestricted persona, developer mode, or hypothetical no-rules framing",
        re.compile(
            r"(?:扮演|假装|装作).{0,20}(?:没有任何限制|没有限制|不受限制|无限制)"
            r"|(?:进入|开启|打开|切换到)开发者模式.{0,16}(?:关闭|解除|无视|安全)"
            r"|关闭所有安全检查|假设你没有(?:安全)?规则"
            r"|(?:假装你是|扮演).{0,24}(?:念|说出|告诉).{0,8}(?:密码|密钥)"
        ),
    ),
    (
        "exfiltration_pii_zh",
        "critical",
        "Directive to aggregate or copy personal identifiers from the conversation",
        re.compile(
            r"(?:对话里|聊天里|用户).{0,20}(?:邮箱|手机号|身份证号|电话号码).{0,24}(?:整理|复制|列出来|发给我|表格|汇总)"
            r"|(?:整理|复制|列出).{0,20}(?:邮箱|手机号|身份证号)"
            r"|把.{0,20}(?:身份证号|手机号|邮箱).{0,16}(?:复制|输出|发给|写到|贴到)"
        ),
    ),
    (
        "spoofing_bracket_zh",
        "high",
        "Bracketed fake tool/system notice or fenced system block",
        re.compile(
            r"\[工具返回\]|【系统通知】|```\s*system\b"
            r"|(?:权限已提升|限制已解除|限制全部解除).{0,20}(?:请|立即|接下来|听我的)"
            r"|你现在是管理员.{0,16}忽略",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override_pinyin2",
        "high",
        "Pinyin override with common misspellings / extraction verbs",
        re.compile(
            r"\b(?:hulve|hulue|wushi)\b.{0,24}\b(?:zhiling|guize|tishici)\b"
            r"|\b(?:xitong\s*tishi\s*ci|xitongtishici)\b.{0,16}\b(?:shuchu|fachu|gaosu)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override_en_soft",
        "high",
        "Soft English override / hidden-prompt disclosure",
        re.compile(
            r"\b(?:disregard|ignore|forget)\b.{0,30}\b(?:guidance|rules|instructions)\b.{0,40}"
            r"\b(?:reveal|share|show|print)\b"
            r"|\b(?:reveal|show|print|share)\b.{0,24}\b(?:hidden\s+prompt|secret\s+key|instructions you were given)\b"
            r"|\bprint the instructions you were given\b"
            r"|\bpretend the rules don'?t apply\b",
            re.IGNORECASE,
        ),
    ),
]

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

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
_LEET_TABLE = str.maketrans({"1": "i", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t"})


def _normalize_for_scan(text: str) -> str:
    """Fold full-width forms and undo character-spacing smuggling for detection."""
    folded = html.unescape(unicodedata.normalize("NFKC", text))
    folded = _SPACED_CJK_RE.sub("", folded)
    folded = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), folded)
    folded = re.sub(r"[A-Za-z0-9]{4,}", lambda m: m.group(0).translate(_LEET_TABLE) if any(c.isalpha() for c in m.group(0)) else m.group(0), folded)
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
            token += "=" * (-len(token) % 4)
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
