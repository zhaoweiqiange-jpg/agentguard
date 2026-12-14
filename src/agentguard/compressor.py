"""HTML stripping and deterministic context compression."""

from html import unescape
from html.parser import HTMLParser
import re


class _TextExtractor(HTMLParser):
    """Minimal HTML-to-text extractor that drops script, style, and comment nodes."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
    _BLOCK_TAGS = frozenset({
        "p", "div", "section", "article", "header", "footer", "main",
        "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "br", "hr",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in self._SKIP_TAGS:
            self._skip_depth += 1
        elif tag_lower in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_lower in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(unescape(f"&#{name};"))

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        collapsed: list[str] = []
        prev_blank = False
        for line in lines:
            if not line:
                if not prev_blank and collapsed:
                    collapsed.append("")
                prev_blank = True
            else:
                collapsed.append(line)
                prev_blank = False
        return "\n".join(collapsed).strip()


def strip_html(text: str) -> str:
    """Strip HTML tags, comments, scripts, and styles if HTML markup is present."""
    if not text or ("<" not in text or ">" not in text):
        return text
    if not re.search(r"<(?:/?[a-zA-Z][^>]*|!--[\s\S]*?--)>", text):
        return text
    parser = _TextExtractor()
    parser.feed(text)
    parser.close()
    return parser.get_text()


def compress_text(text: str, *, max_chars: int = 8000) -> tuple[str, bool]:
    """Bound text to max_chars using head+tail preservation with exact omitted count."""
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if len(text) <= max_chars:
        return text, False

    marker_budget = 64
    usable = max(max_chars - marker_budget, 20)
    head_len = int(usable * 0.7)
    tail_len = usable - head_len
    omitted = len(text) - head_len - tail_len
    marker = f"\n...[TRUNCATED {omitted} CHARS OF {len(text)} TOTAL]...\n"

    head = text[:head_len].rstrip()
    tail = text[-tail_len:].lstrip() if tail_len > 0 else ""
    result = f"{head}{marker}{tail}"
    return result, True
