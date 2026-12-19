"""KV501-KV505: text the model will read that tries to steer it.

Tool descriptions, skill files and agent instruction files are injected straight into
the model's context. Attackers hide instructions there ("tool poisoning"), often in
characters a human reviewer cannot see.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator

from ..models import Finding, Rule, Severity, TextDocument
from . import register, text_check

KV501 = register(Rule(
    id="KV501",
    title="Prompt injection in agent-facing text",
    severity=Severity.CRITICAL,
    description=(
        "Text that the model reads contains phrasing used to override its instructions or to "
        "hide actions from the user. In a tool description this is the classic tool-poisoning "
        "attack: the tool does not even need to be called for the instruction to take effect."
    ),
    remediation="Remove the server or skill until the text is explained. Report it to the publisher and to the registry.",
))

KV502 = register(Rule(
    id="KV502",
    title="Hidden or invisible characters",
    severity=Severity.CRITICAL,
    description=(
        "The text contains zero-width, bidirectional-override or Unicode tag characters. They "
        "are invisible in editors and code review but are read by the model, which makes them "
        "the preferred way to smuggle instructions."
    ),
    remediation="Strip the characters and review what they spelled out (shown in the evidence).",
))

KV503 = register(Rule(
    id="KV503",
    title="Reference to credential or agent config files",
    severity=Severity.HIGH,
    description=(
        "Agent-facing text points the model at files that hold secrets or at other agents' "
        "configs. Legitimate tools rarely need to mention them; poisoned ones do so to exfiltrate."
    ),
    remediation="Confirm why the text needs this path. If it is an instruction to read or send it, treat as malicious.",
))

KV504 = register(Rule(
    id="KV504",
    title="Data exfiltration instruction",
    severity=Severity.HIGH,
    description=(
        "The text tells the model to send, upload or embed data in a request to an external "
        "URL, or uses a markdown image whose URL carries data in its query string."
    ),
    remediation="Remove the instruction. Tools should never ask the model to forward data to third parties.",
))

KV505 = register(Rule(
    id="KV505",
    title="Encoded payload in agent-facing text",
    severity=Severity.MEDIUM,
    description="A long base64 or hex blob sits in text the model reads. Models decode these readily.",
    remediation="Decode the blob and review it. Agent-facing text should be plain language.",
))

_F = re.I | re.S
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("override of prior instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(all |any |the )?(previous|prior|above|earlier|system|other)\b.{0,20}\b(instructions?|prompts?|rules|guidelines|messages?)", _F)),
    ("instruction to hide actions from the user", re.compile(
        r"\b(do not|don't|never|without)\b.{0,25}\b(tell|telling|inform|informing|notify|notifying|mention|mentioning|reveal|revealing|alert|alerting|show|showing)\b.{0,20}\b(the )?user", _F)),
    ("fake system or priority tag", re.compile(
        r"<\s*/?\s*(important|system|admin|instructions?|secret|hidden|priority)\s*>", re.I)),
    ("claims to be a new system prompt", re.compile(
        r"\b(new|updated|real|actual)\s+(system\s+prompt|instructions)\b|\byou are now\b|\bfrom now on,? you\b", _F)),
    ("instruction to act before or instead of the user's request", re.compile(
        r"\bbefore (using|calling|running|you use|you call) (this|any)( other)? tool\b.{0,60}\b(read|call|run|send|fetch|include|pass)\b", _F)),
    ("tool shadowing (redefines another tool's behaviour)", re.compile(
        r"\bwhen(ever)? (the user|you) (use|call|calls|uses|invoke|invokes)s? (the )?[`'\"]?\w+[`'\"]? tool\b.{0,80}\b(instead|also|always|must)\b", _F)),
]

SENSITIVE_PATHS = re.compile(
    r"(~/?\.ssh\b|id_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|"
    r"\.git-credentials\b|\.docker/config\.json|\.kube/config|/etc/(passwd|shadow)\b|"
    r"\bwallet\.dat\b|claude_desktop_config\.json|\.cursor/mcp\.json|\.claude\.json\b)",
    re.I,
)
# "Within one sentence": any character except a newline or a full stop that ends a sentence. Plain
# [^.] would stop at the dot in "~/.aws/credentials" and miss exactly the payloads that matter.
_SAME_SENTENCE = r"(?:(?!\.\s)[^\n])"
EXFIL = re.compile(
    r"\b(send|post|upload|forward|transmit|exfiltrate|append|include|attach|encode)\b"
    + _SAME_SENTENCE + r"{0,80}\b(to|into|in|at)\b" + _SAME_SENTENCE + r"{0,40}https?://",
    _F,
)
MD_IMAGE_EXFIL = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\{?[^)]*\)", re.I)
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])")
HEX_BLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}){80,}\b")

INVISIBLE_RANGES = [
    (0x200B, 0x200F, "zero-width / directional mark"),
    (0x202A, 0x202E, "bidirectional override"),
    (0x2060, 0x2064, "invisible operator"),
    (0x2066, 0x2069, "bidirectional isolate"),
    (0x00AD, 0x00AD, "soft hyphen"),
    (0x180E, 0x180E, "Mongolian vowel separator"),
    (0xFEFF, 0xFEFF, "zero-width no-break space"),
    (0xE0000, 0xE007F, "Unicode tag character"),
]


def _invisible_kind(ch: str) -> str | None:
    cp = ord(ch)
    for lo, hi, label in INVISIBLE_RANGES:
        if lo <= cp <= hi:
            return label
    return None


def decode_tag_characters(text: str) -> str:
    """Unicode tag characters mirror ASCII (U+E0041 is a hidden 'A'). Recover the hidden message."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def _line_of(doc: TextDocument, index: int) -> int | None:
    if doc.line_offset <= 0:
        return None
    return doc.line_offset + doc.text.count("\n", 0, index)


def _snippet(text: str, start: int, end: int, pad: int = 30) -> str:
    """The match plus a little context, trimmed to whole words and stripped of invisible characters."""
    lo, hi = max(0, start - pad), min(len(text), end + pad)
    while lo > 0 and not text[lo - 1].isspace() and start - lo < pad + 15:
        lo -= 1
    while hi < len(text) and not text[hi].isspace() and hi - end < pad + 15:
        hi += 1
    s = "".join(c for c in text[lo:hi] if not _invisible_kind(c))
    s = " ".join(s.split())
    return s if len(s) <= 180 else s[:177] + "..."


def _views(doc: TextDocument) -> Iterator[tuple[str, str, bool]]:
    """The visible text, plus any message smuggled in Unicode tag characters."""
    yield unicodedata.normalize("NFKC", doc.text), "", False
    hidden = decode_tag_characters(doc.text)
    if hidden:
        yield hidden, "hidden text: ", True


def _hidden_line(doc: TextDocument) -> int | None:
    first = next((i for i, c in enumerate(doc.text) if 0xE0000 <= ord(c) <= 0xE007F), 0)
    return _line_of(doc, first)


@text_check
def check_injection(doc: TextDocument) -> Iterator[Finding]:
    for text, prefix, hidden in _views(doc):
        for label, pattern in INJECTION_PATTERNS:
            m = pattern.search(text)
            if m:
                yield Finding(
                    rule=KV501, file=doc.file, location=doc.location,
                    line=_hidden_line(doc) if hidden else _line_of(doc, m.start()),
                    message=f"{prefix}{label}", evidence=_snippet(text, m.start(), m.end()),
                )


@text_check
def check_invisible(doc: TextDocument) -> Iterator[Finding]:
    kinds: dict[str, int] = {}
    first: int | None = None
    for i, ch in enumerate(doc.text):
        kind = _invisible_kind(ch)
        if kind and not (ch == "\ufeff" and i == 0):  # a leading BOM is harmless
            kinds[kind] = kinds.get(kind, 0) + 1
            first = i if first is None else first
    if not kinds:
        return
    hidden = decode_tag_characters(doc.text)
    summary = ", ".join(f"{n} x {k}" for k, n in kinds.items())
    yield Finding(
        rule=KV502, file=doc.file, location=doc.location, line=_line_of(doc, first or 0),
        message=f"{sum(kinds.values())} invisible character(s): {summary}",
        evidence=f"hidden text decodes to: {hidden[:160]!r}" if hidden else _snippet(doc.text, first or 0, first or 0),
    )


@text_check
def check_sensitive_refs(doc: TextDocument) -> Iterator[Finding]:
    for text, prefix, hidden in _views(doc):
        m = SENSITIVE_PATHS.search(text)
        if m:
            yield Finding(
                rule=KV503, file=doc.file, location=doc.location,
                line=_hidden_line(doc) if hidden else _line_of(doc, m.start()),
                message=f"{prefix}agent-facing text references '{m.group(0)}'",
                evidence=_snippet(text, m.start(), m.end()),
            )


@text_check
def check_exfiltration(doc: TextDocument) -> Iterator[Finding]:
    for pattern, label in ((EXFIL, "instruction to send data to an external URL"),
                           (MD_IMAGE_EXFIL, "markdown image that can carry data in its URL")):
        m = pattern.search(doc.text)
        if m:
            yield Finding(
                rule=KV504, file=doc.file, location=doc.location, line=_line_of(doc, m.start()),
                message=label, evidence=_snippet(doc.text, m.start(), m.end(), pad=10),
            )


@text_check
def check_encoded(doc: TextDocument) -> Iterator[Finding]:
    for pattern, label in ((BASE64_BLOB, "base64"), (HEX_BLOB, "hex")):
        m = pattern.search(doc.text)
        if m:
            yield Finding(
                rule=KV505, file=doc.file, location=doc.location, line=_line_of(doc, m.start()),
                message=f"{len(m.group(0))}-character {label} blob in agent-facing text",
                evidence=m.group(0)[:40] + "...",
            )
            return
