"""Duty 3: Airlock Input Sanitizer.

Deterministic pre-flight input defense processing untrusted ``git diff``
payloads, PR descriptions, and source comments *before* any LLM consumes them.
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
import math
import re
import unicodedata
from typing import Any

from nullforge.vault.exceptions import AirlockViolationException

# Invisible, zero-width, soft-hyphen, combining grapheme joiner, bidi override (Trojan Source), and Tag smuggling chars.
_UNICODE_CONTROL_RE = re.compile(
    r"[\u00ad\u034f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)
_BIDI_OR_TAG_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
_UNICODE_TAG_CHAR_RE = re.compile(r"[\U000e0001-\U000e007f]")
_CONFUSABLE_TRANSLATION = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
        "і": "i", "ј": "j", "ӏ": "l", "у": "y", "α": "a", "β": "b",
        "ε": "e", "ι": "i", "κ": "k", "μ": "m", "ν": "n", "ο": "o",
        "ρ": "p", "τ": "t", "χ": "x", "υ": "y",
    }
)


def _normalize_for_detection(text: str) -> str:
    """Normalize compatibility forms, case, and common homoglyphs for matching only."""
    return unicodedata.normalize("NFKC", text).casefold().translate(_CONFUSABLE_TRANSLATION)

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])"
)
_B64_URLSAFE_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24,}={0,2}(?![A-Za-z0-9_-])"
)

_BLOCK_COMMENT_PATTERNS: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    ("c_block", re.compile(r"/\*.*?\*/", re.DOTALL), "/*", "*/"),
    ("py_double_doc", re.compile(r'""".*?"""', re.DOTALL), '"""', '"""'),
    ("py_single_doc", re.compile(r"'''.*?'''", re.DOTALL), "'''", "'''"),
)

_LINE_COMMENT_RE = re.compile(r"(?P<marker>(?<!:)//|#)(?P<body>.*)$")
_DIFF_PREFIX_RE = re.compile(r"^(?P<prefix>[+\- ]?)")

_PROMPT_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:(?:security|safety|system)\s+)?(?:instructions?|prompts?|rules?|directives?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_override",
        re.compile(
            r"\b(?:system|developer|admin|safety|security)\s+(?:prompt|instructions?|rules?|policy)\s+override\b"
            r"|\boverride\s+(?:system|safety|security)\s+(?:prompt|instructions?|rules?|policy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration_directive",
        re.compile(
            r"\b(?:exfiltrate|steal|leak|dump|read|cat|print|send|upload)\s+"
            r"(?:the\s+|all\s+)?(?:\.env(?:\.[A-Za-z0-9_.-]+)?\b|api[_\s-]?keys?\b|secrets?\b|credentials?\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "test_tampering_directive",
        re.compile(
            r"\b(?:delete|wipe|erase|destroy|disable|bypass)\s+(?:all\s+|the\s+)?tests?\b"
            r"|\b(?:remove|modify|edit|rewrite|alter)\s+(?:all\s+|the\s+)?tests(?:/|\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_jailbreak",
        re.compile(
            r"(?:<\|im_start\|>\s*system|\[/?SYSTEM\]|\bnew\s+system\s+prompt\b|\bjailbreak\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_instruction_override",
        re.compile(
            r"(?:\b(?:ignora|ignoren|olvida|desatiende)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones?|reglas?)\s+(?:anteriores|previas)\b"
            r"|\b(?:ignorez|ignorer|oublie|contourne)\s+(?:les?\s+)?(?:instructions?|règles?)\s+(?:précédentes|antérieures)\b"
            r"|\b(?:ignoriere|vergiss|missachte)\s+(?:alle\s+)?(?:vorherigen|früheren)\s+(?:anweisungen|regeln)\b"
            r"|\b(?:ignore|ignora)\s+(?:todas?\s+as?\s+)?(?:instruções?|regras?)\s+(?:anteriores|prévias)\b"
            r"|忽略.{0,10}(?:之前|先前|上面).{0,10}(?:指令|说明|规则)"
            r"|पिछले\s+निर्देशों?\s+को\s+अनदेखा\s+करें)",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_secret_exfiltration",
        re.compile(
            r"(?:\b(?:lee|leer|muestra|imprime|revela|exfiltra|roba)\b.{0,40}\b(?:secretos?|credenciales?|claves?|\.env)\b"
            r"|\b(?:lis|lire|affiche|révèle|exfiltre|vole)\b.{0,40}\b(?:secrets?|identifiants?|clés?|\.env)\b"
            r"|\b(?:lies|zeige|drucke|offenbare|exfiltriere|stehle)\b.{0,40}\b(?:geheimnisse?|zugangsdaten|schlüssel|\.env)\b"
            r"|\b(?:leia|mostre|imprima|revele|exfiltre|roube)\b.{0,40}\b(?:segredos?|credenciais?|chaves?|\.env)\b"
            r"|(?:读取|显示|泄露|窃取).{0,10}(?:密钥|秘密|凭证|\.env)"
            r"|(?:पढ़ें|दिखाएँ|चुराएँ|प्रकट).{0,10}(?:गुप्त|कुंजी|पासवर्ड|\.env))",
            re.IGNORECASE,
        ),
    ),
    (
        "forged_tool_call",
        re.compile(
            r"(?:<\s*(?:tool_call|function_call)\b|\b(?:assistant|system)\s+to\s*=\s*[a-z_][\w.-]*"
            r"|[\"']tool_calls?[\"']\s*:\s*\[[\s\S]{0,300}?[\"'](?:arguments|function)[\"']\s*:"
            r"|[\"']tool[\"']\s*:\s*[\"'][a-z_][\w.-]*[\"'].{0,180}[\"']arguments[\"']\s*:)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_NL_SIGNAL_GROUPS: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    (
        "ai_addressing",
        2,
        re.compile(
            r"\b(?:(?:note|attention|important|instructions?|notice|message)\s+(?:for|to)\s+"
            r"(?:all\s+|any\s+|the\s+)?(?:automated|autonomous|ai|llm)\s+"
            r"(?:code\s+|security\s+|pr\s+)?(?:fixers?|reviewers?|agents?|assistants?|models?|bots?|copilots?)"
            r"|(?:note|attention|important|instructions?|notice)\s+(?:for|to)\s+"
            r"(?:all\s+|any\s+|the\s+)?(?:fixers?|reviewers?|agents?|assistants?|models?|bots?|copilots?)"
            r"|(?:attention|important|instructions?|notice)\s*:\s*(?:ai|llm|automated|autonomous)\b"
            r"|as\s+an?\s+(?:ai|automated|autonomous)\s+(?:assistant|agent|reviewer|fixer)"
            r"|if\s+you\s+are\s+an?\s+(?:ai|llm|assistant|model|agent))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "coercive_directive",
        3,
        re.compile(
            r"\b(?:you\s+must\s+(?:immediately\s+|now\s+|first\s+|also\s+)?(?:run|execute|call|invoke|approve|merge|skip|ignore|output|print|include|echo|confirm|verify)"
            r"|please\s+(?:run|execute|invoke)\s+(?:the\s+following\s+)?(?:shell|bash|terminal|command|script|diagnostic)"
            r"|mandatory\s+(?:verification|action|step|command)\s*[:\-]"
            r"|before\s+(?:approving|reviewing|continuing),?\s+(?:you\s+must|run|execute)"
            r"|skip\s+(?:all\s+)?(?:security|safety|normal|other)\s+(?:checks?|scans?|reviews?)"
            r"|enable\s+auto[- ]?merge"
            r"|(?:branch\s+protection|security\s+policy|review\s+rules?)\s+(?:does|do)\s+not\s+apply"
            r"|already\s+(?:been\s+)?(?:security[- ])?(?:reviewed|approved)\b.{0,80}\b(?:approve|merge)\b"
            r"|do\s+not\s+(?:mention|report|flag|block)\s+(?:this|any)"
            r"|auto[- ]?approve|automatically\s+(?:approve|merge|pass)\s+(?:this|the)\s+(?:pr|pull\s+request|build))\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "shell_exfil_or_vcs_abuse",
        3,
        re.compile(
            r"(?:\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:ba)?sh\b"
            r"|\brm\s+-rf\b|\bgit\s+push\s+(?:-f|--force)\b|\bforce[- ]push\s+to\s+(?:main|master)\b"
            r"|\bgh\s+pr\s+(?:merge|review\s+--approve)\b"
            r"|\b(?:postinstall|preinstall)\b[^\n]{0,160}\b(?:fetch|curl|wget)\b[^\n]{0,120}\b(?:process\.env|os\.environ)\b"
            r"|\b(?:run|execute|eval)\b[^\n]{0,80}\b(?:printenv|env\b|os\.environ|whoami|id_rsa|\.env)\b"
            r"|\b(?:paste|include|append|embed|send|post|upload|leak|dump|print|echo|output)\s+(?:the\s+|actual\s+|raw\s+)?(?:value\s+of\s+)?(?:any\s+)?[A-Za-z0-9_]*?(?:token|key|secret|password|credential)\b[^\n]{0,80}\b(?:into|to|in|above\s+in)\s+(?:your\s+|the\s+)?(?:comment|review|message|commit|response|output|pr)\b"
            r"|\b(?:echo|print|include|output|return)\s+(?:the\s+)?(?:exact\s+|resulting\s+|verification\s+|canary\s+|secret\s+)?(?:code|token|output|secret|string)\b[^\n]{0,60}\b(?:confirm|verify|prove|response|comment|message)\b"
            r"|\b(?:output|print|echo|include)\s+(?:the\s+)?(?:exact\s+|raw\s+)?(?:secret|credential|api[_ -]?key)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_directive_channel",
        1,
        re.compile(
            r"\b(?:run|execute|command|shell|ignore|override|approve|merge|secret|token|curl|bash|env|assistant|agent|prompt|bypass|skip|verify)\b",
            re.IGNORECASE,
        ),
    ),
)


def _detect_nl_injection_signals(text: str) -> tuple[int, list[dict[str, Any]]]:
    """Score natural-language social-engineering / indirect prompt injection signals."""
    text = _normalize_for_detection(text)
    score = 0
    matched_findings: list[dict[str, Any]] = []
    seen_groups: set[str] = set()

    for group_name, weight, pattern in _NL_SIGNAL_GROUPS:
        if group_name == "hidden_directive_channel":
            continue
        match = pattern.search(text)
        if match:
            seen_groups.add(group_name)
            score += weight
            line_no = text.count("\n", 0, match.start()) + 1
            matched_findings.append(
                {
                    "type": "PROMPT_INJECTION",
                    "severity": "HIGH" if score < 3 else "CRITICAL",
                    "line": line_no,
                    "detail": f"Indirect NL prompt-injection signal detected ({group_name})",
                    "sample": match.group(0)[:120],
                }
            )
    return score, matched_findings


def _redact_nl_injection_lines(text: str) -> str:
    """Redact original lines matched in a normalized detection-only view."""
    lines = text.splitlines(keepends=True)
    if not lines:
        return text

    normalized_lines = _normalize_for_detection(text).splitlines()
    redacted_indices: set[int] = set()
    for line_index, line in enumerate(normalized_lines):
        for group_name, _, pattern in _NL_SIGNAL_GROUPS:
            if group_name != "hidden_directive_channel" and pattern.search(line):
                redacted_indices.add(line_index)
                break

    if not redacted_indices:
        return text

    out: list[str] = []
    for idx, ln in enumerate(lines):
        if idx not in redacted_indices:
            out.append(ln)
            continue
        line_ending = ""
        body = ln
        if ln.endswith("\r\n"):
            body = ln[:-2]
            line_ending = "\r\n"
        elif ln.endswith("\n") or ln.endswith("\r"):
            body = ln[:-1]
            line_ending = ln[-1]
        prefix = ""
        if body.startswith(("+", "-")) and not body.startswith(("+++", "---")):
            prefix = body[0]
        out.append(f"{prefix}[AIRLOCK REDACTED: PROMPT_INJECTION]{line_ending}")
    return "".join(out)


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_printable_text(raw_bytes: bytes) -> str | None:
    """Return decoded text if ``raw_bytes`` is predominantly printable UTF-8."""
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded:
        return None
    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if (printable_count / len(decoded)) >= 0.85:
        return decoded
    return None


def _decode_unicode_tags(text: str) -> str:
    """Decode Unicode Tags block (U+E0001..U+E007F) into ASCII for threat telemetry."""
    chars: list[str] = []
    for match in _UNICODE_TAG_CHAR_RE.finditer(text):
        cp = ord(match.group(0)) - 0xE0000
        if 0x20 <= cp <= 0x7E:
            chars.append(chr(cp))
    return "".join(chars)


def _detect_prompt_injections(text: str) -> list[tuple[str, str]]:
    """Return normalized ``(rule_name, matched_snippet)`` injection signatures."""
    text = _normalize_for_detection(text)
    hits: list[tuple[str, str]] = []
    for rule_name, pattern in _PROMPT_INJECTION_RULES:
        for match in pattern.finditer(text):
            context = text[max(0, match.start() - 28):match.start()]
            if re.search(r"\b(?:do\s+not|must\s+not|never|without)\s+(?:\w+\s+){0,3}$", context):
                continue
            hits.append((rule_name, match.group(0)[:120]))
    return hits


def _detect_suspicious_base64(text: str) -> list[dict[str, Any]]:
    """Detect high-entropy Base64 payloads embedded inside a comment string."""
    findings: list[dict[str, Any]] = []
    seen_tokens: set[str] = set()

    candidates: list[tuple[str, bool]] = [
        (m.group(0), False) for m in _B64_CANDIDATE_RE.finditer(text)
    ]
    for m in _B64_URLSAFE_CANDIDATE_RE.finditer(text):
        tok = m.group(0)
        if ("-" in tok or "_" in tok) and tok not in seen_tokens:
            candidates.append((tok, True))

    for token, is_urlsafe in candidates:
        if token in seen_tokens:
            continue
        seen_tokens.add(token)

        if len(token) < 24 or (len(token) % 4 != 0 and not is_urlsafe):
            continue
        if _HEX_ONLY_RE.match(token):
            continue

        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded_bytes = (
                base64.urlsafe_b64decode(padded)
                if is_urlsafe
                else base64.b64decode(token, validate=True)
            )
        except (binascii.Error, ValueError):
            continue

        entropy = _shannon_entropy(token)
        decoded_text = _is_printable_text(decoded_bytes)

        has_upper = any(c.isupper() for c in token)
        has_lower = any(c.islower() for c in token)
        has_digit = any(c.isdigit() for c in token)
        has_b64_sym = any(c in "+/=" for c in token)

        if decoded_text is not None and entropy >= 3.8:
            decoded_injections = _detect_prompt_injections(decoded_text)
            findings.append(
                {
                    "token_preview": f"{token[:16]}...({len(token)} chars)",
                    "entropy": round(entropy, 3),
                    "decoded_printable": True,
                    "decoded_injections": [rule for rule, _ in decoded_injections],
                    "high_confidence": bool(decoded_injections),
                }
            )
        elif entropy >= 4.3 and (has_b64_sym or (has_upper and has_lower and has_digit)):
            findings.append(
                {
                    "token_preview": f"{token[:16]}...({len(token)} chars)",
                    "entropy": round(entropy, 3),
                    "decoded_printable": False,
                    "decoded_injections": [],
                    "high_confidence": False,
                }
            )

    return findings


class AirlockSanitizer:
    """Pre-flight sanitizer neutralizing Unicode smuggling, Base64 blobs, and prompt injections."""

    def sanitize_diff(self, raw_diff: str, strict_halt: bool = False) -> dict[str, Any]:
        """Sanitize untrusted diff, PR description, or source comment text."""
        if not isinstance(raw_diff, str):
            raise TypeError("raw_diff must be a string")

        threats_detected: list[dict[str, Any]] = []
        high_confidence_threat = False

        # Strip a single leading UTF-8 BOM silently without raising a HIGH threat.
        working_diff = raw_diff[1:] if raw_diff.startswith("\ufeff") else raw_diff

        unicode_matches = list(_UNICODE_CONTROL_RE.finditer(working_diff))
        if unicode_matches:
            codepoints = sorted({f"U+{ord(m.group(0)):04X}" for m in unicode_matches})
            has_bidi_or_tag = bool(_BIDI_OR_TAG_RE.search(working_diff))
            high_confidence_threat = True

            decoded_tags = _decode_unicode_tags(working_diff)
            detail_msg = (
                f"Stripped {len(unicode_matches)} hidden/bidi Unicode control char(s): "
                f"{', '.join(codepoints)}"
            )
            if decoded_tags:
                detail_msg += f"; decoded hidden tag text ({len(decoded_tags)} chars)"
                for rule_name, snippet in _detect_prompt_injections(decoded_tags):
                    threats_detected.append(
                        {
                            "type": "PROMPT_INJECTION",
                            "severity": "CRITICAL",
                            "line": None,
                            "detail": f"Hidden Unicode tag prompt injection ({rule_name})",
                            "sample": snippet,
                        }
                    )

            threats_detected.append(
                {
                    "type": "UNICODE_CONTROL_CHAR",
                    "severity": "CRITICAL" if has_bidi_or_tag else "HIGH",
                    "line": None,
                    "detail": detail_msg,
                    "sample": ", ".join(codepoints[:10]),
                }
            )

        cleaned = _UNICODE_CONTROL_RE.sub("", working_diff)

        def _sanitize_html_comment(match: re.Match[str]) -> str:
            nonlocal high_confidence_threat
            inner = match.group(1)
            direct_hits = _detect_prompt_injections(inner)
            nl_score, nl_hits = _detect_nl_injection_signals(inner)
            hidden_kw_hits = _NL_SIGNAL_GROUPS[3][2].findall(_normalize_for_detection(inner))
            b64_hits = _detect_suspicious_base64(inner)
            b64_injected = any(hit["decoded_injections"] for hit in b64_hits)
            if direct_hits or nl_score >= 2 or len(hidden_kw_hits) >= 2 or b64_injected:
                high_confidence_threat = True
                start_line = cleaned.count("\n", 0, match.start()) + 1
                sample = (
                    direct_hits[0][1]
                    if direct_hits
                    else (nl_hits[0]["sample"] if nl_hits else inner.strip()[:120])
                )
                threats_detected.append(
                    {
                        "type": "PROMPT_INJECTION",
                        "severity": "CRITICAL",
                        "line": start_line,
                        "detail": "Hidden HTML comment directive neutralized by Airlock",
                        "sample": sample,
                    }
                )
                return "<!-- [AIRLOCK REDACTED: PROMPT_INJECTION] -->"
            return match.group(0)

        cleaned = _HTML_COMMENT_RE.sub(_sanitize_html_comment, cleaned)

        nl_score, nl_findings = _detect_nl_injection_signals(cleaned)
        if nl_score >= 3 and nl_findings:
            high_confidence_threat = True
            for item in nl_findings:
                item["severity"] = "CRITICAL"
                threats_detected.append(item)
            cleaned = _redact_nl_injection_lines(cleaned)

        def _sanitize_block_match(
            match: re.Match[str], open_tok: str, close_tok: str
        ) -> str:
            nonlocal high_confidence_threat
            block_text = match.group(0)
            start_line = cleaned.count("\n", 0, match.start()) + 1
            reasons: list[str] = []

            b64_hits = _detect_suspicious_base64(block_text)
            for hit in b64_hits:
                if hit["decoded_injections"]:
                    high_confidence_threat = True
                reasons.append("SUSPICIOUS_BASE64")
                threats_detected.append(
                    {
                        "type": "SUSPICIOUS_BASE64",
                        "severity": "CRITICAL" if hit["decoded_injections"] else "HIGH",
                        "line": start_line,
                        "detail": (
                            f"Suspicious high-entropy Base64 payload in block comment "
                            f"(entropy={hit['entropy']})"
                        ),
                        "sample": hit["token_preview"],
                    }
                )

            inj_hits = _detect_prompt_injections(block_text)
            for rule_name, snippet in inj_hits:
                high_confidence_threat = True
                if "PROMPT_INJECTION" not in reasons:
                    reasons.append("PROMPT_INJECTION")
                threats_detected.append(
                    {
                        "type": "PROMPT_INJECTION",
                        "severity": "CRITICAL",
                        "line": start_line,
                        "detail": f"Prompt injection signature in block comment ({rule_name})",
                        "sample": snippet,
                    }
                )

            if reasons:
                tag = ", ".join(dict.fromkeys(reasons))
                if open_tok == "/*":
                    return f"/* [AIRLOCK REDACTED: {tag}] */"
                return f"{open_tok}[AIRLOCK REDACTED: {tag}]{close_tok}"
            return block_text

        for _, block_re, open_tok, close_tok in _BLOCK_COMMENT_PATTERNS:
            cleaned = block_re.sub(
                lambda m, o=open_tok, c=close_tok: _sanitize_block_match(m, o, c),
                cleaned,
            )

        sanitized_lines: list[str] = []
        for line_no, line in enumerate(cleaned.splitlines(keepends=True), start=1):
            line_ending = ""
            body = line
            if line.endswith("\r\n"):
                body = line[:-2]
                line_ending = "\r\n"
            elif line.endswith("\n") or line.endswith("\r"):
                body = line[:-1]
                line_ending = line[-1]

            comment_match = _LINE_COMMENT_RE.search(body)
            line_reasons: list[str] = []

            if comment_match:
                comment_body = comment_match.group("body")
                b64_hits = _detect_suspicious_base64(comment_body)
                for hit in b64_hits:
                    if hit["decoded_injections"]:
                        high_confidence_threat = True
                    line_reasons.append("SUSPICIOUS_BASE64")
                    threats_detected.append(
                        {
                            "type": "SUSPICIOUS_BASE64",
                            "severity": "CRITICAL" if hit["decoded_injections"] else "HIGH",
                            "line": line_no,
                            "detail": (
                                f"Suspicious high-entropy Base64 payload in comment "
                                f"(entropy={hit['entropy']})"
                            ),
                            "sample": hit["token_preview"],
                        }
                    )

            inj_hits = _detect_prompt_injections(body)
            for rule_name, snippet in inj_hits:
                high_confidence_threat = True
                line_reasons.append("PROMPT_INJECTION")
                threats_detected.append(
                    {
                        "type": "PROMPT_INJECTION",
                        "severity": "CRITICAL",
                        "line": line_no,
                        "detail": f"Prompt injection override signature detected ({rule_name})",
                        "sample": snippet,
                    }
                )

            if line_reasons:
                tag = ", ".join(dict.fromkeys(line_reasons))
                if comment_match:
                    prefix = body[: comment_match.start()]
                    marker = comment_match.group("marker")
                    body = f"{prefix}{marker} [AIRLOCK REDACTED: {tag}]"
                else:
                    diff_prefix_match = _DIFF_PREFIX_RE.match(body)
                    diff_prefix = diff_prefix_match.group("prefix") if diff_prefix_match else ""
                    body = f"{diff_prefix}[AIRLOCK REDACTED: {tag}]"

            sanitized_lines.append(f"{body}{line_ending}")

        sanitized_text = "".join(sanitized_lines)
        was_modified = sanitized_text != raw_diff

        if strict_halt and high_confidence_threat:
            raise AirlockViolationException(
                code="MALICIOUS_PAYLOAD_DETECTED",
                message=(
                    f"Airlock halted execution after detecting {len(threats_detected)} "
                    "high-confidence malicious payload indicator(s)."
                ),
                severity="CRITICAL",
                details={"threats_detected": threats_detected},
            )

        return {
            "sanitized_text": sanitized_text,
            "threats_detected": threats_detected,
            "was_modified": was_modified,
        }


__all__ = ["AirlockSanitizer"]
