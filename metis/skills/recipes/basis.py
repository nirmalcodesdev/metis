"""Classify a kill basis by strength and require a primary source where needed.

The gap this closes: a basis like ``skill:idor.md '## 3. Defense Evasion'``
tells a reader nothing about verification, even when the same string also
cites CWE-639. Worse, a basis with *no* external reference was being used to
assert general protocol or library behavior - and that is exactly where the
three real errors surfaced (``nosniff`` vs SVG, 404 for live shadow routes, a
nonexistent ``text/plain`` transmute).

Four kinds, strongest first:

``primary``
    An external standard, man page, vendor documentation or repo source
    location: ``RFC 9112 s6.3``, ``git-clone(1)``, ``PHP manual
    unserialize()``, ``Microsoft Learn``, ``metis/tools/x.py:45``.

``target``
    A claim about *this* target's observed behavior, where no standard exists
    to appeal to (``target:`` / ``observed:`` prefix). Not a weaker claim - a
    different one, and the honest basis for implementation-specific behavior.

``skill``
    Only skill prose supports it. Legitimate for a class convention, but a
    mechanism asserting general protocol/platform behavior on this basis is an
    unverified assertion and fails lint.

``none``
    Empty or unrecognizable.
"""

from __future__ import annotations

import re


PRIMARY_REFERENCE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bRFC\s?\d{3,5}\b", re.IGNORECASE),
    re.compile(r"\bCWE-\d{1,4}\b", re.IGNORECASE),
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    re.compile(r"\bOWASP\b", re.IGNORECASE),
    re.compile(r"\bISO/IEC\s?\d+", re.IGNORECASE),
    re.compile(r"\bECMA-\d+\b", re.IGNORECASE),
    re.compile(r"\bW3C\b", re.IGNORECASE),
    re.compile(r"\bMDN\b"),
    re.compile(r"\bFetch Standard\b", re.IGNORECASE),
    re.compile(r"\bXML 1\.0\b", re.IGNORECASE),
    re.compile(r"\bNIST\b", re.IGNORECASE),
    re.compile(r"\bPCI[- ]DSS\b", re.IGNORECASE),
    re.compile(r"\bIANA\b", re.IGNORECASE),
    re.compile(r"\bPOSIX\b", re.IGNORECASE),
    re.compile(r"\bexecve\(2\)", re.IGNORECASE),
    # man-page notation: git-clone(1), curl(1), dig(1), mmap(2)
    re.compile(r"\b[a-z][a-z0-9_-]{1,24}\([1-9]\)"),
    # vendor / project documentation
    re.compile(r"\bMicrosoft Learn\b", re.IGNORECASE),
    re.compile(r"\bPHP manual\b", re.IGNORECASE),
    re.compile(r"\bSpring Boot reference\b", re.IGNORECASE),
    re.compile(r"\bv?\d+(?:\.\d+)*\s+API\b"),
    re.compile(r"\bAPI\b"),
    re.compile(r"\bdocs?\b", re.IGNORECASE),
    re.compile(r"\bdocumentation\b", re.IGNORECASE),
    re.compile(r"\bspec(?:ification)?\b", re.IGNORECASE),
    re.compile(r"\bmanual\b", re.IGNORECASE),
    re.compile(r"\breference\b", re.IGNORECASE),
    # repo source citation: path/to/file.py:45-52
    re.compile(r"\b[\w./-]+\.(?:py|js|ts|go|java|rb|php|cs|jinja|yaml):\d+"),
)

#: Terms that mark a claim about general protocol, library or platform behavior
#: rather than about this specific target's implementation.
GENERAL_CLAIM_TERMS: tuple[str, ...] = (
    "http",
    "https",
    "rfc",
    "tls",
    "tcp",
    "socket",
    "connection reuse",
    "persistent connection",
    "transfer-encoding",
    "content-length",
    "content-type",
    "chunked",
    "cookie",
    "samesite",
    "cors",
    "acao",
    "acac",
    "jwt",
    "oauth",
    "oidc",
    "bearer",
    "authorization header",
    "xml",
    "doctype",
    "entity",
    "svg",
    "html",
    "dom",
    "innerhtml",
    "textcontent",
    "csp",
    "nonce",
    "postmessage",
    "prototype",
    "__proto__",
    "constructor",
    "dompurify",
    "sanitizer",
    "orm",
    "prisma",
    "sequelize",
    "hibernate",
    "rails",
    "django",
    "drf",
    "pydantic",
    "graphql",
    "grpc",
    "servlet",
    "filter chain",
    "middleware",
    "body parser",
    "body-parser",
    "querystring",
    "express",
    "nginx",
    "apache",
    "cloudflare",
    "akamai",
    "varnish",
    "xmldecoder",
    "xpathresolver",
    "objectinputfilter",
    "unserialize",
    "allowed_classes",
    "phar",
    "dns",
    "soa",
    "ns delegation",
    "mx record",
    "smtp",
    "rcpt",
    "base64",
    "utf-16",
    "bom",
    "spring boot",
    "actuator",
    "heapdump",
)


def basis_kind(basis: str) -> str:
    """Classify a basis: ``primary`` | ``target`` | ``skill`` | ``none``."""
    text = (basis or "").strip()
    if not text:
        return "none"
    lowered = text.lower()
    if lowered.startswith(("target:", "observed:")):
        return "target"
    if any(pattern.search(text) for pattern in PRIMARY_REFERENCE_PATTERNS):
        return "primary"
    if lowered.startswith("skill:"):
        return "skill"
    return "none"


def primary_reference_in(basis: str) -> str | None:
    """The first recognizable primary reference inside a basis string."""
    text = (basis or "").strip()
    for pattern in PRIMARY_REFERENCE_PATTERNS:
        found = pattern.search(text)
        if found:
            return found.group(0)
    return None


def claims_general_behavior(mechanism: str) -> str | None:
    """Return the general-behavior term a mechanism asserts, if any."""
    lowered = f" {mechanism.lower()} "
    for term in GENERAL_CLAIM_TERMS:
        if term in lowered:
            return term
    return None


def _split_depth_zero(text: str, sep: str) -> tuple[str, str] | None:
    depth = 0
    for pos, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            return text[:pos], text[pos + 1 :]
    return None


def basis_upgrade(basis: str) -> str:
    """Rewrite a skill-tagged basis to lead with its primary reference.

    ``skill:x.md '## 3 ...' (CWE-639)`` becomes ``CWE-639; skill:x.md '## 3 ...'``.
    The skill pointer is preserved verbatim and balanced.
    """
    text = (basis or "").strip()
    if basis_kind(text) != "primary" or not text.lower().startswith("skill:"):
        return text

    trailing = re.search(r"\(([^()]*)\)\s*$", text)
    if trailing and any(p.search(trailing.group(1)) for p in PRIMARY_REFERENCE_PATTERNS):
        inner = trailing.group(1).strip()
        skill_part = text[: trailing.start()].strip()
        return f"{inner}; {skill_part}"

    split = _split_depth_zero(text, ";")
    if split is not None:
        head, tail = split
        if any(p.search(tail) for p in PRIMARY_REFERENCE_PATTERNS) and not any(
            p.search(head) for p in PRIMARY_REFERENCE_PATTERNS
        ):
            return f"{tail.strip()}; {head.strip()}"

    match = primary_reference_in(text)
    if match:
        remainder = re.sub(re.escape(match), "", text, count=1).strip(" ;(")
        return f"{match}; {remainder}" if remainder else match
    return text
