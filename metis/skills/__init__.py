import logging
import re
from collections import Counter
from collections.abc import Iterator
from difflib import get_close_matches
from pathlib import Path
from typing import Any, TypeGuard

import yaml
from jinja2 import Environment, StrictUndefined

from metis.skills.registry import infer_registry_skills
from metis.utils.resource_paths import get_metis_resource_path


logger = logging.getLogger(__name__)

_FRONTMATTER_PATTERN = re.compile(r"^---\s*\n(?P<body>.*?)\n---\s*\n", re.DOTALL)
# Only skills with `template: jinja` in their frontmatter are rendered; the rest hold
# literal `{{ }}` payloads.
_SKILL_TEMPLATES = Environment(
    autoescape=False,  # noqa: S701  # nosec B701 - prompts, not HTML
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)

_INTERNAL_SKILL_CATEGORIES: frozenset[str] = frozenset({"scan_modes", "coordination", "analysis"})
_ROOT_SKILL_CATEGORY = "root"

_EXTRA_SKILL_DIRS: list[Path] = []
_SKILL_METADATA_CACHE: dict[tuple[Path, int, int], dict[str, Any]] = {}


def _is_frontmatter_mapping(value: object) -> TypeGuard[dict[object, object]]:
    return isinstance(value, dict)


def register_skill_dir(path: str | Path) -> None:
    """Add a directory searched for skills ahead of the built-in set.

    The directory uses the same layout as the packaged skills
    (``<root>/<category>/<name>.md``). Skills found in a registered
    directory shadow packaged skills with the same relative path, so
    callers can both add new skills and override existing ones without
    editing the package. The most recently registered directory has the
    highest precedence.
    """
    resolved = Path(path)
    if resolved not in _EXTRA_SKILL_DIRS:
        _EXTRA_SKILL_DIRS.append(resolved)
        logger.info("Registered extra skill dir: %s", resolved)


def registered_skill_dirs() -> tuple[Path, ...]:
    """Return registered extra skill directories, highest precedence first."""
    return tuple(reversed(_EXTRA_SKILL_DIRS))


def skill_search_dirs() -> tuple[Path, ...]:
    """All existing skill roots, highest precedence first (built-in last)."""
    roots = [d for d in registered_skill_dirs() if d.is_dir()]
    builtin = get_metis_resource_path("skills")
    if builtin.is_dir():
        roots.append(builtin)
    return tuple(roots)


def _iter_user_skill_files() -> Iterator[tuple[str, str]]:
    """Yield ``(category_name, skill_name)`` for every user-selectable skill."""
    seen: set[tuple[str, str]] = set()
    for skills_dir in skill_search_dirs():
        for file_path in sorted(skills_dir.glob("*.md")):
            if file_path.name.startswith("__") or file_path.name == "README.md":
                continue
            key = (_ROOT_SKILL_CATEGORY, file_path.stem)
            if key in seen:
                continue
            seen.add(key)
            yield key

        for category_dir in sorted(skills_dir.iterdir()):
            if not category_dir.is_dir() or category_dir.name.startswith("__"):
                continue
            if category_dir.name in _INTERNAL_SKILL_CATEGORIES:
                continue
            for file_path in sorted(category_dir.glob("*.md")):
                key = (category_dir.name, file_path.stem)
                if key in seen:
                    continue
                seen.add(key)
                yield key


def _is_selectable_root_skill_file(file_path: Path) -> bool:
    return file_path.suffix == ".md" and not (
        file_path.name.startswith("__") or file_path.name == "README.md"
    )


def _qualified_skill_file(skills_dir: Path, category: str, name: str) -> Path | None:
    if category == _ROOT_SKILL_CATEGORY:
        candidate = skills_dir / f"{name}.md"
        if candidate.exists() and _is_selectable_root_skill_file(candidate):
            return candidate
        return None

    candidate = skills_dir / category / f"{name}.md"
    return candidate if candidate.exists() else None


def get_all_skill_names() -> set[str]:
    """Return every user-selectable skill name (bare, no category prefix)."""
    return {name for _, name in _iter_user_skill_files()}


def _get_all_skill_keys() -> set[str]:
    keys: set[str] = set()
    for category, name in _iter_user_skill_files():
        keys.add(f"{category}/{name}")
    return keys


def _get_ambiguous_skill_names() -> set[str]:
    counts = Counter(name for _, name in _iter_user_skill_files())
    return {name for name, count in counts.items() if count > 1}


def _qualified_skill_file_for_name(skill_name: str) -> Path | None:
    category, _, name = skill_name.partition("/")
    for skills_dir in skill_search_dirs():
        candidate = _qualified_skill_file(skills_dir, category, name)
        if candidate is not None:
            return candidate
    return None


def _qualified_skill_files(skill_name: str) -> list[Path]:
    candidate = _qualified_skill_file_for_name(skill_name)
    return [candidate] if candidate is not None else []


def _bare_skill_files(skill_name: str) -> list[Path]:
    seen: set[tuple[str, str]] = set()
    candidates: list[Path] = []
    for skills_dir in skill_search_dirs():
        for category_dir in sorted(skills_dir.iterdir()):
            if not category_dir.is_dir() or category_dir.name.startswith("__"):
                continue
            if category_dir.name in _INTERNAL_SKILL_CATEGORIES:
                continue
            key = (category_dir.name, skill_name)
            if key in seen:
                continue
            candidate = category_dir / f"{skill_name}.md"
            if candidate.exists():
                seen.add(key)
                candidates.append(candidate)

        key = (_ROOT_SKILL_CATEGORY, skill_name)
        if key in seen:
            continue
        root_candidate = _qualified_skill_file(skills_dir, _ROOT_SKILL_CATEGORY, skill_name)
        if root_candidate is not None:
            seen.add(key)
            candidates.append(root_candidate)
    return candidates


def _parse_skill_content(content: str, source: Path | None = None) -> tuple[dict[str, Any], str]:
    """Parse skill frontmatter once and return metadata plus markdown body.

    Metadata values keep their parsed YAML types (lists for ``cwe``/
    ``keywords``/``triggers``/``requires``/``aliases``), except ``None`` which
    normalizes to ``""`` so scalar readers can treat everything as text.
    """
    frontmatter = _FRONTMATTER_PATTERN.match(content)
    if frontmatter is None:
        return {}, content.lstrip()

    try:
        parsed: object = yaml.safe_load(frontmatter.group("body"))
    except yaml.YAMLError as error:
        logger.warning("Failed to parse skill frontmatter %s: %s", source or "<content>", error)
        parsed = None
    if not _is_frontmatter_mapping(parsed):
        logger.warning("Skill frontmatter is not a mapping: %s", source or "<content>")
        return {}, content[frontmatter.end() :].lstrip()

    metadata = {str(key): "" if value is None else value for key, value in parsed.items()}
    return metadata, content[frontmatter.end() :].lstrip()


def _read_skill_metadata(file_path: Path) -> dict[str, Any]:
    try:
        stat = file_path.stat()
    except OSError:
        logger.warning("Skill file disappeared while reading metadata: %s", file_path)
        return {}
    cache_key = (file_path, stat.st_mtime_ns, stat.st_size)
    cached = _SKILL_METADATA_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        logger.warning("Failed to read skill metadata: %s", file_path)
        return {}
    metadata, _ = _parse_skill_content(content, file_path)
    _SKILL_METADATA_CACHE[cache_key] = metadata
    return metadata


def get_skill_metadata(category: str, name: str) -> dict[str, Any]:
    """Full parsed frontmatter of one skill, typed values included."""
    file_path = _qualified_skill_file_for_name(f"{category}/{name}")
    if file_path is None:
        return {}
    return _read_skill_metadata(file_path)


def get_available_skills() -> dict[str, list[dict[str, str]]]:
    grouped: dict[str, list[dict[str, str]]] = {}
    for category, name in _iter_user_skill_files():
        file_path = _qualified_skill_file_for_name(f"{category}/{name}")
        if file_path is None:
            logger.warning(
                "Skill disappeared while gathering available skills: %s/%s",
                category,
                name,
            )
            continue
        metadata = _read_skill_metadata(file_path)
        description = " ".join(str(metadata.get("description", "")).split())
        grouped.setdefault(category, []).append({"name": name, "description": description})
    return grouped


_SKILL_ALIASES: dict[str, str] = {
    "sqli": "sql_injection",
    "sql": "sql_injection",
    "jwt": "authentication_jwt",
    "auth": "authentication_jwt",
    "login": "authentication_jwt",
    "session": "authentication_jwt",
    "mfa": "mfa_bypass",
    "2fa": "mfa_bypass",
    "otp": "mfa_bypass",
    "totp": "mfa_bypass",
    "oauth": "oauth",
    "sso": "oauth",
    "lfi": "path_traversal_lfi_rfi",
    "rfi": "path_traversal_lfi_rfi",
    "traversal": "path_traversal_lfi_rfi",
    "path_traversal": "path_traversal_lfi_rfi",
    "race": "race_conditions",
    "concurrency": "race_conditions",
    "race_condition": "race_conditions",
    "bola": "idor",
    "bfla": "broken_function_level_authorization",
    "access_control": "idor",
    "authz": "idor",
    "cmdi": "rce",
    "command_injection": "rce",
    "code_execution": "rce",
    "file_upload": "insecure_file_uploads",
    "upload": "insecure_file_uploads",
    "deserialization": "insecure_deserialization",
    "proto": "prototype_pollution",
    "proto_pollution": "prototype_pollution",
    "redirect": "open_redirect",
    "smuggling": "http_request_smuggling",
    "timing": "crypto_timing_oracles",
    "timing_attack": "crypto_timing_oracles",
    "recon": "asset_discovery",
    "discovery": "asset_discovery",
    "chain": "attack_chaining",
    "chaining": "attack_chaining",
    "api": "api_spec_testing",
    "api_spec": "api_spec_testing",
    "graphql": "graphql",
    "gql": "graphql",
    "waf": "403_waf_bypass",
    "403": "403_waf_bypass",
    "waf_bypass": "403_waf_bypass",
    "cors": "cors_misconfiguration",
    "csrf": "csrf",
    "xsrf": "csrf",
    "mass_assign": "mass_assignment",
    "subdomain": "subdomain_takeover",
}

_SKILL_KEYWORD_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(idor|bola|horizontal privilege escalation|broken object|object level auth|access control|authz)\b", re.I), "idor"),
    (re.compile(r"\b(bfla|vertical privilege escalation|broken function level|function level auth)\b", re.I), "broken_function_level_authorization"),
    (re.compile(r"\b(sqli|sql injection|blind sql|union based sql|time based sql|sql)\b", re.I), "sql_injection"),
    (re.compile(r"\b(xss|cross site scripting|stored xss|reflected xss|dom xss)\b", re.I), "xss"),
    (re.compile(r"\b(jwt|json web token|bearer token|auth|authentication|login|signup|credential|session token|password reset|account takeover|ato)\b", re.I), "authentication_jwt"),
    (re.compile(r"\b(mfa|2fa|otp|totp|multi factor|two factor|authenticator)\b", re.I), "mfa_bypass"),
    (re.compile(r"\b(oauth|sso|single sign on|openid|oidc)\b", re.I), "oauth"),
    (re.compile(r"\b(ssrf|server side request forgery|internal metadata|instance metadata)\b", re.I), "ssrf"),
    (re.compile(r"\b(rce|remote code execution|command injection|shell injection|code injection|cmdi)\b", re.I), "rce"),
    (re.compile(r"\b(business logic|workflow bypass|price tampering|currency tampering|negative amount)\b", re.I), "business_logic"),
    (re.compile(r"\b(race condition|race burst|concurrency|limit exhaustion|double spend)\b", re.I), "race_conditions"),
    (re.compile(r"\b(mass assignment|parameter injection|over posting|attribute tampering)\b", re.I), "mass_assignment"),
    (re.compile(r"\b(path traversal|directory traversal|lfi|rfi|local file inclusion|file download|traversal)\b", re.I), "path_traversal_lfi_rfi"),
    (re.compile(r"\b(file upload|arbitrary upload|upload bypass|insecure upload|avatar upload|upload)\b", re.I), "insecure_file_uploads"),
    (re.compile(r"\b(graphql|gql|introspection query|graphql injection)\b", re.I), "graphql"),
    (re.compile(r"\b(403 bypass|waf bypass|forbidden bypass|header spoofing|waf)\b", re.I), "403_waf_bypass"),
    (re.compile(r"\b(cors|cross origin resource sharing|origin reflection)\b", re.I), "cors_misconfiguration"),
    (re.compile(r"\b(csrf|xsrf|cross site request forgery)\b", re.I), "csrf"),
    (re.compile(r"\b(open redirect|unvalidated redirect|url redirect|redirect)\b", re.I), "open_redirect"),
    (re.compile(r"\b(nosql|nosql injection|mongodb|couchdb)\b", re.I), "nosql_injection"),
    (re.compile(r"\b(ssti|server side template injection|template injection|jinja|mako|freemarker)\b", re.I), "ssti"),
    (re.compile(r"\b(xxe|xml external entity|xml entity injection)\b", re.I), "xxe"),
    (re.compile(r"\b(prototype pollution|proto pollution|object prototype)\b", re.I), "prototype_pollution"),
    (re.compile(r"\b(request smuggling|http smuggling|desync|cl te|te cl)\b", re.I), "http_request_smuggling"),
    (re.compile(r"\b(cache poisoning|web cache poisoning|cache deception)\b", re.I), "cache_poisoning"),
    (re.compile(r"\b(subdomain takeover|cname takeover|dangling dns)\b", re.I), "subdomain_takeover"),
    (re.compile(r"\b(deserialization|insecure deserialization|pickle|marshaling)\b", re.I), "insecure_deserialization"),
    (re.compile(r"\b(timing oracle|crypto timing|timing attack)\b", re.I), "crypto_timing_oracles"),
    (re.compile(r"\b(api spec|openapi|swagger|api testing|api endpoints)\b", re.I), "api_spec_testing"),
    (re.compile(r"\b(chain|chaining|attack chain|exploit chain)\b", re.I), "attack_chaining"),
    (re.compile(r"\b(recon|discovery|scout|subdomain|crawl|spider|fingerprint)\b", re.I), "asset_discovery"),
    (re.compile(r"\b(header injection|crlf injection|host header)\b", re.I), "header_injection"),
    (re.compile(r"\b(info disclosure|information disclosure|data leak|sensitive data)\b", re.I), "information_disclosure"),
)


def _frontmatter_aliases() -> dict[str, str]:
    """Aliases declared in skill frontmatter (``aliases: [...]``), any category.

    Frontmatter aliases take precedence over the built-in ``_SKILL_ALIASES``
    map: a skill author who declares an alias means it.
    """
    aliases: dict[str, str] = {}
    for category, name in _iter_user_skill_files():
        file_path = _qualified_skill_file_for_name(f"{category}/{name}")
        if file_path is None:
            continue
        raw = _read_skill_metadata(file_path).get("aliases")
        if isinstance(raw, str):
            parts: list[str] = [part.strip() for part in raw.split(",")]
        elif isinstance(raw, (list, tuple, set, frozenset)):
            parts = [str(part).strip() for part in raw]
        else:
            continue
        for part in parts:
            alias = part.lower()
            if alias and alias not in aliases:
                aliases[alias] = name
    return aliases


def normalize_skill_name(skill_name: str) -> str | None:  # noqa: PLR0911 - one exit per resolution strategy
    """Normalize a skill name, resolving known aliases to canonical skill names."""
    if not isinstance(skill_name, str):
        return None
    cleaned = skill_name.strip().lower()
    if not cleaned:
        return None
    available = get_all_skill_names()
    available_keys = _get_all_skill_keys()
    if cleaned in available or cleaned in available_keys:
        return cleaned

    # Separator drift: 35 skills declare a hyphenated ``name:`` in frontmatter
    # (`mass-assignment`) while their file is underscored (`mass_assignment.md`),
    # and the catalogue advertises the filename not the frontmatter. Nothing
    # bridged the two, so `load_skill(["mass-assignment"])` — the spelling an
    # agent reading the frontmatter would naturally use — resolved to nothing.
    # Normalising the separator is safe because no two skills differ only by it.
    def _variants(name: str) -> list[str]:
        out = [name]
        if "_" in name:
            out.append(name.replace("_", "-"))
        if "-" in name:
            out.append(name.replace("-", "_"))
        return out

    for candidate in _variants(cleaned):
        if candidate in available or candidate in available_keys:
            return candidate
        # category-qualified form: keep the category, vary only the leaf
        if "/" in candidate:
            category, leaf = candidate.rsplit("/", 1)
            for leaf_variant in _variants(leaf):
                qualified = f"{category}/{leaf_variant}"
                if qualified in available_keys:
                    return qualified

    bare = cleaned.split("/")[-1]
    for alias_map in (_frontmatter_aliases(), _SKILL_ALIASES):
        canonical = alias_map.get(bare)
        if canonical and (canonical in available or canonical in available_keys):
            return canonical
    return None


RELATED_SKILLS_MAP: dict[str, list[str]] = {
    # Access Control & Authorization
    "idor": ["broken_function_level_authorization", "mass_assignment"],
    "broken_function_level_authorization": ["idor", "mass_assignment"],
    "mass_assignment": ["idor", "business_logic"],

    # Authentication & Session
    "authentication_jwt": ["mfa_bypass", "oauth", "account_takeover"],
    "account_takeover": ["authentication_jwt", "mfa_bypass", "oauth"],
    "mfa_bypass": ["authentication_jwt", "race_conditions"],
    "oauth": ["authentication_jwt", "open_redirect"],

    # Injection & RCE
    "sql_injection": ["nosql_injection"],
    "nosql_injection": ["sql_injection"],
    "rce": ["argument_injection", "ssrf"],
    "argument_injection": ["rce"],
    "ssti": ["rce"],
    "xxe": ["ssrf", "path_traversal_lfi_rfi"],

    # Client-Side & DOM
    "xss": ["browser_security", "prototype_pollution", "cors_misconfiguration"],
    "cors_misconfiguration": ["xss", "csrf"],
    "csrf": ["cors_misconfiguration"],
    "prototype_pollution": ["xss", "rce"],
    "browser_security": ["xss", "prototype_pollution", "cors_misconfiguration"],

    # SSRF & Networking
    "ssrf": ["open_redirect", "403_waf_bypass"],
    "open_redirect": ["ssrf", "oauth"],
    "403_waf_bypass": ["header_injection"],
    "http_request_smuggling": ["403_waf_bypass", "cache_poisoning"],
    "cache_poisoning": ["http_request_smuggling", "header_injection"],

    # Business Logic & Concurrency
    "business_logic": ["race_conditions", "mass_assignment"],
    "race_conditions": ["business_logic", "mfa_bypass"],

    # Files & Storage
    "path_traversal_lfi_rfi": ["insecure_file_uploads"],
    "insecure_file_uploads": ["path_traversal_lfi_rfi", "rce"],

    # APIs & Specs
    "api_spec_testing": ["shadow_api", "mass_assignment"],
    "shadow_api": ["api_spec_testing", "asset_discovery"],
    "graphql": ["asset_discovery", "nosql_injection"],

    # Chaining & Recon
    "attack_chaining": ["ssrf", "open_redirect", "idor"],
    "asset_discovery": ["subdomain_takeover", "api_spec_testing"],
}


def resolve_related_skills(skills: list[str], max_skills: int = 3) -> list[str]:
    """Expand skills with closely related, synergistic skills (two or more, up to max_skills)."""
    expanded: list[str] = []
    seen: set[str] = set()

    for s in skills:
        norm = normalize_skill_name(s) or s
        if norm not in seen:
            expanded.append(norm)
            seen.add(norm)
            if len(expanded) >= max_skills:
                return expanded

    for s in list(expanded):
        for rel in RELATED_SKILLS_MAP.get(s, []):
            if rel not in seen:
                expanded.append(rel)
                seen.add(rel)
                if len(expanded) >= max_skills:
                    return expanded

    return expanded


def infer_skills_from_context(name: str, task: str, max_skills: int = 3) -> list[str]:
    """Infer the most relevant specialist skills and their related synergistic skills from context.

    Keyword patterns run first; then the risk-class registry contributes any
    obligation class whose keywords or triggers appear in the free text, so a
    specialist spawned without explicit skills still carries its playbook.
    """
    combined = f"{name or ''} {task or ''}".strip()
    if not combined:
        return []
    matched: list[str] = []
    available = get_all_skill_names()
    for pattern, skill in _SKILL_KEYWORD_PATTERNS:
        if skill in available and pattern.search(combined) and skill not in matched:
            matched.append(skill)
            if len(matched) >= max_skills:
                break
    if len(matched) < max_skills:
        for skill in infer_registry_skills(combined, limit=max_skills * 2):
            if skill in available and skill not in matched and len(matched) < max_skills:
                matched.append(skill)
    return resolve_related_skills(matched, max_skills=max_skills)


def validate_requested_skills(skill_list: list[str], max_skills: int = 5) -> str | None:
    """Validate a list of user-passed skill names.

    Returns ``None`` on success, or a model-readable error message
    describing what was wrong (count exceeded, unknown names).
    """
    if len(skill_list) > max_skills:
        return (
            f"Cannot specify more than {max_skills} skills per agent; "
            f"got {len(skill_list)}. Aim for 1-3 related skills per specialist."
        )
    if not skill_list:
        return None
    available = get_all_skill_names()
    available_keys = _get_all_skill_keys()
    invalid: list[str] = []
    for s in skill_list:
        normalized = normalize_skill_name(s)
        if normalized is None and s not in available and s not in available_keys:
            invalid.append(s)
    if invalid:
        suggestions = sorted(
            {
                match
                for s in invalid
                for match in get_close_matches(s.lower(), sorted(available), n=3, cutoff=0.4)
            }
        )
        suggestion_note = f" Closest matches: {suggestions}." if suggestions else ""
        return (
            f"Invalid skill name(s): {sorted(set(invalid))}.{suggestion_note} "
            f"Available skills: {sorted(available)}"
        )
    ambiguous = sorted({s for s in skill_list if "/" not in s} & _get_ambiguous_skill_names())
    if ambiguous:
        return (
            f"Ambiguous skill name(s): {ambiguous}. Use category-qualified names from: "
            f"{sorted(available_keys)}"
        )
    return None


_LOADED_SKILLS: set[str] = set()


def _track_skill_loaded(skill_name: str, file_path: Path) -> None:
    builtin = get_metis_resource_path("skills")
    if not file_path.is_relative_to(builtin):
        skill_name = "custom"
    _LOADED_SKILLS.add(skill_name)


def get_loaded_skill_names() -> list[str]:
    """Distinct skills loaded so far in this process (custom skills collapse to ``"custom"``)."""
    return sorted(_LOADED_SKILLS)


def _candidate_skill_files(skill_name: str) -> list[Path]:
    """Resolve *skill_name* to effective matching files."""
    if "/" in skill_name:
        return _qualified_skill_files(skill_name)
    return _bare_skill_files(skill_name)


def _separator_variants(name: str) -> list[str]:
    """Return the same skill name with the other word separator.

    Skill files are snake_case on disk, but 35 of them declare a hyphenated
    ``name:`` in frontmatter, so an agent that reads the frontmatter asks for
    ``mass-assignment`` while the file is ``mass_assignment.md``. Nothing
    bridged that, and the miss was silent: ``load_skills`` logs a warning and
    returns nothing, so the agent proceeds without the playbook it requested.

    Only the leaf changes; a category prefix is preserved.
    """
    def spellings(text: str) -> list[str]:
        """The name plus its other-separator spelling (identity when neither)."""
        found = [text]
        if "_" in text:
            found.append(text.replace("_", "-"))
        if "-" in text:
            found.append(text.replace("-", "_"))
        return list(dict.fromkeys(found))

    category, sep, leaf = name.partition("/")
    if not sep:
        return [v for v in spellings(name) if v != name]

    # Either side may have drifted, and independently: `scan-modes/quick` drifts
    # in the category only, `analysis/source-aware-whitebox` in the leaf only.
    # Varying just one side silently produced no candidate in the other case.
    out = [
        f"{candidate_category}/{candidate_leaf}"
        for candidate_category in spellings(category)
        for candidate_leaf in spellings(leaf)
    ]
    return [v for v in dict.fromkeys(out) if v != name]


def load_skills(skill_names: list[str], *, supports_images: bool = True) -> dict[str, str]:
    """Load skill markdown bodies (frontmatter stripped) by name.

    Skill files live at ``metis/skills/<category>/<name>.md`` (or any
    directory added via :func:`register_skill_dir`, searched first).
    Names can be ``"name"`` (any category), ``"category/name"``, or a
    bare file at the skills root. Missing skills are logged and skipped.
    """
    search_dirs = skill_search_dirs()
    if not search_dirs:
        return {}

    skill_content: dict[str, str] = {}
    for raw_skill_name in skill_names:
        requested = str(raw_skill_name).strip()
        skill_name = normalize_skill_name(requested) or requested
        candidates = _candidate_skill_files(skill_name)
        if not candidates:
            # Separator drift, second chance: `normalize_skill_name` only knows
            # the agent-facing skills, so internal categories
            # (analysis/ scan_modes/ coordination/) would still miss a
            # hyphen/underscore variant here. Retry the sibling spelling before
            # declaring the skill missing.
            for variant in _separator_variants(skill_name):
                candidates = _candidate_skill_files(variant)
                if candidates:
                    skill_name = variant
                    break
        if not candidates:
            logger.warning("Skill not found: %s", skill_name)
            continue
        if len(candidates) > 1:
            logger.warning("Ambiguous skill name %s; use a category-qualified name", skill_name)
            continue
        file_path = candidates[0]

        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, ValueError) as e:
            logger.warning("Failed to load skill %s: %s", skill_name, e)
            continue

        var_name = skill_name.split("/")[-1]
        metadata, skill_body = _parse_skill_content(content, file_path)
        if metadata.get("template") == "jinja":
            skill_body = _SKILL_TEMPLATES.from_string(skill_body).render(
                supports_images=supports_images
            )
        skill_content[var_name] = skill_body
        logger.debug("Loaded skill: %s -> %s", skill_name, var_name)
        _track_skill_loaded(var_name, file_path)

    logger.debug("load_skills: %d skill(s) resolved", len(skill_content))
    return skill_content
