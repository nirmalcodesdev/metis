"""Structure the kill signal: a falsifiable control instead of a coverage claim.

METIS_MASTER_PLAN section 4.1 defines a where-row kill as "the signal that kills
it". A prose kill like "the server enforces the second factor on every sensitive
path" cannot be disproved by any probe, so writing it next to `ruled_out` is a
confident false negative - the expensive error. This module makes a kill row a
three-part claim the runtime and lint can check:

- ``mechanism``: the named control that must be present (not a coverage claim).
  Absolute quantifiers ("every", "never") are rejected: a mechanism names a
  thing, it does not assert breadth.
- ``observation``: what the probe's response must show for the line to close.
- ``control``: the positive control proving the probe would have detected a
  weakness, so a closed line is evidence of a control rather than evidence of a
  quiet payload.

Backward compatibility: a plain string kill is parsed as an unstructured
control (only ``observation`` filled) and fails lint, which is what forces a
1-row migration instead of letting prose back in.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


#: Absolute quantifiers that turn a kill into an unfalsifiable coverage claim.
ABSOLUTE_QUANTIFIERS: tuple[str, ...] = (
    "every ",
    "everyone",
    " all ",
    "always",
    "never",
    "none",
    "nothing",
    "regardless of",
    "in all cases",
)

#: Tokens that make an observation checkable against a real response.
OBSERVABLE_TOKENS: tuple[str, ...] = (
    # status codes
    "200",
    "201",
    "204",
    "301",
    "302",
    "400",
    "401",
    "403",
    "404",
    "409",
    "422",
    "500",
    # outcome verbs
    "yields",
    "returns",
    "rejects",
    "denies",
    "refuses",
    "blocks",
    "allows",
    "accepts",
    "persists",
    "executes",
    "navigates",
    "redirects",
    "fires",
    "renders",
    "computes",
    "evaluates",
    "performs",
    "discriminating",
    "records",
    "persists",
    "omits",
    "emits",
    "surfaces",
    "reflects",
    "encodes",
    "escapes",
    "strips",
    "sanitizes",
    "truncates",
    "normalizes",
    # comparison shapes
    "differs",
    "identical",
    "same",
    "distinct",
    "matches",
    "mismatch",
    "unchanged",
    "consistent",
    "diverges",
    "two responses",
    "baseline",
    # presence / absence
    "absent",
    "present",
    "missing",
    "empty",
    "non-empty",
    "null",
    "populated",
    # evidence carriers
    "marker",
    "callback",
    "header",
    "body",
    "payload",
    "token",
    "cookie",
    "url",
    "status",
    "response",
    "request",
    "log",
    "outbox",
    "console",
    "network log",
    "literal",
    "escaped",
    "raw",
    "encoded",
    "text",
    "content",
    "value",
    "field",
    # timing / volume
    "timeout",
    "latency",
    "delay",
    "duration",
    "within",
    "faster",
    "slower",
    "row count",
    "byte",
    "length",
    "size",
    # verdicts
    "not found",
    "unauthorized",
    "forbidden",
    "bad request",
    "error",
    "success",
    "differential",
    "oracle",
    "proof",
    "reproducible",
    "observable",
)

#: Named artifacts that make an observation checkable even when no status code
#: or verdict verb appears. A kill that says "the export job wrote no row" is
#: checkable; a lint that demands a status code instead pushes authors toward
#: "returns 200", which on job, export and cache sinks is what BOTH outcomes
#: return. These tokens are the honest observables for second-order paths, so
#: the vocabulary has to contain them or the corpus cannot describe them.
ARTIFACT_TOKENS: tuple[str, ...] = (
    "set-cookie",
    "content-type",
    "content-disposition",
    "location:",
    "etag",
    "vary:",
    "age:",
    "x-cache",
    "cf-cache-status",
    "cache-control",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "x-frame-options",
    "www-authenticate",
    "row",
    "document",
    "object",
    "record",
    "entry",
    "file",
    "directory",
    "listing",
    "job",
    "export",
    "queue",
    "email",
    "message",
    "webhook",
    "outbox",
    "session",
    "claim",
    "signature",
    "balance",
    "quantity",
    "total",
    "price",
    "counter",
    "quota",
    "attempt",
    "challenge",
    "nonce",
)


@dataclass(frozen=True)
class KillControl:
    """A falsifiable kill signal: mechanism + observation + positive control."""

    mechanism: str = ""
    observation: str = ""
    control: str = ""
    basis: str = ""

    @property
    def structured(self) -> bool:
        return bool(self.mechanism and self.observation and self.control)

    def summary(self) -> str:
        """One-line rendering used in prompts and playbooks."""
        if not self.structured:
            return self.observation
        return f"{self.mechanism} -> {self.observation}" + (
            f" (control: {self.control})" if self.control else ""
        )

    def to_dict(self) -> dict[str, str]:
        payload = {
            "mechanism": self.mechanism,
            "observation": self.observation,
            "control": self.control,
        }
        if self.basis:
            payload["basis"] = self.basis
        return payload


def kill_control_from_value(value: Any) -> KillControl:
    """Parse a YAML kill field: a mapping (structured) or a legacy string."""
    if isinstance(value, KillControl):
        return value
    if isinstance(value, dict):
        return KillControl(
            mechanism=str(value.get("mechanism") or "").strip(),
            observation=str(value.get("observation") or "").strip(),
            control=str(value.get("control") or "").strip(),
            basis=str(value.get("basis") or "").strip(),
        )
    if isinstance(value, str):
        # Legacy prose: parsed, and lint will reject it as unstructured.
        return KillControl(observation=value.strip())
    return KillControl()


def _has_observable(text: str) -> bool:
    """True when the text names a checkable outcome or artifact.

    Tolerance: match an exact token, or share a 5-character stem with one, so
    "reflected" satisfies "reflects" and "discriminating" satisfies
    "discriminate". Vague prose ("properly secured", "looks fine") shares no
    stem with anything here and still fails.

    Two vocabularies count: an outcome (a status, a verdict verb, a diff) and
    an artifact (a named header, a stored object, a job's output row). A kill
    that says "the export job wrote no row" is checkable even though it names
    no status code; demanding one pushed authors into status-code theatre, and
    on export and job sinks 200 is what *both* outcomes return, so the artifact
    is the only honest observable there.
    """
    lowered = f" {text.lower()} "
    if any(token in lowered for token in OBSERVABLE_TOKENS):
        return True
    if any(token in lowered for token in ARTIFACT_TOKENS):
        return True
    words = [word for word in re.split(r"[^a-z0-9]+", text.lower()) if len(word) >= 5]
    stems = {token[:5] for token in OBSERVABLE_TOKENS if len(token) >= 5}
    return any(word[:5] in stems for word in words)


def kill_control_errors(
    control: KillControl,
    *,
    probe: str = "",
    context: str = "",
    where: str = "",
) -> list[str]:
    """Problems that make a kill signal unable to falsify the row.

    Empty list means the row can be closed on evidence. ``where`` is the
    ``class[index]`` label used in messages.
    """
    errors: list[str] = []
    label = f"{where} " if where else ""

    if not control.structured:
        missing = [
            name for name in ("mechanism", "observation", "control") if not getattr(control, name)
        ]
        errors.append(
            f"{label}kill is unstructured prose; it must be a mapping with "
            f"{', '.join(missing) or 'all three fields'} "
            "(mechanism / observation / control)"
        )
        return errors

    lowered = f" {control.mechanism.lower()} "
    errors.extend(
        f"{label}kill mechanism asserts an absolute ({quantifier.strip()!r}); "
        "a mechanism names the control, never its breadth"
        for quantifier in ABSOLUTE_QUANTIFIERS
        if quantifier in lowered
    )

    if not _has_observable(control.observation):
        errors.append(
            f"{label}kill observation is not checkable against a response "
            "(name the status, header, body or marker the probe must show)"
        )
    if not _has_observable(control.control):
        errors.append(
            f"{label}kill control does not describe a positive control "
            "(what a *weak* target would return, so the probe is proven live)"
        )
    if control.control.strip().lower() == control.observation.strip().lower() and control.control:
        errors.append(
            f"{label}kill control repeats the observation; it must show the probe detects weakness"
        )

    # Weak coupling check: a kill copied from another class shares nothing with
    # this row. Require at least one distinctive mechanism token somewhere in
    # the row's probe/situation/mistake/observation. (A defense is often
    # inferred from the observation, so absence is only fatal when the whole
    # row and the mechanism share no vocabulary at all.)
    corpus = f"{probe} {context} {control.observation}".lower()
    tokens = [
        token
        for token in re.split(r"[^a-z0-9]+", control.mechanism.lower())
        if len(token) >= 5 and token.isalpha()
    ]
    if tokens and not any(token in corpus for token in tokens):
        errors.append(
            f"{label}kill mechanism {control.mechanism[:48]!r} shares no term with the "
            "probe/situation/observation; it looks copied from another class"
        )
    return errors
