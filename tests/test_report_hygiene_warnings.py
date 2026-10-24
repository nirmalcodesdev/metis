"""Report-hygiene warnings: heuristic advisory flags shown back to the filing agent."""

from __future__ import annotations

from metis.tools.reporting.tool import _report_hygiene_warnings


def _warnings(
    *,
    impact: str = "",
    poc_description: str = "",
    poc_script_code: str = "",
) -> str | None:
    return _report_hygiene_warnings(
        impact=impact,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
    )


def test_no_warning_for_demonstrated_impact_and_clean_poc() -> None:
    result = _warnings(
        impact="The attacker read another tenant's invoice via the /api/invoices endpoint.",
        poc_description="1. Log in as tenant A. 2. Request invoice 42 owned by tenant B.",
        poc_script_code="curl -H 'Cookie: session=a' https://app.example.com/api/invoices/42",
    )
    assert result is None


def test_speculative_impact_phrasing_is_flagged() -> None:
    result = _warnings(
        impact="This could allow an attacker to read arbitrary records.",
        poc_description="Steps here that are long enough to outweigh the impact text.",
        poc_script_code="curl https://app.example.com/",
    )
    assert result is not None
    assert "speculative phrasing" in result


def test_speculative_impact_variants_are_flagged() -> None:
    for phrase in (
        "may lead to remote code execution",
        "might enable data exfiltration",
        "potentially result in account takeover",
        "Possibly give an attacker admin access",
    ):
        result = _warnings(
            impact=phrase,
            poc_description="Long enough reproduction steps to keep the length check quiet here.",
            poc_script_code="curl https://app.example.com/",
        )
        assert result is not None, phrase
        assert "speculative phrasing" in result, phrase


def test_non_speculative_wording_is_not_flagged() -> None:
    result = _warnings(
        impact="The response disclosed the account's email address and session token.",
        poc_description="Request the profile endpoint without the authorization header.",
        poc_script_code="curl https://app.example.com/api/me",
    )
    assert result is None


def test_smart_punctuation_in_poc_is_flagged() -> None:
    result = _warnings(
        impact="Demonstrated past-tense impact that stays shorter than the proof below.",
        poc_description="Send the payload below to the search parameter.",
        poc_script_code="curl 'https://app.example.com/?q=<script>alert(“xss”)</script>'",
    )
    assert result is not None
    assert "typographic punctuation" in result
    assert "201c" in result  # left double quote


def test_impact_longer_than_poc_is_flagged() -> None:
    result = _warnings(
        impact="A" * 200,
        poc_description="Do the thing.",
        poc_script_code="run()",
    )
    assert result is not None
    assert "claims more than it proves" in result


def test_multiple_warnings_are_joined() -> None:
    result = _warnings(
        impact="This may allow an attacker to do many things that are described at great "
        "and unnecessary length far beyond the proof offered below.",
        poc_description="Short.",
        poc_script_code="curl http://x/\u2192",
    )
    assert result is not None
    assert "speculative phrasing" in result
    assert "typographic punctuation" in result
    assert "claims more than it proves" in result


def test_empty_fields_produce_no_warning() -> None:
    assert _warnings() is None
