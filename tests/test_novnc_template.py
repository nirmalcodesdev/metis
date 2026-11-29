"""The desktop URL must be rewritable at the source for self-hosted deploys."""

from __future__ import annotations

import pytest

from metis.runtime.session_manager import format_novnc_url, novnc_url_template


def test_template_expands_host_and_port() -> None:
    rendered = format_novnc_url(
        "https://{host}/b/{port}/vnc.html", scheme="https", host="edge.example.test", port=9301
    )
    assert rendered == "https://edge.example.test/b/9301/vnc.html"


def test_template_can_pin_the_scheme() -> None:
    rendered = format_novnc_url(
        "https://desk.example.test/{port}{path}", scheme="http", host="127.0.0.1", port=6080
    )
    assert rendered == "https://desk.example.test/6080/vnc.html"


def test_template_that_drops_the_host_is_refused() -> None:
    with pytest.raises(ValueError, match="unexpanded"):
        format_novnc_url("https://{host}/{port}", scheme="https", host="{host}", port=1)


def test_no_template_means_default_behaviour(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("METIS_NOVNC_URL_TEMPLATE", raising=False)
    assert novnc_url_template() is None
    monkeypatch.setenv("METIS_NOVNC_URL_TEMPLATE", "  ")
    assert novnc_url_template() is None
    monkeypatch.setenv("METIS_NOVNC_URL_TEMPLATE", "https://{host}:{port}{path}")
    assert novnc_url_template() == "https://{host}:{port}{path}"
