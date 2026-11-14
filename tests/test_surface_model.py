"""Attack-surface model: normalizer, persistence, spec parsing, reconciliation.

These tests pin the recon-mapping contract end to end:

- URL normalization is deterministic so the union never double-counts.
- Spec templates match concrete traffic (path shapes, method-agnostic).
- ``compute_surface_gaps`` returns exactly the declared endpoints that were
  never exercised.
- The store hydrates per run and contributes applicability signals only while
  bound — unbound residue never promotes a class.
- Bootstrap probe output parses into per-URL outcomes.
- The finish-gate error builder produces actionable text and yields None when
  everything reconciles.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import metis.recon.surface as surface_module
import metis.skills.applicability as applicability_module
from metis.recon.bootstrap_probes import parse_probe_output
from metis.recon.surface import (
    compute_surface_gaps,
    concrete_path_matches_template,
    get_global_surface,
    hydrate_surface_from_disk,
    normalize_url,
    parse_openapi_spec,
    persist_surface,
    route_key,
    surface_gate_error,
    surface_is_bound,
)
from metis.tools.notes import tools as notes_tools
from metis.tools.threat_model import tools as threat_model_tools


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


# ---------------------------------------------------------------------------

def test_normalize_url_is_deterministic() -> None:
    assert normalize_url("HTTPS://App.Example.com/") == "https://app.example.com/"
    assert normalize_url("http://app.example.com:80/api") == "http://app.example.com/api"
    assert normalize_url("https://app.example.com:443/api/") == "https://app.example.com/api"
    assert normalize_url("https://app.example.com/api?b=2&a=1") == (
        "https://app.example.com/api?b=2&a=1"
    )
    assert normalize_url("") == ""
    assert route_key("get", "https://App.com/x/") == route_key("GET", "https://app.com/x")


def test_concrete_path_matches_template() -> None:
    assert concrete_path_matches_template("/api/users/123", "/api/users/{id}")
    assert concrete_path_matches_template("/api/users", "/api/users")
    assert not concrete_path_matches_template("/api/users/123/orders", "/api/users/{id}")
    assert not concrete_path_matches_template("/api/posts/123", "/api/users/{id}")


def _openapi() -> dict[str, Any]:
    return {
        "openapi": "3.0.0",
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users": {
                "get": {
                    "parameters": [{"name": "page", "in": "query", "schema": {}}],
                    "responses": {},
                },
                "post": {"responses": {}},
            },
            "/users/{id}": {"delete": {"responses": {}}},
        },
    }


def test_parse_openapi_spec_extracts_operations() -> None:
    endpoints = parse_openapi_spec(json.dumps(_openapi()))
    keys = {f"{e['method']} {e['path']}" for e in endpoints}
    assert keys == {"GET /users", "POST /users", "DELETE /users/{id}"}
    get_users = next(e for e in endpoints if e["method"] == "GET")
    assert get_users["params"] == ["page"]
    assert all(e["auth"] for e in endpoints)


def test_parse_openapi_spec_tolerates_garbage() -> None:
    assert parse_openapi_spec("not a spec") == []
    assert parse_openapi_spec('{"paths": "nope"}') == []


def test_compute_surface_gaps_finds_unexercised_operations() -> None:
    spec = {
        "GET /users": {"method": "GET", "path": "/users"},
        "DELETE /users/{id}": {"method": "DELETE", "path": "/users/{id}"},
        "GET /admin": {"method": "GET", "path": "/admin"},
    }
    crawled = [
        ("GET", "https://app.example.com/users?page=2"),
        ("DELETE", "https://app.example.com/users/42"),
    ]
    gaps = compute_surface_gaps(spec, crawled)
    assert gaps["total_spec"] == 3
    assert gaps["covered"] == 2
    assert [m["path"] for m in gaps["missing"]] == ["/admin"]


def test_surface_gate_error_text_and_none() -> None:
    gaps = compute_surface_gaps(
        {"GET /admin": {"method": "GET", "path": "/admin"}}, [("GET", "https://t.local/users")]
    )
    error = surface_gate_error(gaps)
    assert error is not None
    assert "SURFACE_GAPS_INCOMPLETE" in error
    assert "GET /admin" in error
    assert surface_gate_error({"missing": []}) is None


def test_hydrate_persist_roundtrip(tmp_path: Path) -> None:
    hydrate_surface_from_disk(tmp_path)
    assert surface_is_bound()
    model = get_global_surface()
    model.record_route("GET", "https://App.Example.com:443/api/users/", "test")
    model.record_probe("openapi.json", "https://app.example.com/openapi.json", 200, "{}")
    persist_surface()

    # A second hydrate must not wipe a bound store's own persisted content.
    hydrate_surface_from_disk(tmp_path)
    snapshot = get_global_surface().snapshot()
    assert any(r["url"] == "https://app.example.com/api/users" for r in snapshot["routes"].values())
    assert snapshot["probes"]


def test_unbound_surface_never_blocks_or_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("metis.recon.surface._surface_path", None)
    assert surface_is_bound() is False
    monkeypatch.setattr(notes_tools, "_notes_path", None)
    monkeypatch.setattr(threat_model_tools, "_store_path", None)
    assert applicability_module.collect_scan_signals() == []


def test_bound_surface_routes_promote_classes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("metis.tools.notes.tools._notes_path", None)
    monkeypatch.setattr("metis.tools.threat_model.tools._store_path", None)
    hydrate_surface_from_disk(tmp_path)
    try:
        model = get_global_surface()
        model.record_route("GET", "https://target.local/actuator/health", "test")
        signals = applicability_module.collect_scan_signals()
        assert any("actuator" in text for text in signals)
        applicable = applicability_module.evaluate_applicable_classes(signals)
        assert "shadow_api" in applicable
    finally:
        with surface_module._surface_lock:
            surface_module._surface = surface_module.SurfaceModel()


def test_parse_probe_output_pairs_status_and_body() -> None:
    stdout = (
        "STATUS 200 https://t.local/robots.txt\n"
        "BODY https://t.local/robots.txt\n"
        "User-agent: *\n"
        "STATUS 000 https://t.local/openapi.json\n"
        "STATUS 404 https://t.local/graphiql\n"
    )
    outcomes = parse_probe_output(stdout)
    assert outcomes[0] == {
        "status": 200,
        "url": "https://t.local/robots.txt",
        "body": "User-agent: *",
    }
    assert outcomes[1] == {"status": 0, "url": "https://t.local/openapi.json", "body": ""}
    assert outcomes[2]["status"] == 404


def test_surface_registry_record_route_dedupes_sources(tmp_path: Path) -> None:
    hydrate_surface_from_disk(tmp_path)
    model = get_global_surface()
    model.record_route("GET", "https://t.local/api", "probe")
    model.record_route("GET", "https://t.local/api/", "crawler")
    snapshot = model.snapshot()
    assert len(snapshot["routes"]) == 1
    record = next(iter(snapshot["routes"].values()))
    assert record["sources"] == ["probe", "crawler"]
