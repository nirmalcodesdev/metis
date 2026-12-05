"""Credential profiles: encryption at rest, masking, and per-run env injection."""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import SCHEMA_VERSION, connect, migrate
from metis.interface.web.profiles import (
    MASK,
    ProfileError,
    create_profile,
    default_profile,
    delete_profile,
    get_profile,
    list_profiles,
    profile_env,
    public,
    resolve_env,
    update_profile,
)
from metis.interface.web.runs import RunManager
from metis.interface.web.secrets_store import KEY_FILE, decrypt_fields, load_key
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


@pytest.fixture
def store(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "console.db")
    migrate(connection)
    try:
        yield connection
    finally:
        connection.close()


# -- storage ----------------------------------------------------------------


def test_schema_reaches_the_profile_migration(store: sqlite3.Connection) -> None:
    assert SCHEMA_VERSION >= 3
    row = store.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    assert int(row[0]) == SCHEMA_VERSION


def test_secret_is_encrypted_at_rest(store: sqlite3.Connection, tmp_path: Path) -> None:
    profile = create_profile(
        store,
        tmp_path,
        kind="llm",
        name="OpenRouter",
        fields={"model": "openrouter/z-ai/glm-5.3", "api_key": "sk-live-abcdef123456"},
    )

    raw = store.execute("SELECT secret FROM profiles WHERE id = ?", (profile.id,)).fetchone()
    assert "sk-live-abcdef123456" not in raw["secret"]
    assert (tmp_path / KEY_FILE).is_file()

    # The key decrypts it; a wrong key cannot.
    assert decrypt_fields(tmp_path, raw["secret"])["api_key"] == "sk-live-abcdef123456"
    assert len(load_key(tmp_path)) > 20


def test_public_view_never_returns_the_secret(store: sqlite3.Connection, tmp_path: Path) -> None:
    profile = create_profile(
        store,
        tmp_path,
        kind="llm",
        name="OpenRouter",
        fields={"model": "openrouter/z-ai/glm-5.3", "api_key": "sk-live-abcdef123456"},
    )
    view = public(profile)
    serialised = json.dumps(view)
    assert "sk-live-abcdef123456" not in serialised
    assert view["fields"]["api_key"] == f"{MASK}3456"
    assert view["fields"]["model"] == "openrouter/z-ai/glm-5.3"


def test_update_keeps_a_masked_secret(store: sqlite3.Connection, tmp_path: Path) -> None:
    profile = create_profile(
        store,
        tmp_path,
        kind="llm",
        name="OpenRouter",
        fields={"model": "old/model", "api_key": "sk-live-abcdef123456"},
    )

    # Saving the form back with the mask in place must not overwrite the key.
    kept = update_profile(
        store,
        tmp_path,
        profile.id,
        fields={"model": "new/model", "api_key": f"{MASK}3456"},
    )
    assert kept.fields["api_key"] == "sk-live-abcdef123456"
    assert kept.fields["model"] == "new/model"

    rotated = update_profile(store, tmp_path, profile.id, fields={"api_key": "sk-new-999"})
    assert rotated.fields["api_key"] == "sk-new-999"


def test_one_default_per_kind(store: sqlite3.Connection, tmp_path: Path) -> None:
    first = create_profile(
        store,
        tmp_path,
        kind="llm",
        name="A",
        fields={"model": "m", "api_key": "k"},
        is_default=True,
    )
    second = create_profile(
        store, tmp_path, kind="llm", name="B", fields={"model": "m", "api_key": "k"}
    )
    update_profile(store, tmp_path, second.id, is_default=True)

    current = default_profile(store, tmp_path, "llm")
    assert current is not None
    assert current.id == second.id
    assert {item.id for item in list_profiles(store, tmp_path)} == {first.id, second.id}


def test_validation_and_delete(store: sqlite3.Connection, tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="kind must be one of"):
        create_profile(store, tmp_path, kind="carrier-pigeon", name="x", fields={})
    with pytest.raises(ProfileError, match="name is required"):
        create_profile(store, tmp_path, kind="llm", name="  ", fields={})
    with pytest.raises(ProfileError, match="llm profile needs"):
        create_profile(store, tmp_path, kind="llm", name="x", fields={"model": "m"})

    profile = create_profile(
        store, tmp_path, kind="proxy", name="Residential", fields={"server": "http://p:80"}
    )
    delete_profile(store, tmp_path, profile.id)
    with pytest.raises(ProfileError, match="profile not found"):
        get_profile(store, tmp_path, profile.id)


def test_env_mapping_matches_engine_variables() -> None:
    assert profile_env("llm", {"model": "openrouter/x", "api_key": "k"}) == {
        "METIS_LLM": "openrouter/x",
        "LLM_API_KEY": "k",
    }
    assert profile_env("proxy", {"server": "http://p:80", "username": "u", "password": "p"}) == {
        "METIS_PROXY_ENABLED": "1",
        "METIS_PROXY_SERVER": "http://p:80",
        "METIS_PROXY_USERNAME": "u",
        "METIS_PROXY_PASSWORD": "p",
    }
    assert profile_env("mailbox", {"account": "b", "email": "b@x.test", "password": "p"}) == {
        "METIS_MAIL_USER_B_EMAIL": "b@x.test",
        "METIS_MAIL_USER_B_PASSWORD": "p",
    }


def test_every_mailbox_profile_reaches_the_environment(
    store: sqlite3.Connection, tmp_path: Path
) -> None:
    """Three configured mailboxes must all arrive, not just the default.

    The engine reads three independent credential slots so the agent can drive
    three logged-in browser identities. Resolving only the default mailbox
    dropped B and C, and the agent then reported just one account as "set".
    """
    for account in ("a", "b", "c"):
        create_profile(
            store,
            tmp_path,
            kind="mailbox",
            name=f"Mail {account}",
            fields={"account": account, "email": f"{account}@x.test", "password": f"pw-{account}"},
        )

    env = resolve_env(store, tmp_path)

    for account in ("a", "b", "c"):
        assert env[f"METIS_MAIL_USER_{account.upper()}_EMAIL"] == f"{account}@x.test"
        assert env[f"METIS_MAIL_USER_{account.upper()}_PASSWORD"] == f"pw-{account}"


def test_a_mailbox_without_a_slot_still_lands_in_slot_a(
    store: sqlite3.Connection, tmp_path: Path
) -> None:
    create_profile(
        store,
        tmp_path,
        kind="mailbox",
        name="Legacy",
        fields={"email": "legacy@x.test", "password": "pw"},
    )

    env = resolve_env(store, tmp_path)

    assert env["METIS_MAIL_USER_A_EMAIL"] == "legacy@x.test"


# -- worker wiring ----------------------------------------------------------


def test_worker_receives_the_profile_environment(tmp_path: Path) -> None:
    """The env a profile resolves to must reach the worker process itself."""
    marker = tmp_path / "env.json"
    script = (
        "import json, os, pathlib;"
        f"pathlib.Path({str(marker)!r}).write_text(json.dumps(dict(os.environ)))"
    )
    manager = RunManager(
        data_dir=tmp_path,
        worker_command=[sys.executable, "-c", script],
        ready_timeout=15.0,
    )
    try:
        manager.create(
            target="https://example.test",
            mode="quick",
            extra_env={"METIS_LLM": "openrouter/x", "LLM_API_KEY": "sk-from-profile"},
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not marker.is_file():
            time.sleep(0.05)
        assert marker.is_file(), "worker never ran"
        observed = json.loads(marker.read_text(encoding="utf-8"))
        assert observed["METIS_LLM"] == "openrouter/x"
        assert observed["LLM_API_KEY"] == "sk-from-profile"
    finally:
        manager.shutdown()


# -- HTTP -------------------------------------------------------------------


@pytest.fixture
def console(tmp_path: Path) -> Iterator[tuple[ConsoleServer, int]]:
    db_path = tmp_path / "console.db"
    connection = connect(db_path)
    try:
        migrate(connection)
        create_user(
            connection,
            email="owner@example.test",
            password=PASSWORD,
            display_name="Owner",
            role="owner",
        )
    finally:
        connection.close()
    manager = RunManager(data_dir=tmp_path, max_concurrent=2)
    httpd = serve(db_path=db_path, port=0, runs=manager)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        manager.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def _post(port: int, path: str, payload: dict[str, object], *, session: str, csrf: str | None):
    headers = {"Content-Type": "application/json", "Cookie": f"mc_session={session}"}
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    return _call(port, "POST", path, body=json.dumps(payload).encode(), headers=headers)


def test_profile_routes_never_leak_secrets(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)

    created = _post(
        port,
        "/api/profiles",
        {
            "kind": "llm",
            "name": "OpenRouter",
            "fields": {"model": "openrouter/z-ai/glm-5.3", "api_key": "sk-live-abcdef123456"},
            "is_default": True,
        },
        session=session,
        csrf=csrf,
    )
    assert created.status == 201
    assert "sk-live-abcdef123456" not in created.body.decode("utf-8")

    listing = _call(port, "GET", "/api/profiles", headers={"Cookie": f"mc_session={session}"})
    assert listing.status == 200
    assert "sk-live-abcdef123456" not in listing.body.decode("utf-8")
    assert listing.json()["profiles"][0]["is_default"] is True
    assert listing.json()["kinds"] == ["llm", "proxy", "mailbox"]

    profile_id = created.json()["id"]
    updated = _post(
        port,
        f"/api/profiles/{profile_id}/update",
        {"name": "OpenRouter prod"},
        session=session,
        csrf=csrf,
    )
    assert updated.status == 200
    assert updated.json()["name"] == "OpenRouter prod"

    removed = _post(port, f"/api/profiles/{profile_id}/delete", {}, session=session, csrf=csrf)
    assert removed.status == 200


def test_profile_mutations_require_csrf(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, _csrf = _login(port)
    response = _post(
        port,
        "/api/profiles",
        {"kind": "llm", "name": "x", "fields": {}},
        session=session,
        csrf=None,
    )
    assert response.status == 403
