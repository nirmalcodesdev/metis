"""Credential profiles: BYO LLM, proxy, and mailbox settings.

Secrets never leave the gateway. ``public`` views mask every secret field, and
the plaintext is only materialised when a worker is being spawned, as
environment variables the engine already reads.
"""

from __future__ import annotations

import secrets as _secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from metis.interface.web.db import utc_now
from metis.interface.web.secrets_store import decrypt_fields, encrypt_fields


if TYPE_CHECKING:
    import sqlite3
    from pathlib import Path

KINDS = ("llm", "proxy", "mailbox")

#: Fields that must be present for a profile to be usable.
REQUIRED: dict[str, tuple[str, ...]] = {
    "llm": ("model", "api_key"),
    "proxy": ("server",),
    "mailbox": ("email", "password"),
}

#: Fields that are encrypted at rest and masked on the way out.
SECRET_FIELDS: dict[str, frozenset[str]] = {
    "llm": frozenset({"api_key"}),
    "proxy": frozenset({"password"}),
    "mailbox": frozenset({"password"}),
}

MASK = "••••"


class ProfileError(ValueError):
    """Raised when a profile cannot be created, read, or applied."""


@dataclass(frozen=True, slots=True)
class Profile:
    id: str
    kind: str
    name: str
    is_default: bool
    created_at: str
    updated_at: str
    fields: dict[str, Any]


def mask_value(value: str) -> str:
    """Show just enough to recognise a secret, never enough to use it."""
    if len(value) <= 4:
        return MASK
    return f"{MASK}{value[-4:]}"


def _public_fields(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    secret_names = SECRET_FIELDS.get(kind, frozenset())
    return {
        key: (mask_value(str(value)) if key in secret_names and value else value)
        for key, value in fields.items()
    }


def _validate(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    if kind not in KINDS:
        raise ProfileError(f"kind must be one of {', '.join(KINDS)}")
    cleaned = {
        str(key): str(value).strip()
        for key, value in fields.items()
        if value is not None and str(value).strip()
    }
    missing = [name for name in REQUIRED[kind] if not cleaned.get(name)]
    if missing:
        raise ProfileError(f"{kind} profile needs {', '.join(missing)}")
    return cleaned


def _row(row: sqlite3.Row, data_dir: Path) -> Profile:
    return Profile(
        id=str(row["id"]),
        kind=str(row["kind"]),
        name=str(row["name"]),
        is_default=bool(row["is_default"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        fields=decrypt_fields(data_dir, str(row["secret"])),
    )


def public(profile: Profile) -> dict[str, Any]:
    """Shape returned by the API: secrets masked, no ciphertext."""
    return {
        "id": profile.id,
        "kind": profile.kind,
        "name": profile.name,
        "is_default": profile.is_default,
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
        "fields": _public_fields(profile.kind, profile.fields),
    }


def list_profiles(connection: sqlite3.Connection, data_dir: Path) -> list[Profile]:
    rows = connection.execute("SELECT * FROM profiles ORDER BY kind, name").fetchall()
    return [_row(row, data_dir) for row in rows]


def get_profile(connection: sqlite3.Connection, data_dir: Path, profile_id: str) -> Profile:
    row = connection.execute("SELECT * FROM profiles WHERE id = ?", (profile_id,)).fetchone()
    if row is None:
        raise ProfileError("profile not found")
    return _row(row, data_dir)


def create_profile(
    connection: sqlite3.Connection,
    data_dir: Path,
    *,
    kind: Any,
    name: Any,
    fields: Any,
    created_by: str | None = None,
    is_default: bool = False,
) -> Profile:
    kind_name = str(kind or "")
    label = str(name or "").strip()
    if not label:
        raise ProfileError("name is required")
    if not isinstance(fields, dict):
        raise ProfileError("fields must be an object")
    cleaned = _validate(kind_name, fields)
    profile_id = _secrets.token_hex(6)
    now = utc_now()
    if is_default:
        connection.execute("UPDATE profiles SET is_default = 0 WHERE kind = ?", (kind_name,))
    connection.execute(
        """
        INSERT INTO profiles
            (id, kind, name, secret, is_default, created_at, updated_at, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            profile_id,
            kind_name,
            label,
            encrypt_fields(data_dir, cleaned),
            1 if is_default else 0,
            now,
            now,
            created_by,
        ),
    )
    connection.commit()
    return get_profile(connection, data_dir, profile_id)


def update_profile(
    connection: sqlite3.Connection,
    data_dir: Path,
    profile_id: str,
    *,
    name: Any = None,
    fields: Any = None,
    is_default: bool | None = None,
) -> Profile:
    current = get_profile(connection, data_dir, profile_id)
    changes: dict[str, Any] = {}
    if name is not None:
        label = str(name).strip()
        if not label:
            raise ProfileError("name is required")
        changes["name"] = label
    if fields is not None:
        if not isinstance(fields, dict):
            raise ProfileError("fields must be an object")
        merged = dict(current.fields)
        secret_names = SECRET_FIELDS.get(current.kind, frozenset())
        for key, value in fields.items():
            text = "" if value is None else str(value)
            # The UI only ever sees a masked secret, so an unchanged mask means
            # "keep what is stored" rather than "set the api key to dots".
            if text.strip() == "" and key in secret_names:
                continue
            if text.startswith(MASK):
                continue
            merged[str(key)] = text.strip()
        changes["secret"] = encrypt_fields(data_dir, _validate(current.kind, merged))
    if is_default:
        connection.execute(
            "UPDATE profiles SET is_default = 0 WHERE kind = ? AND id != ?",
            (current.kind, current.id),
        )
        changes["is_default"] = 1
    if not changes:
        raise ProfileError("nothing to update")
    changes["updated_at"] = utc_now()
    assignments = ", ".join(f"{column} = ?" for column in changes)
    connection.execute(
        f"UPDATE profiles SET {assignments} WHERE id = ?",  # noqa: S608 - fixed column names
        (*changes.values(), current.id),
    )
    connection.commit()
    return get_profile(connection, data_dir, current.id)


def delete_profile(connection: sqlite3.Connection, data_dir: Path, profile_id: str) -> None:
    profile = get_profile(connection, data_dir, profile_id)
    connection.execute("DELETE FROM profiles WHERE id = ?", (profile.id,))
    connection.commit()


def default_profile(connection: sqlite3.Connection, data_dir: Path, kind: str) -> Profile | None:
    row = connection.execute(
        "SELECT * FROM profiles WHERE kind = ? AND is_default = 1", (kind,)
    ).fetchone()
    return _row(row, data_dir) if row is not None else None


def profile_env(kind: str, fields: dict[str, Any]) -> dict[str, str]:
    """Environment variables the engine reads, for one profile."""
    env: dict[str, str] = {}
    if kind == "llm":
        env["METIS_LLM"] = str(fields.get("model", ""))
        env["LLM_API_KEY"] = str(fields.get("api_key", ""))
        if fields.get("api_base"):
            env["LLM_API_BASE"] = str(fields["api_base"])
        if fields.get("api_type"):
            env["METIS_API_TYPE"] = str(fields["api_type"])
    elif kind == "proxy":
        env["METIS_PROXY_ENABLED"] = "1"
        env["METIS_PROXY_SERVER"] = str(fields.get("server", ""))
        if fields.get("provider"):
            env["METIS_PROXY_PROVIDER"] = str(fields["provider"])
        if fields.get("username"):
            env["METIS_PROXY_USERNAME"] = str(fields["username"])
        if fields.get("password"):
            env["METIS_PROXY_PASSWORD"] = str(fields["password"])
    elif kind == "mailbox":
        account = str(fields.get("account") or "a").lower()
        if account not in {"a", "b", "c"}:
            raise ProfileError("mailbox account must be a, b, or c")
        upper = account.upper()
        env[f"METIS_MAIL_USER_{upper}_EMAIL"] = str(fields.get("email", ""))
        env[f"METIS_MAIL_USER_{upper}_PASSWORD"] = str(fields.get("password", ""))
        if fields.get("host"):
            env[f"METIS_MAIL_USER_{upper}_HOST"] = str(fields["host"])
        if fields.get("port"):
            env[f"METIS_MAIL_USER_{upper}_PORT"] = str(fields["port"])
    else:
        raise ProfileError(f"unknown profile kind {kind}")
    return {key: value for key, value in env.items() if value}


#: The three mailbox slots the engine reads, in display order.
MAILBOX_ACCOUNTS = ("a", "b", "c")


def _mailbox_account(profile: Profile) -> str | None:
    account = str(profile.fields.get("account") or "").strip().lower()
    return account if account in MAILBOX_ACCOUNTS else None


def resolve_env(
    connection: sqlite3.Connection,
    data_dir: Path,
    overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    """Every env var a worker should receive from the stored profiles.

    LLM and proxy are singular — one default each. Mailboxes are not: the
    engine reads three independent credential slots (``A``/``B``/``C``) so the
    agent can drive three logged-in browser identities at once, and an
    operator who configured all three expects all three to arrive. Reading
    only ``default_profile("mailbox")`` silently dropped two of them.
    """
    chosen = {key: value.strip() for key, value in (overrides or {}).items() if value}
    records = list_profiles(connection, data_dir)
    env: dict[str, str] = {}

    for kind in ("llm", "proxy"):
        profile = None
        selected_id = chosen.get(f"{kind}_profile_id")
        if selected_id:
            candidate = next((item for item in records if item.id == selected_id), None)
            profile = candidate if candidate is not None and candidate.kind == kind else None
        if profile is None:
            profile = default_profile(connection, data_dir, kind)
        if profile is not None:
            env.update(profile_env(profile.kind, profile.fields))

    mailboxes = [item for item in records if item.kind == "mailbox"]
    fallback = default_profile(connection, data_dir, "mailbox")
    used: set[str] = set()
    for account in MAILBOX_ACCOUNTS:
        selected_id = chosen.get(f"mailbox_{account}_profile_id") or (
            chosen.get("mailbox_profile_id") if account == "a" else None
        )
        explicit = next((item for item in mailboxes if item.id == selected_id), None)
        if explicit is not None and _mailbox_account(explicit) not in {None, account}:
            explicit = None
        # Slot-matching is the common case: profiles created through the
        # console are labelled with the slot they authenticate.
        slot_match = next(
            (
                item
                for item in mailboxes
                if item.id not in used and _mailbox_account(item) == account
            ),
            None,
        )
        # A profile predating the slot labels, or an unlabelled default, fills
        # the first slot rather than vanishing from the environment.
        loose = None
        if account == "a":
            loose = next(
                (
                    item
                    for item in [fallback, *mailboxes]
                    if item is not None and item.id not in used and _mailbox_account(item) is None
                ),
                None,
            )
        profile = explicit or slot_match or loose
        if profile is None or profile.id in used:
            continue
        used.add(profile.id)
        env.update(profile_env(profile.kind, {**profile.fields, "account": account}))

    return env


__all__ = [
    "KINDS",
    "MAILBOX_ACCOUNTS",
    "MASK",
    "SECRET_FIELDS",
    "Profile",
    "ProfileError",
    "create_profile",
    "default_profile",
    "delete_profile",
    "get_profile",
    "list_profiles",
    "mask_value",
    "profile_env",
    "public",
    "resolve_env",
    "update_profile",
]
