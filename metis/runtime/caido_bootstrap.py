"""Caido client bootstrap and reconnect.

The Caido CLI runs as an in-container sidecar listening on
``127.0.0.1:48080`` *inside* the sandbox, supervised by
``containers/caido-supervisor.sh`` (restart on crash or listener stall). We
grab a guest token by ``session.exec()``-ing curl from inside the container,
then construct a host-side :class:`caido_sdk_client.Client` against the
runtime's exposed-port URL for all subsequent SDK calls.

``bootstrap_caido`` is used at scan bring-up. ``reconnect_caido`` rebuilds the
client after the sidecar died mid-scan and re-selects the same project, so
captured traffic (and the ``http_exchange_ids`` evidence checked by the
anti-hallucination gate) survives a supervisor-driven restart.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from typing import Any

    from agents.sandbox.session import BaseSandboxSession
    from caido_sdk_client import Client


logger = logging.getLogger(__name__)


_LOGIN_AS_GUEST_BODY = (
    '{"query":"mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"}'
)

# One scan gets one dedicated container with its own caido-cli instance, so a
# fixed project name cannot collide across scans.
_SANDBOX_PROJECT_NAME = "sandbox"


async def _login_as_guest(
    session: BaseSandboxSession,
    *,
    container_url: str,
    attempts: int = 10,
) -> str:
    """``session.exec`` curl to fetch a guest token; retry until ready.

    Caido's GraphQL listener may not be up the instant the container starts.
    The retry loop also doubles as the Caido readiness probe — no separate TCP
    healthcheck needed. During a reconnect it waits through the supervisor's
    restart gap instead.
    """
    last_err: str | None = None
    for i in range(1, attempts + 1):
        result = await session.exec(
            "curl",
            "--noproxy",
            "*",
            "-fsS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            _LOGIN_AS_GUEST_BODY,
            f"{container_url}/graphql",
            timeout=15,
        )
        if result.ok():
            try:
                payload = json.loads(result.stdout)
                token = (
                    payload.get("data", {})
                    .get("loginAsGuest", {})
                    .get("token", {})
                    .get("accessToken")
                )
                if token:
                    return str(token)
                last_err = f"loginAsGuest returned no token: {payload}"
            except json.JSONDecodeError as exc:
                last_err = f"unparseable response: {exc}: {result.stdout!r}"
        else:
            stderr = result.stderr.decode("utf-8", errors="replace")[:200]
            last_err = f"curl exit {result.exit_code}: {stderr}"
        logger.debug("loginAsGuest attempt %d/%d failed: %s", i, attempts, last_err)
        await asyncio.sleep(min(2.0 * i, 8.0))

    raise RuntimeError(f"loginAsGuest failed after {attempts} attempts: {last_err}")


async def _connect(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
    attempts: int = 10,
) -> Client:
    """Log in as guest and return a connected SDK client.

    The login retry loop doubles as the readiness probe, so this call waits
    through a sidecar restart gap when used during a reconnect.
    """
    # The Caido SDK (and its generated GraphQL schema) is slow to import and is
    # only needed once a sandbox is actually being bootstrapped, so it is
    # imported here rather than at module scope.
    from caido_sdk_client import Client, TokenAuthOptions

    access_token = await _login_as_guest(session, container_url=container_url, attempts=attempts)

    client = Client(host_url, auth=TokenAuthOptions(token=access_token))
    try:
        # connect() is inside the guard as well: a cancellation there (scan
        # teardown while the connect is still in flight) would otherwise
        # leave the half-connected transport behind.
        await client.connect()
    except BaseException:
        # The client never reaches the caller if connect fails, so close it
        # here to avoid leaking the transport.
        with contextlib.suppress(Exception):
            await client.aclose()
        raise
    return client


async def bootstrap_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
) -> tuple[Client, str]:
    """Connect to the in-container Caido sidecar and select the scan's project.

    Returns ``(client, project_id)``.

    Projects are created TEMPORARY because the sidecar runs with
    ``--allow-guests`` and a guest login may only create temporary projects;
    asking for a persistent project is rejected with
    ``PermissionDeniedUserError``, which used to make bring-up fail and left
    every traffic query answering "Could not acquire a connection to the
    database".

    Survival across a sidecar restart is provided by the project catalog
    instead of by the persistent flag: an existing project is re-used (matched
    by name) before a new one is created, and the supervisor restarts
    ``caido-cli`` against the same ``--data-path``, so the catalog and its
    captured traffic survive. ``reconnect_caido`` re-selects the same id.
    """
    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)

    client = await _connect(session, host_url=host_url, container_url=container_url)
    try:
        project = await _reuse_or_create_sandbox_project(client)
        await client.project.select(project.id)
    except BaseException:
        # The client never reaches the session bundle if connect or project
        # setup fails, so close it here to avoid leaking the transport.
        with contextlib.suppress(Exception):
            await client.aclose()
        raise
    logger.info("Caido project selected: %s", project.id)
    try:
        from metis.tools.proxy.caido_api import sync_caido_upstream_proxy
        from metis.tools.proxy_manager.engine import get_proxy_manager

        mgr = get_proxy_manager()
        if mgr.enabled:
            eff_proxy = mgr.get_effective_proxy_url(with_auth=True)
            sync_caido_upstream_proxy(
                effective_proxy_url=eff_proxy,
                enabled=True,
                caido_base_url=host_url,
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not sync upstream proxy on Caido bootstrap: %s", exc)
    return client, str(project.id)


async def reconnect_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
    project_id: str | None,
) -> tuple[Client, str]:
    """Rebuild the Caido client after a sidecar restart and re-select the project.

    Prefers the project captured before the restart so evidence ids keep
    resolving; falls back to the scan's ``sandbox`` project by name, and
    creates a fresh one when neither exists (e.g. the sidecar came back with
    an empty data directory).
    """
    logger.info("Reconnecting Caido client (host=%s, container=%s)", host_url, container_url)

    # Fewer attempts than bring-up: the supervisor usually restarts caido-cli
    # within seconds, and a failed reconnect simply surfaces to the caller,
    # which retries on its next tool call.
    client = await _connect(session, host_url=host_url, container_url=container_url, attempts=6)
    selected_id: str | None = None
    try:
        if project_id:
            try:
                await client.project.select(project_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Caido project %s is unavailable after restart (%s); "
                    "falling back to the sandbox project",
                    project_id,
                    exc,
                )
            else:
                selected_id = project_id
                logger.info("Caido project re-selected after restart: %s", project_id)
        if selected_id is None:
            selected_id = await _select_sandbox_project(client)
    except BaseException:
        with contextlib.suppress(Exception):
            await client.aclose()
        raise

    try:
        from metis.tools.proxy.caido_api import sync_caido_upstream_proxy
        from metis.tools.proxy_manager.engine import get_proxy_manager

        mgr = get_proxy_manager()
        mgr.caido_base_url = host_url
        if mgr.enabled:
            test_res = mgr.test_connection()
            if test_res.get("success"):
                eff_proxy = mgr.get_effective_proxy_url(with_auth=True)
                sync_caido_upstream_proxy(
                    effective_proxy_url=eff_proxy,
                    enabled=True,
                    caido_base_url=host_url,
                )
            else:
                logger.warning(
                    "Upstream proxy test failed on Caido reconnect (%s). Tripping circuit breaker.",
                    test_res.get("error"),
                )
                mgr.disable()
        else:
            sync_caido_upstream_proxy(
                enabled=False,
                caido_base_url=host_url,
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not sync upstream proxy on Caido reconnect: %s", exc)

    return client, selected_id


async def _reuse_or_create_sandbox_project(client: Client) -> Any:
    """Return the scan's ``sandbox`` project, re-using an existing one first.

    Re-use matters for two reasons: a guest may only create TEMPORARY
    projects (so a persistent one is impossible), and a sidecar restart keeps
    ``--data-path``, so the project created before the restart is still in the
    catalog with its captured traffic. Creating a fresh project on every
    bring-up would silently detach the evidence ids filed so far.
    """
    from caido_sdk_client.types import CreateProjectOptions

    with contextlib.suppress(Exception):
        for project in await client.project.list():
            if getattr(project, "name", "") == _SANDBOX_PROJECT_NAME:
                logger.info("Re-using existing Caido project: %s", project.id)
                return project
    project = await client.project.create(
        CreateProjectOptions(name=_SANDBOX_PROJECT_NAME, temporary=True),
    )
    logger.info("Created Caido project: %s", project.id)
    return project


async def _select_sandbox_project(client: Client) -> str:
    """Select the scan's ``sandbox`` project, creating it if needed."""
    project = await _reuse_or_create_sandbox_project(client)
    await client.project.select(project.id)
    return str(project.id)
