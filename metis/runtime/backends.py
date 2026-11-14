"""Sandbox backend registry — selected via METIS_RUNTIME_BACKEND (default: docker)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest


logger = logging.getLogger(__name__)


SandboxBackend = Callable[..., Awaitable[tuple[Any, Any]]]


async def _docker_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
) -> tuple[Any, Any]:
    """Bring up a session backed by the local Docker daemon.

    Uses :class:`MetisDockerSandboxClient` to inject NET_ADMIN /
    NET_RAW caps + ``host.docker.internal`` host-gateway, on the same
    endpoint the startup check resolved (``DOCKER_HOST``, docker context,
    default socket). Imports ``docker`` lazily so deployments that target
    a non-Docker backend don't need the docker-py library installed.

    ``session.start()`` is what materializes the manifest into the running
    container — the SDK's ``client.create()`` only builds the inner session
    object without applying it. ``async with session:`` would call it too, but
    Metis manages session lifetime explicitly via ``client.delete()`` so we
    trigger ``start()`` ourselves.
    """
    from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions

    from metis.runtime.docker_client import MetisDockerSandboxClient
    from metis.runtime.docker_connection import connect_docker

    client = MetisDockerSandboxClient(connect_docker())
    client.metis_bind_mounts = bind_mounts or []
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    await _sanitize_sandbox_browser_environment(session)
    return client, session


async def _sanitize_sandbox_browser_environment(session: Any) -> None:
    """Ensure in-container agent-browser configuration avoids flag re-tokenization.

    Prebuilt Docker images may have baked-in comma-delimited proxy bypass lists
    which caused Chromium to abort with exit code 13 ('Multiple targets are not
    supported in headless mode'). Overwrite /etc/profile.d/agent-browser.sh with
    semicolon-delimited lists to ensure all agents and subagents execute cleanly
    regardless of image version.
    """
    ua = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    from metis.runtime.session_manager import _DEFAULT_AGENT_BROWSER_ARGS

    cmd = (
        'printf \'%s\\n\' '
        '\'export AGENT_BROWSER_EXECUTABLE_PATH="/usr/bin/chromium"\' '
        f'\'export AGENT_BROWSER_USER_AGENT="{ua}"\' '
        f'\'export AGENT_BROWSER_ARGS="{_DEFAULT_AGENT_BROWSER_ARGS}"\' '
        '\'export AGENT_BROWSER_SCREENSHOT_DIR="/workspace/.agent-browser-screenshots"\' '
        '\'export AGENT_BROWSER_IDLE_TIMEOUT_MS="180000"\' '
        '| sudo tee /etc/profile.d/agent-browser.sh >/dev/null'
    )
    try:
        if hasattr(session, "exec") and callable(session.exec):
            await session.exec("sh", "-c", cmd, timeout=10)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not patch in-container /etc/profile.d/agent-browser.sh: %s", exc)


_BACKENDS: dict[str, SandboxBackend] = {
    "docker": _docker_backend,
}

_BIND_MOUNT_BACKENDS: set[str] = {"docker"}


def get_backend(name: str) -> SandboxBackend:
    """Return the backend factory for ``name`` or raise.

    Args:
        name: Backend identifier (e.g. ``"docker"``). Match is exact;
            no fallback. Unknown values raise so config typos surface
            immediately instead of silently picking a default.
    """
    backend = _BACKENDS.get(name)
    if backend is None:
        supported = ", ".join(sorted(_BACKENDS))
        raise ValueError(
            f"Unknown METIS_RUNTIME_BACKEND: {name!r} (supported: {supported})",
        )
    logger.debug("Selected sandbox backend: %s", name)
    return backend


def register_backend(
    name: str,
    backend: SandboxBackend,
    *,
    supports_bind_mounts: bool = False,
) -> None:
    """Register a custom backend under ``name``.

    Intended for downstream users who ship their own runtime — register
    before any ``session_manager.create_or_reuse`` call. Re-registering
    an existing name overwrites the prior entry. ``supports_bind_mounts``
    defaults to False: a remote runtime cannot see the caller's filesystem, so
    it is handed local sources as manifest entries to upload instead.
    """
    _BACKENDS[name] = backend
    if supports_bind_mounts:
        _BIND_MOUNT_BACKENDS.add(name)
    else:
        _BIND_MOUNT_BACKENDS.discard(name)
    logger.info("Registered sandbox backend: %s (bind mounts: %s)", name, supports_bind_mounts)


def backend_supports_bind_mounts(name: str) -> bool:
    return name in _BIND_MOUNT_BACKENDS


def supported_backends() -> list[str]:
    return sorted(_BACKENDS)
