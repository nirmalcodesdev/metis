"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import logging
import os
import sys
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest

from metis.config import load_settings
from metis.runtime.backends import backend_supports_bind_mounts, get_backend
from metis.runtime.caido_bootstrap import bootstrap_caido, reconnect_caido
from metis.runtime.caido_handle import CaidoBootstrapHandle, SharedCaidoClient
from metis.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.sandbox.session import BaseSandboxSession

    from metis.runtime.status import StatusSink


logger = logging.getLogger(__name__)


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080

# Host env vars forwarded into the sandbox to tune the in-container caido-cli
# supervisor (containers/caido-supervisor.sh) when the operator sets them.
_CAIDO_SUPERVISOR_ENV_VARS: tuple[str, ...] = (
    "CAIDO_HEALTH_INTERVAL",
    "CAIDO_HEALTH_TIMEOUT",
    "CAIDO_HEALTH_FAILURES",
    "CAIDO_RESTART_BACKOFF_MAX",
    "CAIDO_HEALTHY_RESET_SECONDS",
    "CAIDO_STARTUP_TIMEOUT",
)

_DEFAULT_AGENT_BROWSER_ARGS = (
    "--disable-blink-features=AutomationControlled,"
    "--no-first-run,"
    "--no-default-browser-check,"
    "--lang=en-US,"
    "--enable-webgl,"
    "--ignore-gpu-blocklist,"
    "--use-gl=angle,"
    "--use-angle=swiftshader,"
    "--enable-unsafe-swiftshader,"
    "--proxy-bypass-list=<-loopback>;challenges.cloudflare.com;*.kasada.io;client.datadome.co;*.perimeterx.net;*.humansecurity.com;*.akamaized.net;geo.captcha-delivery.com;*.arkoselabs.com;*.recaptcha.net;*.hcaptcha.com"
)


def _caido_supervisor_env() -> dict[str, str]:
    """Forward operator-set Caido supervisor knobs into the sandbox environment."""
    forwarded: dict[str, str] = {}
    for name in _CAIDO_SUPERVISOR_ENV_VARS:
        value = os.environ.get(name, "").strip()
        if value:
            forwarded[name] = value
    return forwarded


# In-container noVNC gateway port for interactive browser access.
_CONTAINER_NOVNC_PORT = 6080

_CONTAINER_EXPOSED_PORTS: tuple[int, ...] = (_CONTAINER_CAIDO_PORT, _CONTAINER_NOVNC_PORT)


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

#: Boot-time reaping of sandboxes whose bind-mount source disappeared.
#:
#: A run's workspace lives under the console's ``runs/<id>/`` directory and is
#: bind-mounted at ``/workspace``. Deleting that run directory (a hard delete,
#: or a restart that wipes ``runs/``) while its container is still alive leaves
#: Docker holding a mount whose source no longer exists. Inside the container
#: ``/workspace`` then resolves to ENOENT for *every* path operation: ``mkdir``
#: fails with "No such file or directory", so ``/workspace/.metis`` can never be
#: created, so the Caido persistence sync can never write ``caido-data.tar``, so
#: the sidecar restarts against an empty database every time and the scan loses
#: its proxy. The container also cannot be ``docker exec``'d without ``-w /``,
#: because the image's ``WorkingDir`` is the vanished path.
#:
#: Such a container is unrecoverable — its mount can only be repaired by
#: recreating it — so the fix is to reap them instead of inheriting them.
_REAP_ONCE_ENV = "METIS_REAP_DANGLING_SANDBOXES"


def _workspace_sources(bind_mounts: list[dict[str, Any]]) -> list[str]:
    """Host paths backing ``/workspace``, for the dangling-mount guard."""
    return [
        str(mount["source"])
        for mount in bind_mounts
        if mount.get("target") == _WORKSPACE_ROOT and mount.get("source")
    ]


def _cached_workspace_intact(bundle: dict[str, Any]) -> bool:
    """Whether a cached bundle's bind-mount sources still exist on the host.

    A bundle with no workspace bind mount (``persist_workspace`` false) has
    nothing to check and is always reusable.
    """
    if not bundle.get("persist_workspace"):
        return True
    sources = bundle.get("workspace_sources") or []
    for source in sources:
        try:
            if not Path(str(source)).is_dir():
                return False
        except OSError:
            return False
    return True


def _reap_dangling_sandboxes() -> int:
    """Remove Metis sandboxes whose bind-mount source no longer exists.

    Returns the number of containers removed. Best-effort throughout: this runs
    at bring-up and must never prevent a scan from starting.
    """
    try:
        # Optional backend: imported lazily so non-Docker deployments do not
        # need docker-py present just to load this module.
        from metis.runtime.docker_connection import connect_docker  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - docker is optional for non-docker backends
        return 0

    import docker as _docker  # noqa: PLC0415 - only needed when Docker is the backend

    removed = 0
    try:
        client = connect_docker()
    except Exception:  # noqa: BLE001
        return 0
    try:
        containers = client.containers.list()
    except Exception:  # noqa: BLE001
        with contextlib.suppress(Exception):
            client.close()
        return 0

    for container in containers:
        try:
            mounts = container.attrs.get("Mounts") or []
        except Exception:  # noqa: BLE001 - skip containers we cannot inspect
            logger.debug("could not inspect mounts for %s", container.name, exc_info=True)
            continue
        # Only consider sandboxes carrying a bind mount at /workspace. That is
        # the mount this module creates, and requiring it keeps us from
        # touching unrelated containers that happen to have a stale volume.
        if not any(mount.get("Destination") == _WORKSPACE_ROOT for mount in mounts):
            continue
        dangling = [
            mount
            for mount in mounts
            if mount.get("Type") == "bind"
            and mount.get("Source")
            and not Path(str(mount["Source"])).is_dir()
        ]
        if not dangling:
            continue
        names = ", ".join(str(m.get("Source")) for m in dangling)
        logger.warning(
            "Reaping sandbox %s: bind-mount source vanished (%s)",
            container.name,
            names,
        )
        try:
            container.remove(force=True)
            removed += 1
        except _docker.errors.DockerException:
            logger.exception("Could not reap sandbox %s", container.name)
    with contextlib.suppress(Exception):
        client.close()
    return removed

_PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex")

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".metis-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644


def _normalize_host_address(host: str) -> str:
    """Normalize wildcard or loopback addresses reported by Docker into 127.0.0.1.

    On Windows (Docker Desktop / WSL2), Docker port inspection frequently reports
    HostIp="0.0.0.0" or "::". Winsock rejects destination connections to 0.0.0.0
    with [WinError 10049] (ERR_ADDRESS_INVALID in browsers). Normalizing to 127.0.0.1
    ensures host-side tools and browsers can reliably connect.
    """
    clean = host.strip()
    if clean in ("0.0.0.0", "::", "[::]", "", "0"):
        return "127.0.0.1"
    return clean


def _host_identity_env() -> dict[str, str]:
    # Read the platform through a local so it is not narrowed to whichever OS is
    # type-checking: comparing sys.platform directly makes one of these branches
    # statically dead, and which one flips between Linux and macOS.
    platform_name: str = sys.platform
    if platform_name != "linux":
        return {}
    # Bind-mount ownership only needs mapping on Linux, where the container uid
    # must match the host's.
    getuid_fn = getattr(os, "getuid", None)
    getgid_fn = getattr(os, "getgid", None)
    uid = str(getuid_fn()) if callable(getuid_fn) else "1000"
    gid = str(getgid_fn()) if callable(getgid_fn) else "1000"
    return {"METIS_HOST_UID": uid, "METIS_HOST_GID": gid}


def _make_container_writable(path: Path) -> None:
    """Let the sandbox user write into a host directory bind-mounted for it.

    ``build_bind_mounts`` runs in the console process, which on a self-hosted
    install is root. ``mkdir`` therefore yields a root-owned ``0755`` directory,
    while the container runs as ``pentester`` (uid 1000). Docker preserves the
    host owner across a bind mount, so the container sees a directory it can
    read but not write: ``mkdir /workspace/.metis`` fails with EACCES, the Caido
    persistence sync can never write its snapshot, and the sidecar restarts
    against an empty database every time it is recycled.

    Grant group/other write so the bind mount is usable regardless of the uid
    the container happens to run as; keep the owner the same so an install whose
    container *is* root is unaffected.
    """
    try:
        mode = path.stat().st_mode & 0o777
        if mode & 0o022 == 0o022:
            return
        path.chmod(mode | 0o022)
    except OSError:
        logger.debug("could not make %s container-writable", path, exc_info=True)


def build_bind_mounts(
    local_sources: list[dict[str, Any]],
    *,
    workspace_dir: Path | None = None,
) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    ws_resolved: Path | None = None
    if workspace_dir is not None:
        ws_resolved = Path(workspace_dir).expanduser().resolve()
        ws_resolved.mkdir(parents=True, exist_ok=True)
        _make_container_writable(ws_resolved)
        bind_mounts.append(
            {"source": str(ws_resolved), "target": _WORKSPACE_ROOT, "read_only": False}
        )
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        if ws_resolved is not None:
            subdir = ws_resolved / str(ws_subdir).strip("/")
            subdir.mkdir(parents=True, exist_ok=True)
            _make_container_writable(subdir)
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = bool(src.get("read_only"))
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": read_only})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items —
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file — are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


_REAPED = False


def _reap_dangling_sandboxes_once() -> int:
    """Run :func:`_reap_dangling_sandboxes` at most once per process.

    Cheap enough to call on every bring-up, but repeating a full
    ``docker ps`` sweep per scan is pointless: the orphans are only created by
    a run directory disappearing, which a single sweep at bring-up already
    clears.
    """
    global _REAPED  # noqa: PLW0603 - one-shot process-level flag
    if _REAPED:
        return 0
    _REAPED = True
    if os.environ.get(_REAP_ONCE_ENV, "1").strip().lower() in {"0", "false", "no"}:
        return 0
    try:
        removed = _reap_dangling_sandboxes()
    except Exception:  # noqa: BLE001 - never block a scan on housekeeping
        logger.debug("dangling sandbox reap failed", exc_info=True)
        return 0
    if removed:
        logger.warning("Reaped %d sandbox(es) with a vanished workspace mount", removed)
    return removed


async def create_or_reuse(  # noqa: PLR0915
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    workspace_dir: Path | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container. When
    ``workspace_dir`` is supplied and the backend supports bind mounts, it is
    bind-mounted at ``/workspace`` so all scripts, wordlists, artifacts, and
    synced Caido state survive container exit and terminal closure.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        if _cached_workspace_intact(cached):
            logger.info("Reusing existing sandbox session for scan %s", scan_id)
            return cached
        # The workspace this session was mounted from is gone: the session is
        # unusable (see _REAP_ONCE_ENV). Drop it and build a fresh one rather
        # than hand back a container whose /workspace resolves to ENOENT.
        logger.warning(
            "Cached sandbox session for scan %s lost its workspace mount; rebuilding",
            scan_id,
        )
        _SESSION_CACHE.pop(scan_id, None)

    backend_name = load_settings().runtime.backend
    backend = get_backend(backend_name)

    _reap_dangling_sandboxes_once()

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = build_bind_mounts(local_sources, workspace_dir=workspace_dir)
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # agent-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "HOST_GATEWAY": "host.docker.internal",
                **_host_identity_env(),
                "http_proxy": container_caido_url,
                "https_proxy": container_caido_url,
                "ALL_PROXY": container_caido_url,
                "NO_PROXY": "localhost,127.0.0.1",
                "no_proxy": "localhost,127.0.0.1",
                "AGENT_BROWSER_ARGS": _DEFAULT_AGENT_BROWSER_ARGS,
                **_caido_supervisor_env(),
            },
        ),
    )

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s)",
        scan_id,
        backend_name,
        image,
    )

    async def _bring_up() -> tuple[Any, Any]:
        report("Starting sandbox container")
        client, session = await _create_or_discard(
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=_CONTAINER_EXPOSED_PORTS,
                bind_mounts=bind_mounts,
            )
        )
        try:
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
        scheme = "https" if caido_endpoint.tls else "http"
        host = _normalize_host_address(caido_endpoint.host)
        host_caido_url = f"{scheme}://{host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        return host_caido_url

    def _caido(session: Any, host_caido_url: str) -> Any:
        """Start the bootstrap that yields the scan's :class:`SharedCaidoClient`.

        The reconnect closure lets the shared client rebuild itself when the
        in-container supervisor restarts caido-cli mid-scan, re-selecting the
        same project so captured traffic keeps resolving.
        """

        async def _reconnect(project_id: str | None) -> tuple[Any, str | None]:
            return await reconnect_caido(
                session,
                host_url=host_caido_url,
                container_url=container_caido_url,
                project_id=project_id,
            )

        async def _start() -> SharedCaidoClient:
            client, project_id = await bootstrap_caido(
                session,
                host_url=host_caido_url,
                container_url=container_caido_url,
            )
            return SharedCaidoClient(
                client,
                project_id,
                reconnect=_reconnect,
                base_url=host_caido_url,
            )

        return _start()

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=_CONTAINER_EXPOSED_PORTS,
        )

        async def _caido_when_up() -> Any:
            session = await deferred.resolve()
            return await _caido(session, await _caido_url(session))

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "caido_client": CaidoBootstrapHandle(
                asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
            ),
            "persist_workspace": workspace_dir is not None,
            "workspace_sources": _workspace_sources(bind_mounts),
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    host_caido_url = await _caido_url(session)
    caido_client = CaidoBootstrapHandle(
        asyncio.create_task(_caido(session, host_caido_url), name=f"caido-bootstrap-{scan_id}")
    )

    bundle = {
        "client": client,
        "session": session,
        "caido_client": caido_client,
        "persist_workspace": workspace_dir is not None,
        "workspace_sources": _workspace_sources(bind_mounts),
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS.add(discard)
        discard.add_done_callback(_DISCARD_TASKS.discard)
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def _flush_caido_state(session: Any) -> None:
    """Best-effort final flush of in-container Caido data into /workspace/.metis/caido-data.tar."""
    if getattr(session, "pending", False):
        return
    cmd = (
        "if [ -d /home/pentester/.local/share/caido ] && [ -w /workspace ]; then "
        "mkdir -p /workspace/.metis && "
        "tar --exclude='*.db-shm' -cf /workspace/.metis/caido-data.tar.tmp "
        "-C /home/pentester/.local/share/caido . 2>/dev/null && "
        "mv -f /workspace/.metis/caido-data.tar.tmp /workspace/.metis/caido-data.tar "
        "2>/dev/null; "
        "fi"
    )
    try:
        if hasattr(session, "exec") and callable(session.exec):
            await session.exec("sh", "-c", cmd, timeout=15)
    except Exception:  # noqa: BLE001
        logger.debug("Final Caido state flush on cleanup failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    Docker's normal reaping will catch on next ``docker prune``.
    """
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return

    if bundle.get("persist_workspace"):
        with contextlib.suppress(Exception):
            await _flush_caido_state(bundle["session"])

    caido_client = bundle.get("caido_client")
    if caido_client is not None:
        try:
            await caido_client.aclose()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)

    client = bundle["client"]
    try:
        await client.delete(bundle["session"])
        logger.info("Cleaned up sandbox session for scan %s", scan_id)
    except Exception:
        logger.exception(
            "cleanup(%s): client.delete raised; container may need manual reaping",
            scan_id,
        )

    docker_client = getattr(client, "docker_client", None)
    if docker_client is not None:
        try:
            docker_client.close()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)


def novnc_url_template() -> str | None:
    """Operator-supplied URL template for the browser desktop, if any.

    A self-hosted deployment reaches the desktop through a gateway or tunnel,
    while the container knows only its loopback port, so the URL has to be
    rewritten at the source. The template receives ``scheme``, ``host``,
    ``port`` and ``path``.
    """
    raw = os.environ.get("METIS_NOVNC_URL_TEMPLATE", "").strip()
    return raw or None


def format_novnc_url(template: str, *, scheme: str, host: str, port: int) -> str:
    """Render the desktop URL, refusing a template that loses the host."""
    rendered = template.format(scheme=scheme, host=host, port=port, path="/vnc.html").strip()
    if "{host}" in rendered or "{port}" in rendered:
        raise ValueError("novnc template left an unexpanded placeholder")
    return rendered


async def resolve_novnc_url(session: Any) -> str:
    """Resolve the host-accessible URL for the interactive noVNC browser gateway."""
    endpoint = await session.resolve_exposed_port(_CONTAINER_NOVNC_PORT)
    scheme = "https" if endpoint.tls else "http"
    host = _normalize_host_address(endpoint.host)
    template = novnc_url_template()
    if template:
        return format_novnc_url(template, scheme=scheme, host=host, port=endpoint.port)
    return f"{scheme}://{host}:{endpoint.port}/vnc.html?autoconnect=true&resize=scale"
