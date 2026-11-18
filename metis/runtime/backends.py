"""Sandbox backend registry — selected via METIS_RUNTIME_BACKEND (default: docker)."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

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
    await _setup_workspace_and_caido_persistence(session)
    await _sanitize_sandbox_browser_environment(session)
    await _patch_sandbox_arjun(session)
    return client, session


async def _setup_workspace_and_caido_persistence(session: Any) -> None:
    """Ensure /workspace is writable, restore prior Caido DB on resume, and keep syncing."""
    if not (hasattr(session, "exec") and callable(session.exec)):
        return
    script = (
        "sudo mkdir -p /workspace/.metis 2>/dev/null "
        "|| mkdir -p /workspace/.metis 2>/dev/null || true\n"
        "sudo chown pentester:pentester /workspace /workspace/.metis 2>/dev/null || true\n"
        "sudo chmod a+rwx /workspace /workspace/.metis 2>/dev/null || true\n"
        "if [ -s /workspace/.metis/caido-data.tar ]; then\n"
        "  rm -rf /tmp/caido-restore && mkdir -p /tmp/caido-restore\n"
        "  tar -xf /workspace/.metis/caido-data.tar -C /tmp/caido-restore 2>/dev/null || true\n"
        '  if [ -n "$(ls -A /tmp/caido-restore 2>/dev/null)" ]; then\n'
        "    sudo pkill -STOP -f caido-supervisor.sh 2>/dev/null || true\n"
        "    sudo pkill -9 -x caido-cli 2>/dev/null || true\n"
        "    sleep 0.2\n"
        "    sudo rm -rf /home/pentester/.local/share/caido\n"
        "    sudo mkdir -p /home/pentester/.local/share/caido\n"
        "    sudo cp -a /tmp/caido-restore/. /home/pentester/.local/share/caido/\n"
        "    sudo find /home/pentester/.local/share/caido -type f -name '*.db-shm' "
        "-delete 2>/dev/null || true\n"
        "    sudo chown -R pentester:pentester /home/pentester/.local/share/caido "
        "2>/dev/null || true\n"
        "    sudo pkill -CONT -f caido-supervisor.sh 2>/dev/null || true\n"
        "    for i in $(seq 1 30); do\n"
        "      code=\"$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' -m 2 "
        'http://127.0.0.1:48080/graphql 2>/dev/null || true)"\n'
        '      if [ "$code" = "200" ] || [ "$code" = "400" ]; then break; fi\n'
        "      sleep 0.5\n"
        "    done\n"
        "  fi\n"
        "  rm -rf /tmp/caido-restore\n"
        "fi\n"
        "if [ ! -f /tmp/.caido_sync.pid ] || "
        '! kill -0 "$(cat /tmp/.caido_sync.pid 2>/dev/null)" 2>/dev/null; then\n'
        "  nohup bash -c 'echo $$ > /tmp/.caido_sync.pid; while true; do sleep 5; "
        "if [ -d /home/pentester/.local/share/caido ] && [ -w /workspace ]; then "
        'mkdir -p /workspace/.metis && tar --exclude="*.db-shm" '
        "-cf /workspace/.metis/caido-data.tar.tmp -C /home/pentester/.local/share/caido . "
        "2>/dev/null && mv -f /workspace/.metis/caido-data.tar.tmp "
        "/workspace/.metis/caido-data.tar 2>/dev/null; fi; done' >/dev/null 2>&1 &\n"
        "fi\n"
    )
    try:
        await session.exec("sh", "-c", script, timeout=45)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Workspace/Caido persistence setup skipped or partial: %s", exc)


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
        "printf '%s\\n' "
        "'export AGENT_BROWSER_EXECUTABLE_PATH=\"/usr/bin/chromium\"' "
        f"'export AGENT_BROWSER_USER_AGENT=\"{ua}\"' "
        f"'export AGENT_BROWSER_ARGS=\"{_DEFAULT_AGENT_BROWSER_ARGS}\"' "
        "'export AGENT_BROWSER_SCREENSHOT_DIR=\"/workspace/.agent-browser-screenshots\"' "
        "'export AGENT_BROWSER_IDLE_TIMEOUT_MS=\"180000\"' "
        "| sudo tee /etc/profile.d/agent-browser.sh >/dev/null"
    )
    try:
        if hasattr(session, "exec") and callable(session.exec):
            await session.exec("sh", "-c", cmd, timeout=10)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not patch in-container /etc/profile.d/agent-browser.sh: %s", exc)


_ARJUN_TEXT_PATCHES: dict[str, tuple[tuple[str, str], ...]] = {
    "__main__.py": (
        (
            "if len(wordlist) < mem.var['chunks']:\n    mem.var['chunks'] = int(len(wordlist)/2)",
            "if len(wordlist) < mem.var['chunks']:\n"
            "    mem.var['chunks'] = max(1, int(len(wordlist)/2))",
        ),
        (
            "        response_1 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
            "        mem.var['healthy_url'] = "
            "response_1.status_code not in (400, 413, 418, 429, 503)\n"
            "        if not mem.var['healthy_url']:\n"
            "            print('%s Target returned HTTP %i, this may cause problems.' "
            "% (bad, request.status_code))\n"
            "        if single_url:\n"
            "            print('%s Analysing HTTP response for anomalies' % run)\n"
            "        response_2 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
            "        if type(response_1) == str or type(response_2) == str:\n"
            "            return 'skipped'",
            "        response_1 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
            "        if type(response_1) == str or not hasattr(response_1, 'status_code'):\n"
            "            return 'skipped'\n"
            "        mem.var['healthy_url'] = (\n"
            "            response_1.status_code not in (400, 413, 418, 429, 503)\n"
            "        )\n"
            "        if not mem.var['healthy_url']:\n"
            "            print(\n"
            "                '%s Target returned HTTP %i, this may cause problems.'\n"
            "                % (bad, response_1.status_code)\n"
            "            )\n"
            "        if single_url:\n"
            "            print('%s Analysing HTTP response for anomalies' % run)\n"
            "        response_2 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
            "        if type(response_2) == str or not hasattr(response_2, 'status_code'):\n"
            "            return 'skipped'",
        ),
        (
            "        param_groups = slicer(populated, int(len(wordlist)/mem.var['chunks']))",
            "        param_groups = slicer(\n"
            "            populated, max(1, int(len(wordlist) / max(1, mem.var['chunks'])))\n"
            "        )",
        ),
    ),
    "core/requester.py": (
        (
            "        elif request['method'] == 'XML':\n"
            "            request['headers']['Content-Type'] = 'application/xml'\n"
            "            payload = mem.var['include'].replace('$arjun$',\n"
            "                dict_to_xml(payload))",
            "        elif request['method'] == 'XML':\n"
            "            request['headers']['Content-Type'] = 'application/xml'\n"
            "            inc = mem.var.get('include')\n"
            "            if isinstance(inc, str) and '$arjun$' in inc:\n"
            "                payload = inc.replace('$arjun$', dict_to_xml(payload))\n"
            "            else:\n"
            "                payload = '<root>' + dict_to_xml(payload) + '</root>'",
        ),
    ),
    "core/utils.py": (
        (
            "    scheme, host, path = parsed.scheme, parsed.netloc, parsed.path\n"
            "    schemes = (['https', 'http'] if scheme == 'https' else ['http', 'https'])\n"
            "    for scheme in schemes:\n"
            "        try:\n"
            "            response = requests.get(\n"
            "                scheme + '://' + host + path,\n"
            "                headers=headers,\n"
            "                verify=False,\n"
            "                timeout=10,\n"
            "                allow_redirects=redirects_allowed)\n"
            "            content = response.headers.get('Content-Type', '')\n"
            "            if not ('text' in content or 'html' in content "
            "or 'json' in content or 'xml' in content):\n"
            "                print('%s URL doesn\\'t seem to be a webpage. Skipping.' % info)\n"
            "                return None\n"
            "            return response.url\n"
            "        except Exception as e:\n"
            "            if 'ConnectionError' not in str(e):\n"
            "                continue\n"
            "        return None",
            "    scheme, host, path = parsed.scheme, parsed.netloc, parsed.path\n"
            "    path_q = path + ('?' + parsed.query if parsed.query else '')\n"
            "    schemes = ['https', 'http'] if scheme == 'https' else ['http', 'https']\n"
            "    for scheme in schemes:\n"
            "        try:\n"
            "            response = requests.get(\n"
            "                scheme + '://' + host + path_q,\n"
            "                headers=headers,\n"
            "                verify=False,\n"
            "                timeout=10,\n"
            "                allow_redirects=redirects_allowed,\n"
            "            )\n"
            "            content = response.headers.get('Content-Type', '').lower()\n"
            "            if content.startswith((\n"
            "                'image/', 'video/', 'audio/', 'font/',\n"
            "                'application/octet-stream', 'application/pdf', 'application/zip',\n"
            "            )):\n"
            '                print("%s URL doesn\'t seem to be a webpage. Skipping." % info)\n'
            "                return None\n"
            "            return response.url\n"
            "        except Exception:\n"
            "            continue\n"
            "    return None",
        ),
        (
            "    elif args.headers:\n        headers = extract_headers(prompt())",
            "    elif args.headers and sys.stdin.isatty():\n"
            "        headers = extract_headers(prompt())",
        ),
    ),
}

_ARJUN_PLUGIN_SOURCES: dict[str, str] = {
    "plugins/otx.py": (
        "from urllib.parse import urlparse\n"
        "\n"
        "import requests\n"
        "\n"
        "\n"
        "def otx(host, page):\n"
        "    these_params = set()\n"
        "    try:\n"
        "        resp = requests.get(\n"
        "            'https://otx.alienvault.com/api/v1/indicators/hostname/'\n"
        "            '%s/url_list?limit=50&page=%d' % (host, page + 1),\n"
        "            timeout=10,\n"
        "            verify=False,\n"
        "        )\n"
        "        if resp.status_code != 200:\n"
        "            return (these_params, False, 'otx')\n"
        "        data = resp.json()\n"
        "    except Exception:\n"
        "        return (these_params, False, 'otx')\n"
        "    if not isinstance(data, dict) or 'url_list' not in data:\n"
        "        return (these_params, False, 'otx')\n"
        "    for obj in data['url_list']:\n"
        "        if not isinstance(obj, dict) or not obj.get('url'):\n"
        "            continue\n"
        "        for param in urlparse(obj['url']).query.split('&'):\n"
        "            key = param.split('=', 1)[0]\n"
        "            if key:\n"
        "                these_params.add(key)\n"
        "    return (these_params, bool(data.get('has_next')) and page < 2, 'otx')\n"
    ),
    "plugins/wayback.py": (
        "from urllib.parse import urlparse\n"
        "\n"
        "import requests\n"
        "\n"
        "\n"
        "def wayback(host, page):\n"
        "    payload = {\n"
        "        'url': host,\n"
        "        'matchType': 'host',\n"
        "        'collapse': 'urlkey',\n"
        "        'fl': 'original',\n"
        "        'page': page,\n"
        "        'limit': 10000,\n"
        "    }\n"
        "    headers = {'User-Agent': 'Mozilla/5.0'}\n"
        "    these_params = set()\n"
        "    try:\n"
        "        resp = requests.get(\n"
        "            'https://web.archive.org/cdx/search'\n"
        "            '?filter=mimetype:text/html&filter=statuscode:200',\n"
        "            params=payload,\n"
        "            headers=headers,\n"
        "            timeout=10,\n"
        "            verify=False,\n"
        "        )\n"
        "        if resp.status_code != 200 or not resp.text:\n"
        "            return (these_params, False, 'wayback')\n"
        "        urls = list(filter(None, resp.text.splitlines()))\n"
        "        for url in urls:\n"
        "            for param in urlparse(url).query.split('&'):\n"
        "                key = param.split('=', 1)[0]\n"
        "                if key:\n"
        "                    these_params.add(key)\n"
        "        return (these_params, len(urls) >= 10000 and page < 2, 'wayback')\n"
        "    except Exception:\n"
        "        return (these_params, False, 'wayback')\n"
    ),
    "plugins/commoncrawl.py": (
        "from urllib.parse import urlparse\n"
        "\n"
        "import requests\n"
        "\n"
        "\n"
        "def commoncrawl(host, page=0):\n"
        "    these_params = set()\n"
        "    try:\n"
        "        resp = requests.get(\n"
        "            'https://index.commoncrawl.org/CC-MAIN-2024-42-index'\n"
        "            '?url=*.%s&fl=url&page=%s&limit=10000' % (host, page),\n"
        "            timeout=10,\n"
        "            verify=False,\n"
        "        )\n"
        "        if (\n"
        "            resp.status_code != 200\n"
        "            or not resp.text\n"
        "            or resp.text.lstrip().startswith('<!DOCTYPE html')\n"
        "        ):\n"
        "            return (these_params, False, 'commoncrawl')\n"
        "        urls = list(filter(None, resp.text.splitlines()))\n"
        "        for url in urls:\n"
        "            for param in urlparse(url).query.split('&'):\n"
        "                key = param.split('=', 1)[0]\n"
        "                if key:\n"
        "                    these_params.add(key)\n"
        "        return (these_params, len(urls) >= 10000 and page < 2, 'commoncrawl')\n"
        "    except Exception:\n"
        "        return (these_params, False, 'commoncrawl')\n"
    ),
}


def apply_arjun_patches_to_dir(arjun_dir: Path) -> bool:
    """Idempotently patch known Arjun v2.2.7 runtime bugs inside ``arjun_dir``."""
    changed = False
    for rel_path, replacements in _ARJUN_TEXT_PATCHES.items():
        target = arjun_dir / rel_path
        if not target.is_file():
            continue
        original = target.read_text(encoding="utf-8", errors="replace")
        updated = original
        for old, new in replacements:
            if old in updated:
                updated = updated.replace(old, new)
        if updated != original:
            target.write_text(updated, encoding="utf-8")
            changed = True

    for rel_path, content in _ARJUN_PLUGIN_SOURCES.items():
        target = arjun_dir / rel_path
        if not target.is_file():
            continue
        original = target.read_text(encoding="utf-8", errors="replace")
        if original != content:
            target.write_text(content, encoding="utf-8")
            changed = True

    return changed


def _build_arjun_patch_script() -> str:
    """Build a standalone Python script to patch Arjun inside a running sandbox."""
    payload = json.dumps(
        {
            "patches": {k: list(v) for k, v in _ARJUN_TEXT_PATCHES.items()},
            "plugins": _ARJUN_PLUGIN_SOURCES,
        }
    )
    return (
        "import glob, json\n"
        "from pathlib import Path\n"
        f"payload = json.loads({payload!r})\n"
        "patterns = (\n"
        "    '/home/*/.local/*/pipx/venvs/arjun/lib/python*/site-packages/arjun',\n"
        "    '/root/.local/*/pipx/venvs/arjun/lib/python*/site-packages/arjun',\n"
        ")\n"
        "dirs = {d for pat in patterns for d in glob.glob(pat)}\n"
        "for d in sorted(dirs):\n"
        "    root = Path(d)\n"
        "    for rel, repls in payload['patches'].items():\n"
        "        p = root / rel\n"
        "        if p.is_file():\n"
        "            orig = p.read_text(encoding='utf-8', errors='replace')\n"
        "            upd = orig\n"
        "            for old, new in repls:\n"
        "                if old in upd:\n"
        "                    upd = upd.replace(old, new)\n"
        "            if upd != orig:\n"
        "                p.write_text(upd, encoding='utf-8')\n"
        "    for rel, content in payload['plugins'].items():\n"
        "        p = root / rel\n"
        "        if p.is_file() and p.read_text(encoding='utf-8', errors='replace') != content:\n"
        "            p.write_text(content, encoding='utf-8')\n"
    )


_ARJUN_PATCH_SCRIPT = _build_arjun_patch_script()


async def _patch_sandbox_arjun(session: Any) -> None:
    """Apply runtime compatibility fixes for Arjun v2.2.7 in the sandbox container."""
    try:
        if hasattr(session, "exec") and callable(session.exec):
            await session.exec("python3", "-c", _ARJUN_PATCH_SCRIPT, timeout=15)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not patch in-container arjun installation: %s", exc)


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
