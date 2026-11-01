from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import docker  # type: ignore[import-untyped, unused-ignore]
from docker.context import ContextAPI  # type: ignore[import-untyped, unused-ignore]
from docker.context.config import (  # type: ignore[import-untyped, unused-ignore]
    get_current_context_name,
)
from docker.errors import DockerException  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException


DEFAULT_CONTEXT = "default"
DEFAULT_DOCKER_TIMEOUT = 300


def get_docker_timeout() -> int:
    """Return configured Docker client timeout in seconds (default: 300s)."""
    raw = os.environ.get("METIS_DOCKER_TIMEOUT", "").strip()
    if raw.isdigit():
        return max(10, int(raw))
    return DEFAULT_DOCKER_TIMEOUT


@dataclass(frozen=True)
class DockerEndpoint:
    """Where metis talks to Docker and how that address was chosen."""

    host: str | None
    source: str
    tls: Any = None

    @property
    def label(self) -> str:
        return f"{self.host} ({self.source})" if self.host else self.source


class DockerConnectionError(RuntimeError):
    """The daemon at ``endpoint`` could not be reached."""

    def __init__(self, endpoint: DockerEndpoint, cause: BaseException) -> None:
        self.endpoint = endpoint
        self.cause = root_cause(cause)
        super().__init__(f"Cannot connect to Docker at {endpoint.label}: {self.detail}")

    @property
    def detail(self) -> str:
        text = str(self.cause).strip()
        name = type(self.cause).__name__
        msg = text if name in text else f"{name}: {text}" if text else name
        if "timed out" in msg.lower() or "read timeout" in msg.lower():
            msg += (
                " (Docker daemon timed out. If Docker Desktop or WSL2 is unresponsive, "
                "restart WSL via 'wsl --shutdown' or restart Docker Desktop.)"
            )
        return msg


def resolve_docker_endpoint(environ: dict[str, str] | None = None) -> DockerEndpoint:
    """``DOCKER_HOST``, else the current docker context, else the SDK default."""
    env = os.environ if environ is None else environ
    host = env.get("DOCKER_HOST", "").strip()
    if host:
        return DockerEndpoint(host, "DOCKER_HOST")

    name = get_current_context_name()
    if name == DEFAULT_CONTEXT:
        return DockerEndpoint(None, "default socket")

    source = f"docker context '{name}'"
    try:
        context = ContextAPI.get_context(name)
    except DockerException as exc:
        raise DockerConnectionError(DockerEndpoint(None, source), exc) from exc
    if context is None:
        missing = DockerException(f"{source} is selected but does not exist")
        raise DockerConnectionError(DockerEndpoint(None, source), missing)
    return DockerEndpoint(context.Host, source, context.TLSConfig)


def connect_docker(timeout: int | None = None) -> Any:
    """Return a ``docker.DockerClient`` for the resolved endpoint or raise DockerConnectionError."""
    endpoint = resolve_docker_endpoint()
    eff_timeout = timeout if timeout is not None else get_docker_timeout()
    kwargs: dict[str, Any] = {"timeout": eff_timeout}
    try:
        if endpoint.source == "DOCKER_HOST" or endpoint.host is None:
            try:
                # reads DOCKER_TLS_VERIFY and DOCKER_CERT_PATH
                return docker.from_env(**kwargs)
            except TypeError:
                return docker.from_env()
        try:
            return docker.DockerClient(base_url=endpoint.host, tls=endpoint.tls or False, **kwargs)
        except TypeError:
            return docker.DockerClient(base_url=endpoint.host, tls=endpoint.tls or False)
    except (DockerException, RequestException) as exc:
        raise DockerConnectionError(endpoint, exc) from exc


def root_cause(exc: BaseException) -> BaseException:
    """The innermost exception: the SDK wraps the OSError in requests/urllib3 errors."""
    current = exc
    seen: list[BaseException] = []
    while not any(current is s for s in seen):
        seen.append(current)
        nested = [arg for arg in current.args if isinstance(arg, BaseException)]
        following = current.__cause__ or current.__context__ or (nested[-1] if nested else None)
        if following is None:
            break
        current = following
    return current
