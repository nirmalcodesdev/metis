"""Static wiring checks for the in-container Caido sidecar supervisor.

The supervisor is a POSIX bash script executed inside the sandbox image, so on
Windows CI we cannot run it directly. These tests pin the pieces that must
stay wired together: the script exists with the right content, the Dockerfile
installs it, and the entrypoint launches it instead of a bare caido-cli.

Line endings matter for the container: a CRLF bash script breaks inside the
image, so the file must stay LF.
"""

from __future__ import annotations

from pathlib import Path

from metis.runtime.session_manager import _CAIDO_SUPERVISOR_ENV_VARS


REPO_ROOT = Path(__file__).resolve().parents[1]

SUPERVISOR = REPO_ROOT / "containers" / "caido-supervisor.sh"
ENTRYPOINT = REPO_ROOT / "containers" / "docker-entrypoint.sh"
DOCKERFILE = REPO_ROOT / "containers" / "Dockerfile"


def test_supervisor_script_exists_and_is_lf_only() -> None:
    content = SUPERVISOR.read_bytes()
    assert content, "caido-supervisor.sh must not be empty"
    assert b"\r\n" not in content, "CRLF line endings break bash inside the container"
    assert content.startswith(b"#!/bin/bash")


def test_supervisor_restarts_on_exit_and_stalled_listener() -> None:
    text = SUPERVISOR.read_text(encoding="utf-8")
    # Restart loop with backoff
    assert "caido-cli" in text
    assert "RESTART_BACKOFF_MAX" in text
    assert "backoff" in text
    # Health-probe gate with consecutive-failure threshold
    assert "HEALTH_FAILURES" in text
    assert "graphql" in text.lower()
    # Readiness wait before declaring a start healthy
    assert "wait_ready" in text
    # Raises the fd ceiling for the proxy process
    assert "ulimit -n" in text


def test_entrypoint_launches_the_supervisor() -> None:
    text = ENTRYPOINT.read_text(encoding="utf-8")
    assert "caido-supervisor.sh" in text
    # The old fire-and-forget launch must be gone.
    assert "caido-cli --listen" not in text
    # The readiness gate dumps the supervisor log on failure.
    assert "CAIDO_SUPERVISOR_LOG" in text


def test_dockerfile_installs_the_supervisor() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "COPY containers/caido-supervisor.sh /usr/local/bin/caido-supervisor.sh" in text
    assert "chmod +x /usr/local/bin/docker-entrypoint.sh /usr/local/bin/caido-supervisor.sh" in text


def test_session_manager_forwards_supervisor_tuning_env() -> None:
    expected = {
        "CAIDO_HEALTH_INTERVAL",
        "CAIDO_HEALTH_TIMEOUT",
        "CAIDO_HEALTH_FAILURES",
        "CAIDO_RESTART_BACKOFF_MAX",
        "CAIDO_STARTUP_TIMEOUT",
    }
    assert expected.issubset(set(_CAIDO_SUPERVISOR_ENV_VARS))
