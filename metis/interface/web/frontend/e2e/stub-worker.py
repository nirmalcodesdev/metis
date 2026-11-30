"""A protocol-v3 worker stub for the end-to-end gate.

The suite starts a run in most specs. A real worker imports the whole scan
engine per run, so a dozen runs saturate the machine and unrelated specs begin
timing out. This stub speaks just enough protocol — ready file, token
handshake, v3 hello — to attach and hold the run in `running` for the life of
the test, then exits when the gateway closes the socket.

Not part of the product; pointed at with METIS_WEB_WORKER_COMMAND.
"""

from __future__ import annotations

import json
import os
import socket
import struct

TOKEN_ENV = "METIS_WEB_WORKER_TOKEN"  # noqa: S105 - env var name
READY_ENV = "METIS_WORKER_READY_FILE"


def main() -> None:
    token = os.environ[TOKEN_ENV].encode()
    ready_path = os.environ[READY_ENV]

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(60.0)
    with open(ready_path, "w", encoding="utf-8") as handle:
        json.dump({"port": listener.getsockname()[1], "pid": os.getpid()}, handle)

    connection, _ = listener.accept()
    listener.close()
    connection.settimeout(None)

    supplied = b""
    while len(supplied) < len(token):
        chunk = connection.recv(len(token) - len(supplied))
        if not chunk:
            return
        supplied += chunk
    if supplied != token:
        connection.close()
        return

    hello = json.dumps(
        {
            "version": 3,
            "type": "hello",
            "payload": {
                "capabilities": [
                    "state-revisions",
                    "collection-deltas",
                    "structured-command-errors",
                    "agents-collection",
                ]
            },
        }
    ).encode()
    connection.sendall(struct.pack(">I", len(hello)) + hello)

    # Hold the attachment open; the gateway reads until the socket closes.
    try:
        while connection.recv(65536):
            pass
    except OSError:
        pass
    finally:
        connection.close()


if __name__ == "__main__":
    main()
