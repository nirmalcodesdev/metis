---
name: python
description: Run Python through exec_command in the SDK sandbox. Use the image-baked caido_api module for Caido proxy automation from Python scripts.
---

# Python In The Sandbox

Use `exec_command` for Python. There is no separate Python executor.

Prefer writing reusable scripts to a `.py` file and running them with
`python3 <name>.py`. For short one-off transformations, `python3 -c` or a
small here-document is fine.

The `shell` parameter on `exec_command` is for swapping POSIX shells
(`bash`/`zsh`/`sh`), not for picking interpreters. Put the interpreter
invocation in `cmd` instead: `cmd="python3 -c '...'"`, not
`shell=python3, cmd="..."`. The `shell=<interpreter>` shortcut breaks
in subtle ways — `python3` works only with `login=False` (because the
SDK adds `-l`/`-i`), and other interpreters (`node`, `ruby`, `perl`)
take `-e` not `-c` so they fail even with `login=False`.

## Proxy Integration

The sandbox's `HTTP_PROXY` / `HTTPS_PROXY` env vars route **all** outbound
HTTP(S) through the Caido proxy, which intercepts, decrypts, and persists
every request. `NO_PROXY=localhost,127.0.0.1` keeps local/CDP traffic out.

- `requests` honors the env vars automatically. The Python `httpx` client
  honors them with `trust_env=True` (the default) — pass
  `httpx.Client(trust_env=False)` only when you deliberately need an
  unproxied request, and know why it should not be in Caido history.
- The sandbox trusts the proxy's CA. If you see TLS certificate errors on
  proxied HTTPS, suspect a broken proxy config or a `NO_PROXY` gap — fix
  that rather than sprinkling `verify=False` through your scripts. If you
  must disable verification for one lab-only check, scope it to that
  request and say so in the evidence, never globally.
- Traffic that never touches an HTTP client library (raw sockets, DNS,
  non-HTTP protocols) is invisible to Caido — capture that evidence
  manually.
- Prefer the env-var routing over hardcoding `http://127.0.0.1:48080` in
  scripts; the port can change and env routing keeps scripts portable.

## Proxy Automation From Python

The sandbox image includes an installed `caido_api` module. Import it
explicitly when Python code needs Caido traffic or replay access:

```python
from caido_api import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
```

All helpers are async. Use them inside `asyncio.run(...)` or an async
function:

```python
import asyncio

from caido_api import list_requests, view_request


async def main():
    posts = await list_requests(
        httpql_filter='req.method.eq:"POST" AND req.path.cont:"/api/"',
        first=50,
    )
    candidates = []
    for edge in posts.edges:
        request_id = edge.node.request.id
        body = await view_request(request_id, part="request")
        raw = body.request.raw.decode("utf-8", errors="replace")
        if "id=" in raw or "user=" in raw:
            candidates.append(request_id)

    print(f"{len(candidates)} candidates")
    print(candidates[:10])


asyncio.run(main())
```

Available helpers:

- `list_requests(httpql_filter=, first=50, after=, sort_by=, sort_order=, scope_id=)` returns a cursor-paginated Caido SDK `Connection`.
- `view_request(request_id, part="request")` returns a Caido SDK request object with raw request/response bytes.
- `repeat_request(request_id, modifications={...})` replays a captured request after modifying `url`, `params`, `headers`, `body`, or `cookies`.
- `list_sitemap(scope_id=, parent_id=, depth="DIRECT", page=1)` walks Caido's request-tree view of the discovered surface. Omit `parent_id` for root domains; pass an entry id with `depth="DIRECT"` or `"ALL"` to drill in.
- `view_sitemap_entry(entry_id)` returns one entry plus its 30 most recent related requests.
- `scope_rules(action, allowlist=, denylist=, scope_id=, scope_name=)` manages Caido scopes.

For one-off arbitrary requests (e.g. probing a fresh endpoint), `curl` /
`requests` / `httpx` via `exec_command` is fine — the env proxy routing
means it still shows up in `list_requests` and is replayable with
`repeat_request`.

## httpx Client Patterns

Pre-installed (`requests` too). For exploit scripts, use one shared
`httpx.Client` per principal profile — connection reuse keeps state
consistent and throughput sane:

```python
import httpx, os, time, random

client = httpx.Client(
    trust_env=True,                      # ride the Caido proxy via env vars
    timeout=httpx.Timeout(15.0, connect=5.0),   # explicit, every run
    limits=httpx.Limits(max_connections=5, max_keepalive_connections=5),
    follow_redirects=False,              # verify each hop yourself
)

def throttled(url, **kw):
    time.sleep(random.uniform(0.4, 1.2))   # jitter; don't hammer
    r = client.request(url=url, **kw)
    if r.status_code in (429, 503):
        retry_after = float(r.headers.get("Retry-After", 5))
        time.sleep(retry_after)
        r = client.request(url=url, **kw)
    return r
```

Rules of thumb:

- **Always set explicit timeouts.** The default is generous; a hung request
  stalls your whole script.
- **`follow_redirects=False` while testing** — an auth or open-redirect bug
  lives in the 30x itself; follow manually when you need the final state.
- **Bound concurrency.** Every request is persisted by Caido; the proxy,
  not the target, is usually your bottleneck. Keep `max_connections` low
  and add jitter between requests.
- **Honor `Retry-After`** on 429/503; treat repeated 403s from
  Cloudflare/Akamai/DataDome as `waf_challenged`, not as an application
  verdict.
- **Stream large downloads** (`with client.stream("GET", url) as r:`) so a
  multi-MB response doesn't blow memory; you usually need only headers and
  a prefix.

## Evidence Capture

Scripts exist to produce proof. Capture as you go, in
`/workspace/evidence/<task-id>/`:

- Write the **raw request and response pair** (bytes, status, headers,
  body) for every observation that matters, with a UTC timestamp and the
  Caido `request_id` when the exchange also went through the proxy — that
  id makes the evidence cross-checkable via `view_request`.
- Name files by intent: `01_baseline_get_id_1001.json`,
  `02_swap_id_1002_user_b.json`. A later reader must reconstruct the
  experiment from filenames alone.
- Keep the PoC script itself (`poc_<task-id>.py`) as evidence — the
  smallest script that reproduces the finding end-to-end is worth more
  than a narrative.
- Canary discipline: use unique markers (random ids, unique emails) so a
  hit can't be pre-existing state; record the canary value with the
  evidence.
- Never write credentials, session tokens, or third-party personal data
  into evidence files or reports; reference the vault/principal names
  instead.
- Prune: delete superseded evidence files once the final PoC is captured.

## Workflow

For iterative exploit work, put code in a file:

```text
1. Create or edit a task-unique script (e.g. `poc_<task-id>.py`, so it can't
   clobber a project file or another agent's script) with `apply_patch`.
2. Run it with `exec_command`: `python3 poc_<task-id>.py`.
3. Edit and rerun until the proof-of-concept is reliable.
```

## Installing extra packages

The sandbox's Python lives in `/app/.venv`, and it is the active virtualenv
(`python3` / `pip` already resolve to it). The following common libraries are
**pre-installed** — import them directly, no install step needed:
`requests`, `httpx`, `beautifulsoup4` (`bs4`), `lxml`, `pyjwt` (`jwt`),
`cryptography`.

To add a one-off dependency for an exploit script, use `uv` (already in the
image and much faster than pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

Plain `pip install <package>` also works because the venv is active. Install
before you import, so scripts don't fail with `ModuleNotFoundError`.
