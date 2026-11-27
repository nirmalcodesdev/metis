---
name: browser-security
description: Browser-internals security testing for browsing-context relationships, postMessage, client-side path traversal, XS-Leaks, service workers, Web Workers, navigation behavior, CSP interactions, caches, and cross-origin state machines
class: browser_security
class_registry: false
recipe: none
tier: methodology
display_name: Browser Security & DOM Testing (agent-browser Operation)
---
# Browser Security

Use this skill when exploitability depends on browser behavior beyond a basic HTML injection. Model origins, browsing contexts, navigation history, workers, caches, router decoding, request metadata, and user activation as explicit state.

Pair this skill with `xss`, `oauth`, `open_redirect`, `csrf`, or `semantic_confusion` when one of those is the primary vulnerability class. For an Electron renderer with a preload or IPC bridge, load `electron_desktop_apps` to analyze whether navigation and origin transitions reach native capability.

## Safety Boundary

- Use a controlled browser profile, synthetic account/data, explicit target allowlist, and a fresh assessment-specific proxy/CA when interception is required.
- Redact tokens, cookies, message contents, storage values, and personal data from console logs, captures, recordings, and reports.
- Treat oversized URLs/headers, cookie inflation, redirect loops, cache exhaustion, and high-rate timing trials as resource/denial-of-service tests; run them only with strict ceilings in a restartable lab.
- Do not attempt to set or spoof browser-generated `event.origin`. Vary the sender URL and record the serialized origin supplied by the browser.
- Restore monkey-patched browser APIs and unregister test workers/caches after validation.

## Browser State Model

For each relevant page or worker, record:

- origin and site, including transitions after navigation
- top-level window, opener, parent, child frames, named contexts, and retained references
- sandbox flags, CSP `frame-ancestors`, COOP, COEP, CORP, and X-Frame-Options
- service-worker controller and scope
- storage access: cookies, local/session storage, IndexedDB, Cache API
- navigation/history entries and redirect type: HTTP, JavaScript, form, meta refresh
- user-activation and interaction requirements
- browser family/version and enabled experimental features

Draw the context graph. Security checks on `event.origin`, `event.source`, or a popup reference are meaningful only when the lifetime and ownership of that context are understood.

## High-Value Surfaces

### postMessage and Window Relationships

- Enumerate listeners and senders; record message schema, origin check, source check, and reachable sinks/actions.
- Validate origins after URL parsing and canonicalization, not with raw-string regexes.
- Test numeric/alternate IP forms, userinfo, path masquerading as a host suffix, and redirects.
- Treat predictable `window.open()` target names and iframe names as potentially shared namespace entries. Confirm reuse within the same browsing-context group, opener chain, COOP state, and relevant navigation/message timing.
- Check whether a blocked intermediate frame leaves a useful browsing-context relationship intact.
- Use random per-flow names or `_blank` with `noopener` where an opener relationship is unnecessary.

### Client-Side Path Traversal

Trace the complete source-to-request pipeline:

```text
browser URL -> router parser -> route/query/hash accessor -> app interpolation -> fetch/XHR -> final normalized URL
```

- Test path parameters, query parameters, and hashes independently.
- Determine exactly where `%2F`, `%5C`, `%2E`, and double-encoded forms decode or re-encode.
- Instrument `fetch`, XHR, Axios, router navigation, and server-side fetch wrappers to capture the final URL.
- Escalate only after identifying the sink: state-changing API for CSRF-like impact, HTML/attachment response rendered in an unsafe sink for XSS, or server-side fetch for SSRF.
- Do not assume the same framework API behaves identically in client components, server components, and route handlers.

### XS-Leaks and Cross-Origin Oracles

Inventory observable signals that do not require reading the cross-origin response:

- load/error events for script, image, stylesheet, frame, media, and module elements
- timing, connection reuse, cache state, redirect count, and navigation success
- window/frame count, focus, history length, and resource dimensions
- browser-generated error pages and status-dependent behavior
- request headers such as `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, and `Origin`

Test controls such as ORB, CORP, COEP, and MIME enforcement. A service worker or alternate fetch path can change request destination metadata and therefore change whether a blocked response becomes a network error or an empty response. Validate the oracle across authenticated and unauthenticated control cases.

### Service Workers and Caches

- Map service-worker registration scope, update lifecycle, controller acquisition, and fetch handlers.
- Inspect Cache API keys and responses; determine whether HTML or JavaScript is served directly from a writable cache.
- Test whether a constrained script context can poison app-managed cache entries later consumed by a normal page or service worker.
- Treat service-worker persistence as high impact, but prove registration/control scope and update survivability.
- Compare a direct subresource request with the same request proxied through `fetch(event.request)`; request destination and mode can differ.

### Web Workers and Constrained Script Execution

When script runs inside a worker, inventory capabilities instead of dismissing it as low impact:

- credentialed same-origin `fetch` for data access and state changes
- `postMessage` gadgets into the main page
- IndexedDB and Cache API shared with other same-origin contexts
- Blob construction and object URLs
- import mechanisms, WebSocket, and available browser-specific APIs

Prove the strongest reliable capability first. If escalation requires a user gesture, document the exact gesture, timing, browser, and visibility rather than calling it zero-click XSS.

### Navigation and Redirect Control

- Distinguish HTTP 30x, script navigation, form submission, meta refresh, and popup navigation.
- Test invalid or blocked URL schemes and WAF-generated error pages only when they support a real flow. Oversized URLs/headers, cookie-path-specific header inflation, redirect limits, and navigation throttling are restartable-lab-only tests with strict size/iteration limits and health checks.
- A sandbox inherited by a new top-level context can selectively block forms, scripts, popups, or navigation; enumerate the exact flag set.
- Preserve and inspect history when a built-in error page replaces the active document; do not assume the errored URL is lost.

### CSP and Browser Parsing

- Evaluate the delivered policy on the exact response, including redirects and error/API/static paths.
- Map nonces, hashes, `strict-dynamic`, allowed schemes, trusted script gadgets, `base-uri`, `frame-ancestors`, and Trusted Types.
- Test parser namespaces and repairs in HTML, SVG, and MathML. A protected attribute or sanitizer rule in the HTML namespace may behave differently after namespace transitions.
- Treat scriptless disclosure of a nonce or trusted URL as a primitive; prove a second controllable sink before claiming bypass.
- For response splitting, consider whether a same-origin endpoint can be turned into a script resource with a controlled body length or framing.

### Local Network and Loopback Access

Identify the browser build, enabled flags, permission state, and enterprise policy; consult its current Local Network Access documentation and verify actual behavior with controlled requests. Test DNS rebinding and browser-to-local-service chains in both permission-denied and permission-granted states. A successful server-side request does not establish browser reachability ([Chrome LNA](https://developer.chrome.com/blog/local-network-access)).

Discover which permission names and aliases the target supports, including `local-network`, `loopback-network`, and `local-network-access`. Record which destination class was permitted before claiming access to both LAN and localhost services ([permission reference](https://developer.chrome.com/release-notes/145#local_network_access_split_permissions)).

### JavaScript Gadget Discovery

- When direct calls are blocked, inspect implicit coercions (`toString`, `valueOf`, iterators, getters, proxies) and callbacks invoked by accessible library functions.
- Search for functions whose `this` object and arguments can be attacker-shaped.
- Build a bounded harness to enumerate reachable globals and observe property reads/calls; avoid assuming one library gadget is universal.
- Validate the complete call chain to a dangerous sink such as navigation, HTML insertion, `eval`, `Function`, or a privileged API.

## Reconnaissance

### Pre-Navigation Runtime Instrumentation (`metis-dom-tracer`)

Post-load `agent-browser eval` hooks miss listeners and fetches executed during page boot and framework hydration. Always run pre-navigation CDP instrumentation first inside the sandbox:

```bash
metis-dom-tracer "https://target.com/app?id=metis7x" --canary metis7x --header "Cookie: session=..."
```

`metis-dom-tracer` injects hooks via CDP `Page.addScriptToEvaluateOnNewDocument` *before* any application JavaScript runs, queries `DOMDebugger.getEventListeners(window)` for all attached `message` listeners, probes `MessageEvent.prototype.data` with a recursive ES6 `Proxy` to reveal accessed property trees inside minified handlers, logs CSPT `fetch`/`XHR` path interpolations, captures `securitypolicyviolation` events, and evaluates `Content-Security-Policy` headers for `missing_base_uri`, `strict_dynamic_gadget_surface`, and `importmap` vectors.

If supplementary live interactive inspection in a controlled `agent-browser` profile is needed after load, wrap `window.fetch` or restore it afterward without logging credentials.

Also inspect DevTools network initiators, service workers, storage, CSP violations, frame tree, and navigation history. Use raw browser behavior for validation; command-line HTTP clients cannot reproduce origin/window/worker semantics.

### Source Review

- Inspect unpacked source maps automatically saved to `/workspace/.metis/sourcemaps/<host>/` by `harvest_source_maps` / `discover_api_surface` using `rg` or `ast-grep` (`sg`).
- Search for `postMessage`, message listeners, `BroadcastChannel`, `window.open`, named targets, opener/parent access, frame creation, and sandbox attributes.
- Search for router parameter APIs (`useSearchParams`, `useParams`, `location.pathname`) flowing into `fetch`, Axios, navigation, or HTML rendering.
- Search for service-worker registration, Cache API writes, worker constructors, Blob URLs, dynamic `import()`, and bundler chunk loaders (`document.currentScript`).
- Search for raw HTML sinks (`dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, rich-text editor ASTs) in every supported frontend framework.
- Compare CSP and framing headers across document, API, static, callback, redirect, and error routes.

## Autonomous Metis Tool Orchestration for Browser Security

Browser internals and client-side flaws require rigorous script analysis and headless DOM instrumentation:

### 1. Bundle Analysis via `extract_endpoints_from_js`
- Pass all captured client bundles to `extract_endpoints_from_js(js_content=bundle_text)`:
  - Identifies client-side routing definitions (`react-router`, `vue-router`, Next.js app router).
  - Extracts parameters interpolated into dynamic `fetch()` calls.
  - Flags potential CSPT (Client-Side Path Traversal) source-to-sink patterns.

### 2. CSPT Primitive Recording & Attack Chain Synthesis
- When a client-side path traversal is identified (e.g. `fetch('/api/user/' + id)` where `id` allows `../../`):
  - Record the primitive:
    ```json
    record_primitive(
      primitive_type="cspt_sink",
      value="fetch('/api/user/' + id)",
      source_surface="https://target.com/profile",
      description="Client-side path traversal in hash/query parameter routed into authenticated fetch()"
    )
    ```
- Invoke `synthesize_attack_chains()`:
  - Chains CSPT with CSRF: Bypasses SameSite cookie protections by triggering state-changing requests from the browser's own trusted origin.
  - Chains CSPT with XSS: Points the dynamic fetch to an attacker-controlled profile endpoint that returns malicious JSON rendered in `innerHTML`.

### 3. Headless Browser Validation in `agent-browser`
- Instrument execution in `agent-browser` and verify observable DOM effects (`window.__metis_verified = true`, `document.title === 'METIS_XSS_VERIFIED'`).

## Testing Methodology

1. **Define the browser state** - Origin/site, context graph, policies, workers, storage, and activation.
2. **Identify a source and observable sink** - Message, URL component, cache entry, navigation, load/error event, or implicit call.
3. **Trace transformations** - URL parsing, framework decode, browser normalization, request destination, and document replacement.
4. **Build paired controls** - Same-origin/cross-origin, status success/error, worker/direct, unique/predictable window name, encoded/raw path.
5. **Prove the primitive** - Data transfer, path change, state oracle, cache modification, or context capture.
6. **Escalate deliberately** - Chain to a privileged action, sensitive disclosure, SSRF, or executable DOM sink.
7. **Cross-browser check** - At minimum record Chromium/Firefox/Safari applicability when the primitive is browser-specific.
8. **State interaction requirements** - Click, drag, popup permission, timing window, login state, and visual deception.

## Validation

1. Capture the context graph and relevant policies at exploit time.
2. Show the exact browser-parsed origin or final request URL, not just the attacker-supplied string.
3. For postMessage, prove both message origin and source/context ownership.
4. For XS-Leaks, repeat randomized success/failure trials and quantify separation and noise.
5. For workers/caches, show which later context consumes the modified data.
6. For client-side traversal, capture the final network request and the security-relevant response/action.
7. For interaction-dependent chains, provide a screen recording or deterministic event trace.

## False Positives

- A message reaches a listener but fails schema, origin, source, or state validation before any action
- A router decodes traversal characters but the value never reaches a URL/path sink
- Different load/error behavior caused by unstable network rather than protected state
- Worker script execution with no sensitive API, shared state, main-thread gadget, or meaningful action
- CSP nonce disclosure without a controllable way to reuse it in an executable sink
- Named-window collision blocked by origin scoping, randomized names, COOP, or `noopener`
- Browser-specific behavior reported without the required version, flag, or user interaction

## Pro Tips

1. Treat browsing-context names as attacker-contestable identifiers unless randomized.
2. Query parameters are usually decoded automatically; path parameters vary by router and execution context.
3. Compare request metadata, not just URLs. Service workers can alter destination/mode semantics.
4. A strict origin check does not compensate for attacker control of the supposedly trusted window reference.
5. Error pages, redirects, and blocked frames still mutate history and context relationships.
6. Keep browser-version claims narrow and retest; these behaviors change faster than server-side primitives.
7. Prefer a small state-machine explanation over a large payload catalog.

## Summary

Browser exploitation is state-machine exploitation. Map origins, context references, policies, workers, storage, navigation, and decoding as one system. Prove each state transition with browser evidence, then chain only the primitives that survive the target's browser and interaction constraints.
