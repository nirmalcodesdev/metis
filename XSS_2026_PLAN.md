# 2026 XSS Hunting Architecture & Implementation Plan

## Executive Overview

On mature bug bounty programs (YesWeHack, HackerOne, Bugcrowd), standard automated scanners (`dalfox`, `nuclei`, Burp Active Scan) fail to find high-impact XSS because:
1. Modern frontend frameworks (React, Next.js, Vue, Angular) auto-escape standard JSX/template bindings.
2. Edge WAFs (Cloudflare, Akamai, AWS WAF, Datadog) filter naive `<script>` or `onerror=` HTTP query parameters.
3. The real bugs live in architectural boundaries, cross-window messaging, path traversals, AST type confusion, bundler gadgets, parser differentials, and runtime DOM transitions.

This document captures the research synthesis, the audit of `e:\Metis`, and the 6-phase engineering plan to upgrade Metis into a 2026-grade autonomous XSS discovery and exploitation engine.

---

## Part 1: 2026 XSS Attack Surfaces (Where High-Impact Bugs Hide)

1. **CSPT2XSS (Client-Side Path Traversal -> XSS)**: User-controlled path/query/hash params concatenated into `fetch('/api/items/' + id)` traverse via `../../` to a same-origin JSON endpoint (file upload, user profile, search API, open redirect) whose payload flows into `dangerouslySetInnerHTML`, dynamic `import()`, Swagger `configUrl`, or `location.href`.
2. **Cross-Window `postMessage` & `BroadcastChannel` Gadget Chains**: Handlers inside minified Webpack/Vite chunks validate `event.origin` with broken `.indexOf()` / `.endsWith()` / unescaped regexes or trust `null` origins, feeding `event.data` properties into React/Redux/Zustand stores and DOM sinks.
3. **Rich-Text Editors, Markdown ASTs & Diagram Renderers**: ProseMirror/TipTap JSON array type confusion in `DOMSerializer`, Lexical paste transformers, Mermaid `htmlLabels`, KaTeX macro outputs, and whitespace/control-char `javascript:` URI bypasses.
4. **Sanitizer Footguns & Server-vs-Browser Parser Differentials (mXSS)**: DOMPurify custom hooks / `<svg>` / `<math>` / `<foreignObject>` / `<style>` namespace confusion, and backend sanitizers (`bleach`, `nh3`, `bluemonday`, `Jsoup`, `sanitize-html`/`jsdom`) parsing HTML differently than live Chromium Blink.
5. **DOM Clobbering + Bundler Runtime Gadgets (Webpack / Vite / Rollup)**: Scriptless HTML injection (`<img name="currentScript" src="...">`, `<a id=x name=y>`) shadowing `document.currentScript` (`CVE-2024-45812`, `CVE-2024-43788`) to hijack lazy chunk loading.
6. **Modern CSP & Trusted Types Bypasses**: `<script type="importmap">`, `<base href="...">`, permissive `default` Trusted Types policies, and `strict-dynamic` script gadgets.
7. **Cloud Storage Header Overrides & Blind Admin Portal XSS**: S3/GCS presigned URL `?response-content-type=text/html&response-content-disposition=inline` overrides and second-order Blind XSS firing in internal admin/support dashboards with full DOM telemetry exfiltration.

---

## Part 2: Codebase Audit Root Causes in `e:\Metis`

1. **No Pre-Navigation Browser Instrumentation**: Hooks in `agent_browser.md` / `browser_security.md` are injected *after* `agent-browser open <url>`, missing all sinks, `fetch()` calls, and `postMessage` listener registrations executed during page boot and hydration.
2. **Broken & Incomplete Static JS Scanner (`metis/tools/proxy/tools.py`)**:
   - `_DOM_XSS_SINKS` misses `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, `{@html}`, `insertAdjacentHTML`, `setHTMLUnsafe`, `parseHTMLUnsafe`, `createContextualFragment`, `parseFromString`, `srcdoc`, `script.src`, dynamic `import()`, and CSPT `fetch()` template literals.
   - `location.replace(...)` / `location.assign(...)` use `=` instead of `(` and miss 100% of method calls.
   - Hard cap of 20 hits saturates on vendor library code before reaching app code, and unvisited Next.js chunks skip DOM/`postMessage` scanning.
   - `_POSTMESSAGE_PATTERN` misses named handler refs, `async` functions, destructured `{ data, origin }` args, `window.onmessage`, and truncates at the first `}` inside an `if { ... }` block; `"origin" in body.lower()` creates false safety positives.
3. **Unpacked Source Maps Not Saved to Disk (`metis/tools/proxy/source_maps.py`)**: `harvest_source_maps` extracts `sourcesContent` in memory only; agents cannot search recovered TS/React files with `rg` or `ast-grep` in `/workspace`.
4. **Dead-End Client-Side Primitives in Chaining Engine (`metis/tools/primitives/tools.py`)**: `_synthesize_chains_internal` ignores `xss_sink`, `prototype_pollution`, `cache_poisoning`, `header_injection`, `file_upload_sink`, `subdomain_takeover`, and lacks `cspt_to_dom_xss`.
5. **No Context Classification in `compute_response_diff` (`metis/tools/proxy/caido_api.py`)**: `reflected_modifications` only performs exact substring matching with no syntactic context or surviving-char reporting.
6. **White-Box Pre-Flight Indexer Missing XSS (`metis/recon/preflight.py`) & Blind XSS Telemetry Gap (`metis/tools/callbacks/tools.py`)**: Zero CWE-79 sink seeds in `preflight.py`, and Interactsh OOB hits lack structured inline JS DOM telemetry payloads or an injection ledger.

---

## Part 3: 6-Phase Implementation Plan

### Phase 1: Pre-Navigation CDP Taint, PostMessage & CSPT Inspector (`metis-dom-tracer`)
- Create `metis/tools/browser_tracer.py` with `PRE_NAV_INIT_SCRIPT` (for CDP `Page.addScriptToEvaluateOnNewDocument` / Playwright `add_init_script`), `build_postmessage_probe_payloads`, and `analyze_csp_header`.
- Create `containers/metis-dom-tracer.py` and install it in `containers/Dockerfile` at `/usr/local/bin/metis-dom-tracer`:
  - Hooks `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTMLUnsafe`, `document.write`, `createContextualFragment`, `parseFromString`, `eval`, `Function`, `setTimeout`/`setInterval` strings, `script.src`, `iframe.srcdoc`, `window.open`, `fetch`, `XHR.open`, `addEventListener("message")`, `window.onmessage`, `securitypolicyviolation`.
  - Queries CDP `DOMDebugger.getEventListeners(window)` and wraps `MessageEvent.prototype.data` in a recursive ES6 `Proxy` to reveal accessed property trees inside minified handlers.

### Phase 2: Static JS Scanner Overhaul & Source Map Disk Extraction
- Upgrade `_DOM_XSS_SINKS`, `_DOM_SOURCES`, `_scan_dom_xss_sinks`, and `_scan_postmessage_handlers` in `metis/tools/proxy/tools.py`.
- Scan proactively fetched Next.js chunks for DOM sinks and `postMessage` handlers, sort critical-first, and auto-record `xss_sink` / `cspt_sink` primitives.
- Update `metis/tools/proxy/source_maps.py` to persist unpacked `sourcesContent` into `/workspace/.metis/sourcemaps/<host>/` (configurable via `METIS_SOURCEMAP_DIR`) with path-traversal protection.

### Phase 3: Context-Aware Reflection Oracle in `compute_response_diff`
- Update `metis/tools/proxy/caido_api.py` to classify syntactic reflection contexts (`script_block`, `script_json_block`, `url_attribute`, `event_handler_attribute`, `html_attribute_quoted`, `html_attribute_unquoted`, `html_comment`, `html_text_node`) and report surviving special characters (`<`, `>`, `"`, `'`, `` ` ``, `\`, `(`, `)`).

### Phase 4: Client-Side & XSS Attack Chains in `synthesize_attack_chains()`
- Add `_synthesize_xss_and_client_chains()` in `metis/tools/primitives/tools.py` for:
  - `cspt_to_dom_xss`
  - `prototype_pollution_to_dom_xss`
  - `cache_poisoning_to_stored_xss`
  - `sibling_xss_to_cors_or_csrf_bypass`
  - `file_upload_to_stored_xss`

### Phase 5: White-Box Pre-Flight XSS Sinks & Blind XSS Telemetry Ledger
- Add `xss_and_client_dom_sink` (CWE-79) to `_SINK_PATTERNS` in `metis/recon/preflight.py`.
- Add `_BLIND_INJECTION_LEDGER`, `injection_point`/`request_id` tracking, and inline JS DOM telemetry `blind_xss_payloads` to `metis/tools/callbacks/tools.py`.

### Phase 6: 2026 Skills, Routing, Cluster Scoring & Validator Gate
- Update `RELATED_SKILLS_MAP["xss"]` in `metis/skills/__init__.py` to include `prototype_pollution`.
- Upgrade `metis/skills/vulnerabilities/xss.md` and `metis/skills/vulnerabilities/browser_security.md` with 2026 techniques (`metis-dom-tracer`, CSPT2XSS, Rich-Text/Markdown ASTs, mXSS differentials, Bundler DOM Clobbering, `importmap`/`<base>` CSP bypasses, S3 header overrides, Blind XSS telemetry, and validator fresh-exchange guidance).
- Boost `client_dom_cspt_postmessage_workflow` priority scoring in `metis/tools/proxy/tools.py` and add client-side signal routing in `metis/skills/coordination/root_agent.md`.

### Verification
- Add comprehensive unit tests in `tests/test_xss_2026_improvements.py` and run `pytest` + `ruff check`.
