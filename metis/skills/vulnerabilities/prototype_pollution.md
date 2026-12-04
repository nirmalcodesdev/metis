---
name: prototype-pollution
description: "Gadget-first prototype pollution: source enumeration, sink audit for impact, client-side DOM gadgets versus Node server RCE gadgets, and version cutoffs"
class: prototype_pollution
tier: conditional
display_name: Prototype Pollution (Client & Server, __proto__/constructor Paths)
cwe:
- 1321
keywords:
- prototype pollution
- proto pollution
- __proto__
- constructor prototype
triggers:
- __proto__
- constructor
- deep merge
- json merge
- lodash
- object merge
- qs library
- query parser
closure: merge and query parsers guard __proto__, constructor, and prototype keys on every reachable path, or pollution into a sink is proven
---
# Prototype Pollution

## When this applies

- JSON request bodies, query strings (`qs`-style bracket notation), multipart fields, WebSocket messages, GraphQL variables, or import formats (JSON/YAML) merged into objects without key filtering.
- Client bundles that read URL params or postMessage data into config objects (state hydration, analytics SDK init, embed config).
- Node services using recursive merges (`lodash.merge/defaultsDeep/merge-with`, `deep-extend`, `merge-options`, `xtend`-style loops, `Object.assign` on parsed JSON).
- Config-driven stacks: Express render options, template engines (EJS/Pug/Handlebars), `child_process` wrappers, job runners.
- Any endpoint where `?__proto__[x]=y` or `{"__proto__":{...}}` changes behavior of a *later, unrelated* request or object.

## Mature-program reality

Naive `{"__proto__":{"isAdmin":true}}` sprays were exhaustively run years ago; modern stacks parse with `Object.create(null)` defaults, and `qs`/`body-parser` strip `__proto__` keys by default. What still pays in 2024-2026:

- **Version-sink gaps, not library presence**: lodash ≥4.17.21 patched `merge`, but `unset`/`omit`/`pullAt` array-path bypasses persisted (CVE-2025-13465 fixed 4.17.23, second class fixed 4.18.1) — "lodash is patched" is not a kill until you read the version from the bundle/lockfile.
- **Client-side gadgets in ad-hoc libraries**: per-library DOM sinks that turn pollution into XSS (jQuery `$.get/$.post` URL options, Popper, Chart.js, document.write consumers — see BlackFan's client-side-prototype-pollution gadget reference). The merge is trivial; the gadget decides impact.
- **Server-side gadget chains on config objects**: pollution reaching options consumed by `child_process.spawn` (`shell`, `env`, `NODE_OPTIONS`, `argv0`), EJS/Pug render options (`outputFunctionName`, `client`, `escapeFunction`), Express `app.render` options (`view`, `cache`, `views` path), or `--require`-style NODE_OPTIONS RCE. GHunter (USENIX Sec'24) systematized universal Node gadgets — treat gadget presence as a dependency-version question, answered in the bundle.
- **Second-order pollution**: stored payloads merged later in export/import pipelines, webhook consumers, or admin preview jobs — the write endpoint is clean, the background merge is not.
- **js-yaml merge keys** (`<<`) altering parsed-object prototypes in specific versions — check the installed API and advisory rather than assuming `safeLoad` is safe.
- What's mostly dead: shallow-merge-only codebases (a value assigned to a *copy* is a no-op), anything behind `Object.create(null)` options objects, and pollution visible only in a JSON echo with no prototype-chain read.

## Fingerprint first

Two probes decide which side of the class is live:

1. **Does the parser preserve prototype keys?** Send `?__proto__[metis_probe]=canary` and `{"constructor":{"prototype":{"metis_probe2":"canary"}}}` (Content-Type-matched) on the same endpoint. Oracle: any observable behavior change on a *subsequent clean* request (error text, rendering, timing, a new field in a config-bearing response) → parser + merge live. Body merely echoes the key → parser passes it but the merge is shallow/sanitized.
2. **Client or server?** From the bundle (`extract_endpoints_from_js` on fetched scripts): `qs` with `plainObjects`/`allowPrototypes`, `lodash.merge` in client code, or URL-param hydration routines → client-side gadgets in scope (browser path). A Node API returning behavior changes across requests → server-side, gadget hunt in `node_modules`/source maps.

Read library versions before writing payloads: `harvest_source_maps` on bundles, or a `.map`/lockfile leak. lodash 4.17.21 vs 4.18.1 changes which bypass class exists at all.

## Test ladder

Ordered by cost. Pollution without a reachable read is not a finding — the canary getter (rung 3) separates those.

1. **Shape variants at one merge point**: `{"__proto__":{"x":1}}`, `{"constructor":{"prototype":{"x":1}}}`, `?__proto__[x]=1`, `?constructor[prototype][x]=1`, unicode-escaped JSON keys (`"\u005f\u005fproto\u005f\u005f"` for WAF regexes), split across two params merged sequentially.
   Oracle: differential on a subsequent clean request (`verify_canary_or_math` server-side; `({}).x === 1` client-side).
   Proves: a live recursive merge reached `Object.prototype` (or `Array.prototype` via `__proto__[0]` shapes).
2. **Filter-bypass check** (when `__proto__` literal is stripped): `constructor.prototype` path, `__proto__[constructor][prototype][x]`, fullwidth-underscore variants only if the parser normalizes (rare — do not spray).
   Oracle: same as rung 1.
   Proves: blocklist gaps rather than parser-level safety.
3. **Reachability canary, not just pollution** (client-side): install a getter *before* app code runs —
   ```js
   Object.defineProperty(Object.prototype,'__metis_canary',{configurable:true,
     get(){window.__metis_pp_hits=(window.__metis_pp_hits||0)+1;return 'CANARY';}});
   ```
   A plain `Object.prototype.x=1` can be set on a copy and never read. The getter fires only when the app reads through the prototype chain — the actual gadget precondition. Read both: pollution happened (`({}).__metis_canary==='CANARY'`) and pollution is *reachable* (`__metis_pp_hits>0`). If hits stay 0, no gadget consumes it — record and stop.
   Proves: the difference between "polluted" and "exploitable" that validators check.
4. **Server-side sink audit** (Node): with pollution live, pollute one candidate key at a time and watch a clean request: `NODE_OPTIONS`/`shell`/`argv0` (any spawn-adjacent feature), EJS `outputFunctionName`/`client`, Pug `self`/`debug`, Express render options (`view cache`, `views`). Non-destructive execution proof: `verify_canary_or_math` (e.g., arithmetic-only payload) or `verify_timing_differential` — never `execSync('id')` strings that trip EDR and validators alike.
   Oracle: math/timing/canary proof on the next render or spawn.
   Proves: pollution → RCE chain, version-specific; cite the gadget and package version.
5. **Client-side gadget hunt**: pollution live + `__metis_pp_hits>0` → identify the reader: script-src construction, `innerHTML` consumers, URL builders, `document.cookie` writers, postMessage `origin` checks reading a polluted config. Map against BlackFan's gadget list per library; a match turns the primitive into DOM XSS.
   Oracle: JS execution proof in the sandbox browser (non-destructive marker).
   Proves: client prototype pollution → XSS chain.
6. **Second-order pass**: store the payload via any accepted write (profile field, import file, webhook config), trigger the consuming job/export, observe the clean-request differential.
   Oracle: same canary firing in the job's context.
   Proves: stored pollution — the merge point nobody allowlists.

Stop rules: parser strips all prototype key shapes (rung 1-2 dead across JSON/query/multipart channels) and no client hydration reads raw URL params → class is closed, record coverage; canary fires but `__metis_pp_hits===0` and no config-object reads found in bundle → polluted-but-unreachable, not reportable on its own.

## Verification discipline

- **Baseline vs canary request pair**: clean request before pollution and after, `http_exchange_ids` both — the differential is the finding, not the echoed key.
- **Echo false positive**: polluted key visible in a JSON response only proves the parser passed it, not that any object inherited it. Require the behavioral differential or the getter-hit counter.
- **Copy-merge false negative**: some merges pollute a throwaway `Object.assign({}, parsed)` target — pollution "works" in your probe object but the app's objects never inherit. The getter/hits discipline (rung 3) exists to catch exactly this.
- **Version honesty**: RCE gadget claims must name the package and version evidence (source map, lockfile, error banner). EJS ≥3.1.10 closed the classic `outputFunctionName` injection; claiming it against a current bundle gets the report closed.
- **Destructive-payload ban**: pollution persists process-wide on Node — a payload that breaks the app for other users (e.g., polluting `status` parsing) is a self-inflicted DoS and an ops incident. Canary keys only (`__metis_<random>`), never collide with real keys.
- Cross-principal check: pollution must not be attributed to session state — run the post-pollution probe as a fresh principal (`register_principal`) to prove it is global-object state.

## Evidence to file

- Clean-request baseline + post-pollution request (`http_exchange_ids`) with the exact payload shape and channel (JSON/query/multipart).
- Client: sandbox-browser screenshot/console showing `({}).__metis_canary==='CANARY'` and `__metis_pp_hits>0`, then the gadget execution marker.
- Server: the math/timing execution proof (`verify_canary_or_math` result or timing distribution), the gadget name, and package-version evidence.
- `record_primitive(primitive_type="prototype_pollution", value=polluted_key_shape, source_surface=path, description="Object.prototype pollution via <channel>; gadget <name> reachable (v<evidence>)")` — the gadget is the value; bare pollution without a gadget stays out of chains.
- Fix-verification note: retest post-patch expecting null-prototype targets or key blocklists.

## Dead ends

- Shallow-merge codebases (`Object.assign` on a *fresh* target with a raw string source) — `Object.assign` does assign `__proto__` via `[[Set]]`, but single-level merges with no recursion into a fresh object are a different, usually unreachable shape; verify before budget.
- `qs` default behavior — strips `__proto__` since 6.x unless `allowPrototypes`/`plainObjects` set; check parser config in the bundle, don't payload-spray.
- Modern default stacks: `Object.create(null)` options objects, frozen prototypes in hardened libraries, TypeScript DTO-first services (Pydantic-equivalents in JS: class-validator/whitelist).
- jQuery `<3.4` claims against bundles showing `>=3.4.0`; `$.extend` CVE-2019-11358 is ancient — version-read first.
- DOMPurify `CUSTOM_ELEMENT_HANDLING` gadget on ≥3.3.4; document.domain relaxation gadgets on current Chrome (removed) — both dead as primary impact, but worth one config check if the bundle pins old versions.
- Pollution visible in response echo with no prototype-chain read — will be closed as informational every time; spend the effort on the gadget audit instead.
- Spraying `__proto__[isAdmin]=true` across an authenticated admin API — the flag is checked from JWT/DB, not the prototype; that was always a lab-scenario gadget.

## Chain opportunities

- `prototype_pollution` primitive + client gadget → DOM XSS → same-origin access; chains into the cors_misconfiguration `*.target.com` trust set for credentialed API reads, or into token-holding postMessage handlers.
- Server pollution + `child_process` gadget (`shell`, `env`, `NODE_OPTIONS`) → RCE; `execute_attack_chain` with math-only proof, then `create_vulnerability_report` at critical.
- Pollution + EJS/Pug render options → template RCE; strongest when the render call takes user-influenced template names.
- Pollution + Express `app.render` options (`views`/`cache`) → view-path control → arbitrary template load.
- Second-order stored pollution → RCE/XSS in a worker context, often a different (more privileged) execution environment than the web app — worth its own chain hypothesis.
