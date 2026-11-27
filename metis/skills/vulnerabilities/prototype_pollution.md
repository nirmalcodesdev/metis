---
name: prototype-pollution
description: Client and server prototype pollution testing covering JavaScript object merge bugs, Node.js RCE chains, and filter bypasses
class: prototype_pollution
recipe: prototype_pollution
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

Prototype pollution corrupts shared object prototypes (`Object.prototype`, `Array.prototype`, etc.), leading to application logic bypass, denial of service, and — on Node.js — remote code execution via gadget chains. Test anywhere user input merges into objects without safe key filtering.

## Attack Surface

**Languages & Runtimes**
- JavaScript/TypeScript (browser and Node.js)
- JSON parsers that preserve `__proto__`, `constructor`, `prototype` keys
- Server-side template engines and config merge utilities

**Input Vectors**
- JSON request bodies, query strings, multipart form fields
- URL-encoded nested objects (`__proto__[key]=value`)
- WebSocket messages, GraphQL variables, file import formats (JSON, YAML)

**Vulnerable Patterns**
- Deep merge/extend: `lodash.merge`, `jQuery.extend`, custom `Object.assign` loops
- Query parsers: `qs`, `body-parser` with nested object support
- Client-side routing, state hydration, analytics SDK config merges

## Key Vulnerabilities

### Client-Side Prototype Pollution

**Gadget Effects**
- Bypass auth checks reading `user.isAdmin` when polluted on prototype
- DOM XSS via polluted properties consumed by `innerHTML`, `document.write`, script loaders
- Cookie/session manipulation if app reads config from polluted defaults

**Payload Shapes**
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"isAdmin": true}}}
{"__proto__.polluted": "yes"}
```

**URL-encoded (qs-style)**
```
?__proto__[isAdmin]=true
?constructor[prototype][isAdmin]=true
```

### Server-Side Prototype Pollution (Node.js)

**Common Sinks**
- `lodash.merge`, `lodash.defaultsDeep`, `deep-extend`, `merge-options`
- Express/query parsers accepting nested objects
- YAML merge-key handling with prototype keys: identify the js-yaml version/schema and check applicable upstream advisories. Test whether `<<` merges alter the parsed result's prototype, then trace inherited values into a sensitive consumer; global `Object.prototype` modification is not required. Verify the installed API rather than assuming `load` versus `safeLoad` determines safety ([merge advisory](https://github.com/nodeca/js-yaml/security/advisories/GHSA-mh29-5h37-fv8m)).
- JSON.parse → merge into existing object without null prototype

**RCE Gadget Chains (Node.js)**
Pollute properties consumed by child_process, template engines, or require paths:
```json
{"__proto__": {"shell": "/proc/self/exe", "argv0": "node", "NODE_OPTIONS": "--require /tmp/evil.js"}}
{"__proto__": {"outputFunctionName": "x;process.mainModule.require('child_process').execSync('id')//"}}
```

Gadget availability depends on package versions — enumerate `node_modules` in white-box scans.

### Filter Bypasses

**Key Sanitization Bypasses**
- Unicode normalization: `__proto__` variants, fullwidth underscores
- Nested forms: `constructor.prototype` instead of `__proto__`
- Array pollution: `__proto__[0]`, `[].__proto__`
- JSON `$` or `.` keys in some parsers (MongoDB-style operators overlap — see nosql_injection skill)

**Freeze/Seal Gaps**
- Pollution before `Object.freeze` on instance but not prototype
- Pollution affecting newly created objects after merge

> **Version cutoffs decide whether this class is worth any budget — check them in the bundle before
> writing a payload.** The library names are the same as they were in 2020; the safe versions are not.
> These are current as of 2026-11-27 (`fingerprints/pp_payload_shapes` carries the rows):
>
> | Sink | Still vulnerable | Fixed |
> |---|---|---|
> | `lodash` `merge`/`defaultsDeep` | `<4.17.21` | 4.17.21 for `merge` |
> | `lodash` `unset`/`omit`/`pullAt` (array-path bypass) | 4.17.21 – 4.17.22 | **4.17.23** (CVE-2025-13465) |
> | `lodash` array-path bypass, second class | through 4.17.23 | **4.18.1** (CVE-2026-2950) |
> | `jQuery.extend(true, …)` | `<3.4.0` | 3.4.0 (CVE-2019-11358) |
> | DOMPurify gadget (`CUSTOM_ELEMENT_HANDLING` via `Object.prototype`) | 3.0.1 – 3.3.3 | 3.3.4 (CVE-2026-41238) |
>
> So "it uses lodash" is not a finding and "lodash is patched" is not a kill: 4.18.1 is the current
> floor, and a build on 4.17.21 is still exposed through `unset`/`omit`/`pullAt`. Read the version out
> of the bundle (or a `package-lock`/source map) before spending requests.

## Testing Methodology

1. **Identify merge points** — Search for extend/merge/defaults/deep copy on user-controlled objects
2. **Baseline probe — use a getter, not a value** (this is the part most attempts get wrong):
   ```js
   // install the canary BEFORE the app merges anything
   Object.defineProperty(Object.prototype, '__metis_canary', {
     configurable: true,
     get() { window.__metis_pp_hits = (window.__metis_pp_hits || 0) + 1; return 'CANARY'; },
   });
   ```
   A plain `Object.prototype.x = 1` can be set by a merge on a *copy* and never be read, so you cannot
   tell "pollution happened" from "pollution is unreachable". The getter only fires when the app reads
   **through the prototype chain**, which is the actual precondition for a gadget. Read both:
   - pollution happened: `({}).__metis_canary === 'CANARY'`
   - pollution is reachable: `window.__metis_pp_hits > 0`
3. **Shape variants** — Test `__proto__`, `constructor.prototype`, nested bracket notation
4. **Channel matrix** — JSON body, query string, multipart, WebSocket for same endpoint
5. **Gadget hunting (Node.js)** — Map polluted keys to sinks in dependency tree (ejs, pug, handlebars, child_process wrappers)
6. **Client-side** — Check if polluted properties affect routing, auth UI, or DOM sinks

## Autonomous Metis Tool Orchestration for Prototype Pollution

In mature JavaScript environments, prototype pollution is audited across frontend bundle parsers, WAF evasion escapes, and runtime verification:

### 1. Client-Side Bundle Analysis
- Fetch all compiled script bundles.
- Invoke `extract_endpoints_from_js(js_content=bundle_code)` to identify query parser configurations (`qs`, `deepmerge`, `lodash.merge`, or custom object assign routines).

### 2. Zonal Transmutation & WAF Evasion
- **Bracket vs JSON Transmutation**:
  - Test query/form bracket notation: `__proto__[status]=admin`.
  - Transmute to JSON using `repeat_request(request_id, modifications={"transmute_zone": "json"})` with `{"__proto__": {"status": "admin"}}`.
- **Unicode Escaping**:
  - When WAF rules filter the literal string `__proto__`, send JSON with unicode-escaped keys:
    `{"\u005f\u005fproto\u005f\u005f": {"admin": true}}`
    The backend JSON parser decodes the unicode escapes into `__proto__`, successfully polluting the object prototype while evading WAF regexes.

### 3. Verification & Primitive Recording
- Client-side: In `agent-browser`, evaluate `window.Object.prototype.pollutionCanary === "yes"`.
- Server-side: Verify differential behavior on clean requests or verify math/timing execution if an RCE gadget chain was triggered.
- Record the primitive via `record_primitive(primitive_type="prototype_pollution", value=polluted_property, source_surface=path, description="Prototype pollution confirmed via non-destructive property reflection")`.

## Validation

1. Demonstrate a property on `Object.prototype` (or relevant prototype) affecting behavior on unrelated objects
2. Show security impact: auth bypass, XSS execution, or server-side command execution with minimal PoC
3. Prove pollution persists across requests (server) or page lifetime (client) as applicable
4. Document exact merge function and input path (parameter name, content-type)
5. Confirm fix: null-prototype objects, `Object.create(null)`, or key blocklists on `__proto__`/`constructor`/`prototype`

## False Positives

- Parser strips `__proto__` before merge — marker property never appears on prototype
- Framework uses `Object.create(null)` for options objects throughout
- Polluted key visible in JSON echo but never merged into object graph
- Client-side pollution blocked by frozen prototypes in modern hardened libraries (verify no behavioral change)
- WAF blocks payload but alternate encoding also blocked consistently

## Bypass Methods

- Switch from `__proto__` to `constructor[prototype]` when only one is filtered
- Use array notation: `__proto__[key]`, `[].__proto__.key`
- Content-type switching: JSON vs `application/x-www-form-urlencoded` vs multipart
- Split pollution across multiple parameters merged sequentially
- Second-order pollution: store payload, trigger merge in background job or export pipeline

## Impact

- Authentication/authorization bypass via polluted flag checks
- DOM XSS and session compromise in browsers
- Remote code execution on Node.js through known gadget chains
- Denial of service via polluting widely read prototype properties

## Pro Tips

1. Always verify pollution with a unique canary key (`pollutionCanary_<random>`) before attempting RCE gadgets
2. In white-box scans, grep for `merge`, `extend`, `defaultsDeep`, `assign` with user input
3. Check both request parsing and response template config merges (second-order)
4. Node gadget chains are version-specific — confirm package version before claiming RCE
5. Combine with client-side template injection if polluted keys flow into rendering config

## Tooling

Detection is mostly about payload shapes (above) plus a couple of light helpers. The sandbox has `go` and `nuclei`; `ppfuzz` is a single static binary.

- **ppfuzz** (dwisiswant0) — fast client-side prototype-pollution fuzzer (Rust, single binary); good for spraying the URL/param shapes across many endpoints: `ppfuzz -l urls.txt`
- **nuclei** (preinstalled) — has prototype-pollution templates for quick triage: `nuclei -u https://target -tags prototype-pollution`
- **BlackFan `client-side-prototype-pollution`** — not a tool but the canonical **gadget reference**: maps polluted keys to concrete DOM-XSS sinks per library (jQuery, Popper, Wistia, etc.). Use it to turn a confirmed pollution into real impact.

For server-side gadget hunting there is no reliable one-click tool — enumerate `node_modules` in white-box scope and match polluted keys to sinks (`ejs`/`pug` `outputFunctionName`, `child_process` `shell`/`NODE_OPTIONS`) as covered above.

## Summary

Any unsafe recursive merge of user-controlled keys is a prototype pollution candidate. Block `__proto__`, `constructor`, and `prototype` keys, use null-prototype objects, and validate impact with behavioral proof — not just reflected keys.
