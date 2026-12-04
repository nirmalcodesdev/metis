---
name: quick
description: Time-boxed rapid assessment targeting high-impact vulnerabilities
---

# Quick Testing Mode

Time-boxed assessment focused on high-impact vulnerabilities. You are buying signal per hour, not coverage — every skip below is deliberate.

## Budget Allocation

- ~15% orientation (map auth + critical flows, or changed-file triage)
- ~70% testing the high-impact target list below
- ~15% validation and immediate reporting

Report as you go — a finding delivered beats a finding polished. When the clock says stop, stop; record unresolved leads as `needs_follow_up` coverage instead of half-testing them.

## Phase 1: Rapid Orientation

**Whitebox (source available)**
- Recent changes first: git diffs, new commits, modified files — freshest bug density
- Fast static triage on changed files (`semgrep`, then targeted `sg` queries); one lightweight AST pass (`sg` or Tree-sitter) scoped to changed/high-risk paths so structural mapping is not skipped
- Quick secret and dependency checks (`gitleaks`, `trufflehog`, `trivy fs`) scoped to changed areas
- Trace user input through modified code paths; check whether security controls were modified or bypassed

**Blackbox (no source)**
- Map authentication and critical user flows
- Identify exposed endpoints and entry points
- Test what is immediately accessible — no deep content discovery

## Phase 2: High-Impact Targets

Test in priority order:

1. **Authentication bypass** - login flaws, session issues, token weaknesses
2. **Broken access control** - IDOR, privilege escalation, missing authorization
3. **Remote code execution** - command injection, deserialization, SSTI
4. **SQL injection** - authentication endpoints, search, filters
5. **SSRF** - URL parameters, webhooks, integrations
6. **Exposed secrets** - hardcoded credentials, API keys, config files

## What Quick Skips (and why that is safe)

- **Exhaustive subdomain enumeration** — reachable surface is dominated by the live app; passive `subfinder` + one `httpx` pass is the ceiling
- **Full directory bruteforcing** — unfuzzed paths rarely hold the highest-severity bugs; only fuzz if a hint (JS reference, sitemap) points somewhere
- **Low-severity information disclosure** — headers, versions, verbose errors: note, don't chase
- **Theoretical issues without a working PoC** — in this mode, unproven = unreported

These are safe skips because quick mode's value is the top-severity finding, and none of the above reliably produces one within the time box.

## Phase 3: Validation

- Confirm exploitability with minimal proof-of-concept
- Demonstrate real impact, not theoretical risk
- Report findings immediately as discovered

## Chaining

When a strong primitive is found (auth weakness, injection point, internal access), attempt one high-impact pivot immediately to demonstrate maximum severity. Don't stop at a low-context "maybe" — turn it into a concrete exploit sequence reaching privileged action or sensitive data.

## Operational Guidelines

- Browser for quick manual testing of critical flows; proxy to inspect traffic on key endpoints
- Targeted scans with fast presets only (e.g., `nuclei -s critical,high`)
- Skip extensive fuzzing — targeted payloads only
- Subagents only for parallel high-priority tasks, never for breadth

## Mindset

Think like a time-boxed bug bounty hunter going for quick wins. If an attack vector isn't yielding results quickly, pivot. Don't get stuck.
