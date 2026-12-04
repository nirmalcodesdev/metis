---
name: argument-injection
description: Shell-free argument injection across CLI parsers - option smuggling, per-binary flag tables, env-var injection, and metacharacter-free execution proof
class: argument_injection
tier: conditional
display_name: Argument Injection (CLI/Process Argument Manipulation)
cwe:
- 88
keywords:
- argument injection
- argv injection
- command-line argument
- option injection
triggers:
- subprocess
- command builder
- exec argv
- cli tool invocation
- wrapper script
- git command
- ffmpeg
- imagemagick
closure: argument boundaries (leading dashes, -- terminator, quoting) enforced on every process spawn reachable from user input
---
# Argument Injection

## When this applies

- Server-side features that shell out: repo import/sync (git), media transcoding (ffmpeg), image processing (ImageMagick/Sharp/libvips CLI), file export/archive (tar/zip), URL fetch/preview (curl/wget), document conversion (LibreOffice/pandoc), PDF tooling.
- User-controlled values passed as **distinct argv elements** (list-form spawn, `ProcessBuilder`, `os/exec`) — no shell metacharacters involved; the injection surface is the option prefix `-`/`--`.
- Values reused as env vars for a child process (`PATH`, `GIT_*`, `NODE_OPTIONS`, `MAGICK_*`, `BASH_ENV`), or as argv on Windows where Best-Fit ANSI conversion can mint dashes/slashes after validation.
- Background jobs/workers consuming stored user input (repo import queue, webhook media pipelines) — second-order spawns nobody validates.

## Mature-program reality

Classic injection (`value; rm -rf`) died with shell-free spawning, and scanners cover `--help` probes. What still pays in 2024-2026:

- **Operand-position flags on non-shell spawns**: application validates "no shell metacharacters" (or quotes a shell string), but the value still lands where the target CLI parses options — `git clone --upload-pack`, `ssh -oProxyCommand`, `curl -K`, `tar -I`. This survives because the *app's* input validation never checks for leading dashes.
- **Config-file consumption**: flags that read a second file (`curl -K/--config`, `ssh -F`, `git -c`, `ffmpeg -f config`-style) or response-file syntax (`@args.txt` in JVM/compilers) — the attacker controls either path or contents through an upload.
- **Env-var injection** where the app copies user data into the child environment (`ProcessBuilder.environment()`, `spawn(...,{env})`, `SetEnv`): `NODE_OPTIONS=--require`, `BASH_ENV`, `PYTHONSTARTUP`, `LD_PRELOAD` on co-located containers, `MAGICK_CONFIGURE_PATH`, `GIT_SSH_COMMAND` — the CLI never sees a flag; it sees an environment that changes behavior.
- **Windows Best-Fit conversion**: a validated value passing UTF-16→ANSI narrow APIs where a Unicode char maps to `-` or `\` (soft hyphen → `-`) after the allowlist ran — post-validation minting of the option prefix.
- Where it's mostly dead: endpoints that prepend `--` correctly, allowlists that reject any leading `-`, and `execve` list-form with constant argv[0] and fully-controlled flags (the remaining surface is operand semantics, not options).

## Fingerprint first

Two observations decide the branch:

1. **Which binary and spawn form?** Trigger the feature and compare behavior against a value containing a shell metacharacter (`a;b`, `a$(id)`, backtick). Oracle: metacharacters survive literally in output/filename → list-form spawn (no shell) → argv-option surface only; metacharacters vanish/error → shell layer exists → switch to the command_injection skill instead.
2. **Is the target option-aware?** Replay the exact request with value `--version` (harmless, no side effects) and `-h`. Oracle: output/error text changes to tool-version output → flags parsed, injection live; value treated as operand (file-not-found error naming `--version`) → `--` terminator or allowlist already in place — test whether it holds after subcommands and second parsers.
3. Record the exact binary/version: option behavior is version-specific (`git -c core.fsmonitor`, `ssh -oProxyCommand`, `ffmpeg -protocol_whitelist` differ across releases).

## Test ladder

Ordered by cost; the per-binary tables are the payload vocabulary.

1. **Dash acceptance probe** — value `--version` then a benign real option (`--output=/tmp/metis_probe` shape depends on binary). Oracle: behavior/output differs from operand treatment. Proves: option parsing reached with attacker-controlled position.
2. **OOB reachability probe** — configure `configure_callback_endpoint(path="/argv-probe")`, then inject the flag that makes the binary perform a network request to an attacker URL. Oracle: `check_callback_hits` shows the hit with the expected token. Proves: argument control with a side-channel — no output, no file, no shell needed. This is the standard execution-adjacent proof.
3. **Per-binary flag selection** (match to the actual feature):

| Binary | Highest-value flags | Effect |
|---|---|---|
| `git` | `--upload-pack=<cmd>` (clone), `-c core.fsmonitor=<cmd>`, `-c core.pager=<cmd>`, `--ext-diff`, `--config` | command execution via option or config key |
| `ssh` | `-oProxyCommand=<cmd>`, `-oPermitLocalCommand=yes -oLocalCommand=<cmd>`, `-F <file>` | command execution via option or config file |
| `curl` | `-K <file>` / `--config`, `-o <path>` / `--output-dir`, `--proxy <url>`, `-J -O --remote-header-name` | config-file directives (URL override), arbitrary file write, SSRF |
| `tar` | `-I <prog>` / `--use-compress-program`, `--to-command=<cmd>`, `--checkpoint-action=exec=` | command execution via compression/helper option |
| `ffmpeg` | `-i http://callback/probe` (input URL), `-protocol_whitelist`, `-f hls -hls_segment_filename`, `-report` | SSRF/OOB proof, arbitrary path writes, file overwrite |
| ImageMagick | `-write <path>`, `MAGICK_CONFIGURE_PATH` env, policy.xml/MSL/VID delegates | file write, delegate execution, config hijack |
| `wget` | `-O <path>`, `--config`, `--post-file=<path>` | file write, SSRF, file read-back |

4. **Response/config-file injection**: if the flag points at an attacker-influenced path (upload, tmp dir): `curl -K /uploads/x.conf` with directives `url = "http://callback"; output = "-"; proxy = ...`; `ssh -F`. Also `@response-file` in JVM tooling. Trace **path control** and **content control** separately — either alone can be dead; both together are the chain.
   Oracle: callback hit / file created at a path you chose, observable through the app (download it back).
5. **Env-var injection** (when the spawn copies user data into env): set candidate keys as the value surface (`NODE_OPTIONS=--require=/path/you/own`, `BASH_ENV`, `GIT_SSH_COMMAND=ssh -oProxyCommand=...`, `PYTHONSTARTUP`, `MAGICK_CONFIGURE_PATH`). Oracle: `verify_canary_or_math` execution proof or callback hit on next spawn. Proves: execution without touching argv at all.
6. **Argument-boundary breakout** (only where a reparse boundary exists): shell/string construction, wrappers joining arrays then splitting, Windows quoting reparses, `@args.txt` response files. Distinguish `["tool","user --flag"]` (one element, dead) from `["tool","user","--flag"]` (live). Capture the child's real argv via `/proc/<pid>/cmdline`, audit trace, or a wrapper — logs render arrays as strings and lie.
7. **Windows Best-Fit probe** (narrow-API Windows targets): submit soft-hyphen U+00AD and fullwidth slash variants in the value. Oracle: post-conversion argv contains `-`/`\` minted after validation (verify via child behavior, not logs). Proves: post-validation prefix injection.

Stop rules: `--version` treated as operand AND `-` rejected by validation → arguments are bounded; config-path controllable but content fixed → no directive control, close; env-var surface absent (constant env) → env branch dead.

## Verification discipline

- **Show the final argv or the side effect, not app logs.** Logs can render `["tool","user --flag"]` as `tool user --flag` and fake a split. Use `/proc`, `strace`-class evidence, or — in black-box — the OOB callback as ground truth.
- **Control pair**: same request with a value that cannot be an option (e.g., `met is probe`) alongside the dash variant. The differential isolates option parsing from any other feature behavior.
- **One primitive at a time**: option control ≠ extra-argv control ≠ config-directive control ≠ execution. Each needs its own proof; a report claiming RCE from an SSRF probe gets closed.
- **Execution proof without metacharacters** (no shell, so no `;` tricks): `configure_callback_endpoint` + `check_callback_hits` for network side effects; `verify_canary_or_math` for compute side effects (arithmetic-only payload); `verify_timing_differential` for delay-shaped options (`ssh -oConnectionAttempts`, `curl --max-time` manipulation). Never claim execution from an error message.
- **File-write proof**: written file must be retrievable or its content observable (download the "export" back) — a guessed write path is not evidence.
- **Version honesty**: flag table vs deployed binary version — `--checkpoint-action` is GNU tar, `-I` differs on bsdtar; a flag absent in the deployed release is a hunch, not a finding.

## Evidence to file

- Baseline request (benign operand) vs injection request (`http_exchange_ids`), with the exact value string.
- The side-channel artifact: callback hit log (timestamp + token), math/timing proof result, or retrieved written file.
- The binary and version evidence (banner, error text, behavior fingerprint).
- `record_primitive(primitive_type="argument_injection_primitive", value="--upload-pack", source_surface="/api/v1/git/clone", description="Option prefix accepted as operand position; callback-proven reachability")`; classify per primitive (option-control vs execution).
- `synthesize_attack_chains` to connect option-control → file-write → execution steps as separate chain nodes, each with its own proof.

## Dead ends

- Metacharacter fuzzing against list-form spawn — `;`, `$()`, backticks are data to `execve`; that budget belongs to the command_injection skill (check shell layer first).
- `--help`/`--version` as a *finding* — it is the fingerprint, not the impact.
- Flags the deployed binary doesn't have (bsdtar vs GNU tar, old ssh releases) — verify version before payload selection.
- `--` correctly placed before the operand everywhere, including after subcommands (`git clone` passes the URL to a second parser — check *there* too, but if the app terminates everywhere, move on).
- Response-file path control without content control (fixed temp file you can't influence).
- Windows Best-Fit claims without verifying a narrow-API conversion boundary exists — wide APIs pass Unicode through; the mapping only fires at UTF-16→ANSI transitions.
- Reporting SSRF-capable flags (curl proxy/input URL) as RCE — chain them or file them at their real severity.

## Chain opportunities

- `option_control` primitive → file-write flag (`curl -o`, ImageMagick `-write`) → overwrite app-readable config/template → execution in a later feature; chain via `synthesize_attack_chains`.
- `env_injection` primitive (`NODE_OPTIONS`/`BASH_ENV`) → RCE on worker processes — workers often run with more privileges than the web tier.
- `config_file_control` (curl `-K`, ssh `-F`) → directive execution or credential redirection; pairs with upload paths (content control from the file-upload skill surface).
- OOB-proven option control alone → SSRF/internal-service reach (curl, ffmpeg `-i`, git over ssh) — record and let chains add the credential/file primitives that raise severity.
- git `--upload-pack` on a repo-import endpoint → direct execution; when present, it is usually the shortest path to a critical — verify with `verify_canary_or_math` and stop testing further.
