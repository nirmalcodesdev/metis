---
name: sqlmap
description: sqlmap target syntax, non-interactive execution, and common validation/enumeration workflows.
---

# sqlmap CLI Playbook

**Reach for sqlmap** to confirm and enumerate SQL injection once a parameter looks injectable — it automates fingerprinting, technique selection, and data extraction. It answers "is this injectable, and what can be pulled through it". For proving the bug, a single hand-crafted payload with visible impact is often faster and quieter; reach for sqlmap when you need structured enumeration.

Canonical syntax: `sqlmap -u "<target_url_with_params>" [options]`

Flags that matter:
- `-u <url>` / `-r <request_file>` targets; `-p <param>` narrow testing to the parameter that matters
- `--batch` — always, in automation; no interactive prompts
- `--level <1-5>` / `--risk <1-3>` — start `--level 1-2 --risk 1`, escalate gradually only if detection misses
- `--technique <letters>` technique selection; `--threads <n>`; `--timeout`/`--retries`
- `--cookie`/`--headers` authenticated context; `--forms` parse target page forms
- `--tamper <scripts>` WAF evasion; `--random-agent`
- Extraction ladder: `--dbs` → `-D <db> --tables` → `-D <db> -T <table> -C <cols> --dump`
- `--flush-session` clear cached scan state after request/profile changes

Agent-safe baseline:
`sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5 --timeout 10 --retries 1 --random-agent`

Patterns:
- POST body: `sqlmap -u "https://target.tld/login" --data "user=admin&pass=test" -p pass --batch --level 2 --risk 1`
- Enumerate then dump narrow: `sqlmap -u "<url>" -p id --batch -D appdb -T users -C id,email,role --dump`

**Output signal**: `Parameter 'id' is vulnerable` plus DBMS fingerprint, then the injection technique per parameter. When enumerating, prefer narrow extraction (`-D/-T/-C`) over broad dump-first behavior — evidence needs a few rows, not the whole table.

Correctness rules:
- Keep authenticated context (`--cookie`/`--headers`) aligned with your manual validation state.
- Retest after request/profile changes with `--flush-session` — stale session state produces results that conflict with manual testing.
- Blocked by WAF → reduce `--threads`, test targeted `--tamper` chains rather than firing every script.

Cannot do: it does not test NoSQL/LDAP/XPath injection, second-order injection needs careful manual setup, and its noisy payloads trip rate limits and WAFs — keep `--threads` low and expect to hand-craft around filters it can't bypass.
