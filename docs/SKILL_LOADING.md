# How skills load (plain-language walkthrough)

For a reader who wants to know what an agent actually receives, when, and how big it is.
Verified against the code on 2026-12-04, after the recipe runtime was removed.

---

## The one-sentence version

**The skill is a book the agent is handed.** All skill files are pre-loaded as a catalogue;
one skill's full text is pasted into a specialist's prompt when it is spawned, and any other
skill can be pulled on demand as a tool result.

---

## Layer 0 — the catalogue (always in every prompt)

At startup, `get_available_skills()` reads every `metis/skills/<category>/<name>.md` and takes
its frontmatter. The system prompt then lists them like this:

```
- vulnerabilities/xss: Cross-Site Scripting (XSS) testing covering reflected, stored, DOM-based...
- vulnerabilities/idor: IDOR testing covering two-principal discipline, GraphQL BOLA...
  [core]
- vulnerabilities/cache_poisoning: ...
  [conditional; triggers: cdn, cache-control header, surrogate key]
```

Only name, description and tier/triggers go in this list — **not the body**. That is what
keeps it cheap: the whole catalogue fits in a few hundred lines.

The triggers matter. A `conditional` class becomes *mandatory* for this scan when its trigger
words show up in recon notes, a threat model, or findings. So "cache-control header" appearing
in a note is what makes cache poisoning a class the agent must either test or explicitly rule
out.

---

## Layer 1 — a skill's body goes into the prompt (when an agent is created)

When a coordinator spawns a worker:

```python
create_agent(name="XSS specialist", role="solver", skills=["xss"])
```

`load_skills(["xss"])` finds `metis/skills/vulnerabilities/xss.md`, **strips the frontmatter**,
and the prompt template wraps the body in a tag:

```jinja
<specialized_knowledge>
<xss>
...the full markdown of xss.md...
</xss>
</specialized_knowledge>
```

The agent is told: *your skills are preloaded in `<specialized_knowledge>`; if the task needs a
class that isn't there, call `load_skill` first.*

**Measured cost** — this is bigger than it looks:

| Request | Becomes | Prompt cost |
|---|---|---|
| `skills=["xss"]` | `xss` + `browser_security` + `prototype_pollution` | **43,622 chars** |

`resolve_related_skills(..., max_skills=3)` silently **expands** one request into up to three
related skills. So asking for `xss` costs about 44 KB of prompt — roughly 11k tokens — before
the agent has read its task.

---

## Layer 2 — `load_skill` (the on-demand pull)

If the agent needs a class it was not given, it calls the tool:

```python
load_skill(skills=["ssrf"])
```

The tool returns the markdown body **as a tool result**, not as a permanent prompt change, so
it lands in the conversation and can be pushed out of context naturally later. Max 5 names,
same expansion to 3 related. The coordinator records which skills an agent pulled, so the
graph knows what each worker was armed with.

---

## Name resolution

Skill names arrive in three shapes: the file name (`mass_assignment`), the frontmatter name
(`mass-assignment`), and whatever a coordinator typed. `normalize_skill_name()` resolves all
three, and an unknown name fails loudly instead of resolving to the wrong skill. A skill that
loads empty is treated as an error, not as "no guidance" — a specialist with no playbook used
to look identical to one with a short playbook.

---

## Where to look

| Question | File |
| :--- | :--- |
| What skills exist, what does each say? | `metis/skills/<category>/*.md` |
| How the catalogue and bodies are read | `metis/skills/__init__.py` |
| How a class becomes applicable to a scan | `metis/skills/applicability.py` |
| Risk-class registry (tiers, CWE, triggers, closure) | `metis/skills/registry.py` |
| Where bodies land in the prompt | `metis/agents/prompt.py`, `metis/agents/prompts/system_prompt.jinja` |
| The on-demand tool | `metis/tools/load_skill/tool.py` |
