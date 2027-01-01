# Three specialist agents for the Tallow intelligence plane

Status: proposal. Nothing here is wired yet; each agent below is specified against
the primitives that already exist in this tree, so it can be built without new
runtime machinery.

## Boundary, stated first

The request that prompted this named "hidden mercenaries" and "blackhat
communities" alongside legitimate intelligence-discipline sources. Those two are
out of scope and are not designed for here:

- **"Hidden mercenaries"** means private military/contractor personnel, some of
  whom are sanctioned or operating unlawfully. Building an agent to locate,
  profile or track them is targeting private individuals and is not something
  this tree's `scope.rs` register would authorise for any host.
- **"Blackhat communities"** means forums and marketplaces for criminal access
  broking, malware and credential trade. Collecting from them would mean
  joining criminal markets; the value is a threat-intel feed only for a
  defender with a legal mandate, which is not a thing an unattended agent can
  be granted here.

What follows therefore covers the defensible half of the list: intelligence
disciplines, OSINT tradecraft, cryptography, security, privacy, academic
literature, and the communities and languages this project already uses. The
three agents are built to be *good at open-source analysis*, not to be
covert.

## What already exists to build on

| Primitive | Where | Why it matters here |
|---|---|---|
| Agent levels L1–L5 | `src/agent_safety_pass.rs:47` | L1 one external op, read-only; L2 read-only; L3 write+store; L4 spawn; L5 requires a constitution |
| `@agent_task(id:…, timeout:…, max_requests:…, can_write:…, can_store:…, can_spawn:…)` | `src/agent_pass.rs:105` | Marks a function as an agent task. Capabilities are explicit booleans — there is no `level:` field on the annotation; the L1–L5 table is the safety pass's ceiling for a declared task |
| `@legal(basis: .<x>, purpose: "…", personal_data: bool, lia_completed: bool, retain_for: …, consent_ref: …, robots_txt: bool, rate_limit: "…", jurisdictions: …)` | `src/legal_pass.rs:216` | Legal basis annotation. Valid bases: `public_data`, `consent`, `legitimate_interest`, `research`, `contract`, `vital_interests`, `legal_obligation`. `personal_data: true` is required when the task touches Email/Name/Phone. **`legitimate_interest` fails the check unless `lia_completed: true`** (rule 6) — a Legitimate Interest Assessment has to exist. Verified: all three `examples/agents/*.tl` pass `tallow check` |
| `Brain` memory | `src/agent_memory.rs` | Working (LRU), episodic (SQLite, time+keyword), semantic (SPO triples, graph walk), procedural (versioned skills) |
| `LegalBasis` | `src/browser/compliance.rs:73` | `PublicData`, `LegitimateInterest`, `Contract`, `NotAllowed` |
| Scope register | `src/scope.rs:65` | Deny-by-default host allow-list |
| Circumvention gate | `docs/compliance/circumvention.md` | CAPTCHA/bot/paywall bypass off by default, explicit opt-in required |
| Agent ledger | `src/agent_ledger.rs` | Durable record of what an agent task did, when `TALLOW_LEDGER_PATH` is set |

Everything below is expressed in these, so no agent gets a capability the
runtime does not already bound.

## The three agents

### 1. SENTINEL — provenance and literature analyst

Purpose: read a claim or a document and establish where it came from, what
supports it, and whether the support is real.

Scope
- Citations and provenance: trace a statement to a primary source, record the
  chain, and flag claims that resolve only to secondary retellings.
- Academic literature: arXiv and equivalents. Search, read abstracts, build a
  citation graph, spot contradictions between papers.
- Domain knowledge: cryptography and security terminology, so a paper's claims
  can be checked against what the primitive actually guarantees (e.g. "proof of
  work" vs "proof of stake" vs "proof of storage" are not interchangeable).
- Grounding: every assertion carries a source URI; an assertion without one is
  emitted as unverified rather than dropped.

Level: **L2** — read-only, unlimited external reads, no writes. Its output is a
report body returned to its caller; the caller decides whether to persist it.

Legal basis: `PublicData` for anonymous fetches; `LegitimateInterest` where a
registered host requires a stated interest. Never `NotAllowed`.

Memory use: episodic for what it has read (so a re-read is cheap), semantic for
the SPO triples it extracts (so a claim graph can be walked later). No writes to
procedural memory — SENTINEL is a reader, not a method repository.

Refuses: any host absent from the scope register; any circumvention call without
the explicit opt-in; any attempt to establish a real person's identity from
public traces, which is the one OSINT line it will not cross on its own.

### 2. LEDGER — security and privacy auditor

Purpose: examine an artifact (a repo, a deployed service, a config, a wire
capture description) for security and privacy defects, and produce findings a
human can act on.

Scope
- Static review: secrets in history, dependency risk, unsafe defaults, the
  privacy passes this tree already ships (`privacy_pass`, `consent_pass`,
  `erasure_pass`, `contract_pass`, `sast_pass`, `sandbox_pass`,
  `crypto_policy_pass`).
- Privacy engineering: what data a service collects, where it goes, what the
  retention and erasure story is. GDPR Art. 6 basis per processing purpose.
- Cryptography: check that the primitive chosen matches the claim (key
  management, randomness source, TLS configuration, post-quantum readiness).
- Competitive posture: what comparable open-source tools do about the same
  problems, read from their docs and code rather than from marketing.

Level: **L3** — may write findings and store them (needs the write capability to
emit a report), but **cannot spawn**. A security auditor that can spawn is an
auditor that can be talked into escalation.

Legal basis: `LegitimateInterest` for reading third-party source; `Contract` for
reviewing a tree the owner controls.

Memory use: procedural for its checklists (versioned, so a checklist change is
traceable); semantic for findings so the same class of defect is recognised
across runs.

Refuses: running an exploit against a host it does not own; publishing a
finding that names a private individual; treating a public-CVE writeup as
permission to weaponise it.

### 3. WEAVER — systems and counterpart analyst

Purpose: understand how a system is built — languages, frameworks, protocols,
file-transfer paths, the shape of a competitor's product — and report structure
rather than scraped bulk.

Scope
- Technologies and ecosystems: what a site or service is actually running,
  from the outside and from its published dependencies.
- Languages: including this workspace's own — Tallow and tallowsphere — so
  WEAVER can read a `.tl` file as easily as a `.rs` or a `.py`.
- File transfer: protocol behaviour and the security properties of each path
  (resumability, integrity, metadata leakage), not bypassing transfers.
- Communities where practitioners talk: Hacker News, Reddit technical
  subreddits, ProductHunt for launches, DEV, Lobsters, Defcon/BSides talk
  archives and published proceedings. Read-only, rate-limited, identified.
- Competitors: feature and architecture comparison from public material.

Level: **L3** — writes its analysis and stores it; cannot spawn.

Legal basis: `PublicData` throughout; `LegitimateInterest` when a site's terms
require a stated purpose.

Memory use: semantic for the technology map (so "what does this site run" is a
graph query, not a re-crawl); working memory for the active comparison.

Refuses: anything that requires defeating an access control; collecting
personal data about site users; a "hidden mercenary"-style person-focus task.

## Why exactly these three

The requested topics group into three distinct jobs, and each needs a different
capability ceiling:

- **Epistemics** (provenance, papers, citations, grounding) → read-only. SENTINEL
  is L2 because the value is judgement, not side effects.
- **Assurance** (security, privacy, crypto, compliance, competitor posture) →
  produces findings that must be stored, but must not be able to escalate.
  LEDGER is L3, no-style.
- **Structure** (languages, technologies, protocols, transfer, communities,
  competitors) → produces maps that are reused, so it needs store; again L3.

None is L4 (spawn) or L5 (constitution-bound). A self-spawning or
self-directing intelligence agent is a capability this tree is not ready to
bound, and the request did not need it: the three jobs above compose when a
caller orchestrates them, and the caller is a human or a Hermes profile with a
remit.

## Not designed, and why

| Requested | Status | Reason |
|---|---|---|
| "top intelligence agencies" | out of scope as a target | Open-source writing about intelligence *organisations* is public and can be read by SENTINEL as literature. Building a capability aimed at agency operations, personnel or tradecraft for use is not. |
| "hidden mercenaries" | refused | Targeting private individuals; no lawful `LegalBasis` value covers it. |
| "blackhat communities" | refused | Would require joining criminal markets. Defensive threat-intel from published research is in SENTINEL's literature scope instead. |
| "how to bypass paywalls" as an agent capability | gated, not granted | `docs/compliance/circumvention.md`: off by default, explicit opt-in, legal warning. No agent above is given it. |

## Wiring (when the owner wants it built)

1. A `.tl` file per agent under `examples/agents/`, each function annotated with
   the explicit capability booleans matching the table above — SENTINEL:
   `can_write: false, can_store: false, can_spawn: false`; LEDGER and WEAVER:
   `can_write: true, can_store: true, can_spawn: false`. The pass at
   `src/agent_pass.rs` rejects a missing `id`. Also give each a `timeout` and
   `max_requests`, which the pass accepts and `tests/fixtures/agent_valid.tl`
   demonstrates.
2. Memory backed by `Brain`, with `TALLOW_LEDGER_PATH` set so each run is
   recorded in the agent ledger.
3. Every fetch routed through the scope register; the register is deny-by-default,
   so each new host is an explicit addition with a named basis.
4. Tools that need to read this repo (`tallow`, `tallowsphere`) do so through
   the same read-only path WEAVER already uses for third-party code.

No step in 1–4 requires new runtime capability. That is the point of choosing
L2/L3.
