# Phase 00A — native tooling migration

## Scope and completion criteria

The migration removes the original 40 tracked Python sources/tests and all
Python interpreter calls from the checked-in CI, script, test and Forge runtime
paths. The native tooling is Rust; shell scripts remain orchestration wrappers.
Historical source references in engineering records are not interpreter
dependencies. The Forge workflow rejects newly tracked Python source files.

## Verified scope (local, not a hosted release claim)

- 170 default Forge tests passed with nine explicit ignores (seven inherited
  strict failures and two engine-dependent tests); the two engine tests and all
  six release-example regressions passed separately. Engine execution used the
  existing earlier-snapshot debug binary, not a newly built release.
- The native claims checker matches the old canonical result excluding
  generation timestamps: 75 entries, zero hard findings, 74 warnings.
- Request plan runner: local/mock execution only; external execution, browser
  execution, and actual vault resolution are not newly enabled. Legacy parity
  was checked before the Python implementation was removed.
- Queue scheduler: local/mock parity, bounded retry, durable state locks and
  redacted artifact evidence. Release verifier: offline archive fixture and
  integrity tests only; no remote published release was downloaded/executed.
- The seven strict failing tests remain explicitly runnable: three concern
  broader HTTP stdlib declarations and missing docs/api, and four concern
  missing canonical TL inventory data and legacy paths. They are not evidence
  of conformance. No benchmark speedup is claimed without measurements.

## Defensive research directions

The research program is based on public, lawful defensive materials. Government
and intelligence-adjacent advice is treated as public best-practice evidence,
not a claim of access to classified systems or operational information.

| Area | Public reference / technical direction | Application |
| --- | --- | --- |
| Memory safety | [CISA memory safety](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps); [Rust verification research](https://arxiv.org/abs/2007.00752) | Use native Rust tooling, explicit bounds and failure attribution. |
| International product security | [UK NCSC international secure product advice](https://www.ncsc.gov.uk/news/uk-and-international-partners-share-advice-to-help-turn-dial-on-tech-product-security) | Secure defaults, verifiable artifacts, maintainable CI. |
| Commercial spyware risk | [Citizen Lab public research](https://citizenlab.ca/research/) | Protect endpoint data, minimize logged secrets, distrust hostile inputs. |
| Open source evidence | [Bellingcat resources](https://www.bellingcat.com/resources/); [Black Hat](https://www.blackhat.com/); [DEF CON](https://defcon.org/) | Evidence integrity, skeptical reproducibility, defensive testing. |
| Cryptography/privacy | [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography) | Standard algorithms, reviewed libraries, explicit versioning and downgrade tests; no new crypto primitive claims. |
| File transfer competitors | [Magic Wormhole](https://magic-wormhole.readthedocs.io/), [Syncthing](https://docs.syncthing.net/), [LocalSend](https://localsend.org/) | Compare authenticated peer setup, integrity and safe local discovery; do not copy proprietary implementations. |
| Community / product feedback | [Hacker News](https://news.ycombinator.com/), [Reddit](https://www.reddit.com/), [Product Hunt](https://www.producthunt.com/) | Use qualitative usability signals, not security evidence. |

Tallow-Language, Tallowsphere and Tallow Copy should share protocol test vectors,
versioned schemas, fail-closed defaults and cross-platform evidence. Native Rust
is the implementation choice for the tooling here; language and protocol
semantic changes require cross-repository conformance work. No external or
secret sources, real vault access, live external crawling, or offensive
operations are part of this migration.
