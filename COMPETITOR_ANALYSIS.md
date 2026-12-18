# Competitor Analysis & Name Availability Report

**Date:** 2026-12-18  
**Method:** Live HTTP checks against PyPI JSON API and GitHub Search REST API plus web search. No source code was cloned or copied from any competing repository.

## 1. Name Availability Check

| Registry / Platform | Query | Observed Result (2026-12-18) | Risk Assessment |
| --- | --- | --- | --- |
| PyPI (`pypi.org/pypi/<name>/json`) | `testtrust` | HTTP `404` (no published package) | Available as of check date; PyPI may still check name similarity on upload |
| PyPI | `test-trust` | HTTP `404` | Available as of check date |
| PyPI | `trusttest` | HTTP `404` | Available as of check date (note NeuralTrust brand similarity below) |
| GitHub (`api.github.com/search/repositories?q=testtrust+in:name`) | `testtrust` | **23 repositories** matched | **High name-collision risk** (see details below) |

### Notable GitHub Name Collisions Found
- **`corgu1995/testtrust`** (TypeScript, MIT, 0 stars) — *Direct concept & name overlap*: "Grade whether your tests actually test anything — catch AI test-gaming (assertions silently weakened/deleted/skipped, plus assertion-free, tautological & over-mocked tests) on the diff, before false-green CI ships a bug. Precision-first CLI + GitHub Action."
- **`ravichauhan/testtrust`** (0 stars) — Target repository for this implementation.
- **`ShahdAboelkramat/TestTrust`** (3 stars) — Unrelated biometric exam system using fingerprint authentication.
- **`TrustTest` by NeuralTrust** (`neuraltrust.ai` / `NeuralTrust/trusttest-examples`) — Commercial/private-registry AI red-teaming & LLM evaluation toolkit (reversed name, high brand-confusion risk in AI testing).

**Honest conclusion:** TestTrust is **not** competitor-free and the name `testtrust` is **not** exclusive on GitHub. Before public launch or PyPI publication, the maintainer should decide whether to keep `testtrust` (noting differentiation as a Python-native AST analyzer) or adopt a distinct package name.

## 2. Competitor Comparison Matrix

| Tool | Language / Ecosystem | PyPI Status | Core Approach | LLM Required? | Key Strengths | Limitations / Gaps |
| --- | --- | --- | --- | --- | --- | --- |
| **`testtrust` (this repo)** | Python 3.11+ | Not published (`404`) | Complete before/after Python **AST** structural diff (`TT001`–`TT017`) + stdlib config parsing + hardened Git wrapper | No | `confirmed` vs `heuristic` split; handles renames & cross-file moves, `merge-base`, `--staged`, SARIF 2.1.0, `.testtrust.toml` config, baselines, `try/except: pass`, `parametrize`, fixtures, early returns, discovery, CI bypass, `mock.ANY`, `pytest.approx`, coverage thresholds; single runtime dep (`rich`); zero code execution | Python-only; no MCP server or JS/TS/Go support; static heuristics |
| **`corgu1995/testtrust`** | TypeScript (MIT, 0★) | N/A (TS) | Diff-based AI test-gaming grader CLI + GitHub Action | Unknown / not inspected | Same problem space, precision-first positioning | Different ecosystem (TS); direct GitHub name collision |
| **`taipei49314/checkwash`** | Python | Published (`200`) | Local CLI, GitHub Action, agent hook flagging weakened tests & bypassed CI checks | No | Offline, no code execution, agent hook integration | Broad CI-check scope; not solely Python AST deep comparison |
| **`isaiahagi/assert-guard`** | Cross-language | Not on PyPI (`404`) | Pattern/regex diff checks across JS/TS, Python, Go, Ruby, Java, etc. + MCP server | No | Multi-language support, MCP integration | Regex/pattern-based rather than full Python before/after AST comparison |
| **`bde-labs/test-tamper-check`** | Python | Not on PyPI (`404`) | Offline diff analyzer for `pytest` / `unittest` suites | No | Offline focus | Not on PyPI; narrower publicized ecosystem |
| **`hahahahahahahahah6/agent-guard`** | CLI agent hooks | N/A | Session-hash test-tampering guard + `mutate-check` | No | Runtime hook blocking agent completion; mutation honesty check | Tied to CLI agent hook workflows rather than standalone PR AST diff |
| **`Ostico/test-guard`** | GitHub Action | N/A | Hybrid diff coverage + heuristics + per-file AI evaluation | Yes (hybrid) | Measures diff coverage adequacy | Requires AI/LLM for full evaluation |
| **`diff-cover`** | Python | Published (`200`) | Coverage report diff gating | No | Mature, widely adopted PR coverage gate | Requires executing tests & generating coverage XML; does not detect assertion weakening/skips |

## 3. Differentiation Summary

TestTrust differentiates cleanly within the Python ecosystem by combining:
1. **Full before/after Python AST comparison** (not line-based diff regexes) with canonical un-truncated diff keys, nested-def isolation, and exact-rank-first assertion matching to keep false positives low.
2. **Explicit `confirmed` vs `heuristic` confidence labels** so CI pipelines can gate strictly or fail only on high-confidence structural regressions.
3. **Hardened, read-only Git execution** neutralizing malicious `.git/config` directives (`filter.*`, `textconv`, `fsmonitor`, `hooksPath`, partial-clone lazy fetch, `refs/replace`) plus ANSI/BiDi/Rich markup/HTML output sanitization.
4. **Minimal footprint:** 1 runtime dependency (`rich>=13.0`), **2,408** executable statements (17 rules + CLI + config + baseline + SARIF), zero LLM/API/network requirements, and zero execution of scanned code.
