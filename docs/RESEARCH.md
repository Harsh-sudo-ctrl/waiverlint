# Ecosystem Research & Problem Selection

This document records the research process behind **`waiverlint`**, conducted on **2026-12-25** using web searches across GitHub repositories, npm, PyPI, documentation sites, and developer discussions.

## Selection Criteria

From the project goal:
1. High potential adoption by developers, teams, or CI workflows.
2. Clear, underserved need with a strong **security or reliability** angle.
3. Low baseline maintenance burden (small surface area, pure logic, zero or minimal dependencies).
4. Clear ongoing maintenance work (new adapters, parser edge cases, PR triage, releases) suited to long-term stewardship and AI-assisted maintenance.
5. No crowded, entrenched open-source incumbents covering the exact same gap.

---

## Comparison of 7 Candidate Problems

| # | Problem Space | Ecosystem Demand | Existing Alternatives | Gap Clarity | Maintenance Burden | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | **Cross-ecosystem security & lint suppression governance (expiry, metadata, blanket bans, ratchet, SARIF)** | Very high — teams and AI coding agents routinely add `eslint-disable`, `# noqa`, `# nosec`, `nosemgrep`, `gitleaks:allow`, `.trivyignore`, and `osv-scanner.toml` waivers that rot silently. | `suppress-ratchet` (count-only GitHub Action for 4 lint tools); `expiring-todo-comments-action` (TODO/FIXME only); `todoage` (git-blame TODO age); `phpstan-todo-by` (PHP only); Trivy `exp:` & OSV-Scanner `ignoreUntil` (each scoped only to its own config file). | **Very clear.** No zero-dependency, cross-language CLI + library + Action unifying inline security/lint suppressions + ignore files with expiry validation, metadata enforcement, blanket bans, baseline ratcheting, and SARIF 2.1.0 output. | **Low.** Pure static line/file parsing, zero runtime deps, zero network calls, fast deterministic unit tests. | **SELECTED (`waiverlint`)** |
| 2 | **Lockfile release-age cooldown & supply-chain PR diff gate** | Very high — major supply-chain incidents in 2025–2026 drove demand for cooldowns (`min-release-age`, `minimumReleaseAge`, `exclude-newer`). | **Already crowded:** `lockvet` (`matteo-sung/lockvet`), `lockwarden` (`itsraghul/lockwarden`), `lockwatch` (`dxmari/lockwatch`), `npm-cooldown` (`getjerry/npm-cooldown`), `depguard-cli` (`mopanc/depguard`), `@vaultcompass/dep-guard`, `lockfile-lint` (`lirantal/lockfile-lint`), plus native package manager flags in npm 11.10+, pnpm 10.16+, Yarn 4.12+, Bun 1.3+, and `uv`. | Narrow / crowded. Multiple active tools already target this exact workflow. | Medium–High (fast-changing lockfile formats, live registry API handling, rate limits). | Rejected |
| 3 | **GitHub Actions workflow security linter (unpinned SHAs, permissions)** | Very high. | **Strong incumbents:** `zizmor` (Rust), `actionlint` (Go), `pinact` (Go), plus GitHub's native org/repo SHA-pinning policies and workflow lockfiles. | Low — incumbents are mature and fast. | Medium–High (tracking GitHub Actions schema changes). | Rejected |
| 4 | **Code-to-`.env.example` drift & secret leak checker** | Moderate–High. | `checkmyenv` (`@eminemah/env-checker`), `@chengyixu/envcheck-cli`, `env-schema-cli`, plus dedicated secret scanners (`gitleaks`, `trufflehog`). | Moderate — fragmented but existing tools already cover core parity checks. | Low–Medium (framework-specific env access patterns). | Rejected |
| 5 | **AI agent instruction & MCP config security linter (`AGENTS.md`, `SKILL.md`, `mcp.json`)** | High and emerging. | `gatezero` (`gatezero-hq/gatezero`), `sentinel-scan-cli` (`Ventrova/sentinel-scan-cli`), `mcp-security-linter` (`fonCki/mcp-security-linter`), NVIDIA `SkillSpector`, `@skillmds/core`. | Moderate, but conventions are still shifting rapidly across vendors. | High (chasing fast-moving agent formats and prompt-injection heuristics). | Rejected |
| 6 | **Dual ESM/CJS `package.json` exports & conditional types validator** | High. | **Gold-standard incumbents:** `publint`, `attw` ("Are the types wrong?"), `eslint-plugin-package-json`, and bundlers with built-in checks (`tsdown`). | Very low — already thoroughly solved. | Medium (tracking TS/Node resolution semantics). | Rejected |
| 7 | **Zero-dependency SSRF-safe `fetch` wrapper for Node.js** | Moderate–High. | `ssrf-safe-fetch` on npm, `ssrfcheck`, Node's built-in `net.BlockList` + `dns.lookup`. | Moderate — existing package overlaps directly; security bugs in network layers carry higher liability. | Medium (subtle DNS, IPv6, proxy, and Undici edge cases). | Rejected |

*(Also checked: ReDoS static checkers — well-served by `eslint-plugin-regexp`, `js-regex-security-scanner`, `re2`/`re2js`; Trojan Source/bidi scanners — well-served by `anti-trojan-source`, `unicode-safety-check`, and `eslint-plugin-security` `detect-bidi-characters`; repo bot config validators — fragmented across `renovate-config-validator`, `codeowners-validator`, and `validate-dependabot`, but narrower security pull than suppression governance.)*

---

## Why `waiverlint` Is the Best Bet

1. **Structural gap, not a clone:** Existing suppression tools fall into two narrow buckets:
   - *Tool-native expiry only:* Trivy (`exp:`) and OSV-Scanner (`ignoreUntil` / `effectiveUntil`) only check their own config files. Semgrep (`nosemgrep`), Gitleaks (`gitleaks:allow`), Bandit (`# nosec`), CodeQL (`codeql[...]`), ESLint (`eslint-disable`), TypeScript (`@ts-ignore`), Ruff/Flake8 (`# noqa`), mypy (`# type: ignore`), Go (`//nolint`), and Rust (`#[allow]`) have **no built-in expiration date or cross-tool audit**.
   - *Count-only ratchets or TODO trackers:* `suppress-ratchet` counts lint escape hatches on PRs but does not parse security ignore files, validate expiry dates, require justification/owner/ticket metadata, flag blanket disables, or output SARIF. `expiring-todo-comments-action` and `todoage` target `TODO`/`FIXME`, not security waivers.
2. **Rising 2025–2026 urgency:** With heavier AI-assisted coding and automated PR generation, inline suppressions are one of the fastest ways real defects and security findings get bypassed to make CI green.
3. **Strong adoption flywheel:**
   - Zero runtime dependencies = safe and easy to adopt in security-focused repos.
   - Works locally (`npx` / Node script), as a library (`import { scanContent, evaluatePolicy } from "waiverlint"`), as a composite GitHub Action, and with GitHub Code Scanning via SARIF 2.1.0.
   - Baseline ratcheting lets legacy repos adopt it in 5 minutes without fixing hundreds of existing comments first.
4. **Healthy, sustainable maintenance profile:** Adding support for new adapters (ShellCheck, Stylelint, Hadolint, Checkov, Cargo audit, RuboCop, PHPCS, Kotlin `@Suppress`) creates clear, self-contained PRs and `good first issue` tasks.

---

## Key Sources

- **OSV-Scanner `osv-scanner.toml` `effectiveUntil` / `IgnoredVulns`:** https://google.github.io/osv-scanner/configuration/
- **Trivy `.trivyignore` `exp:` syntax:** https://trivy.dev/docs/latest/configuration/filtering/
- **Suppression ratchet context (`suppress-ratchet`, `agent-lint`, `eslint-seatbelt`):**
  - https://github.com/marketplace (referenced via search results for `suppress-ratchet`)
  - https://www.notion.com/blog/how-we-built-eslint-seatbelt (Notion's baseline/ratchet concept)
- **Expiring comment tools (`expiring-todo-comments-action`, `todoage`, `phpstan-todo-by`):**
  - https://github.com/aki77/expiring-todo-comments-action
- **Competing lockfile tools verified before pivoting:**
  - `matteo-sung/lockvet`, `itsraghul/lockwarden`, `dxmari/lockwatch`, `getjerry/npm-cooldown`, `lirantal/lockfile-lint`, `mopanc/depguard`
- **Native package manager cooldown references:**
  - pnpm `minimumReleaseAge` (e.g., `pnpm/pnpm#10438`, `pnpm/pnpm#9989`, `pnpm/pnpm#11616`)
  - npm `min-release-age` (v11.10.0+)
- **OpenAI Codex for Open Source program details:**
  - https://openai.com/index/codex-for-open-source/ (and `oss.fund` listing referenced in web search)

> **Note:** All candidate comparisons above reflect web research conducted on 2026-12-25. Before publishing, double-check live repository URLs and npm registry status directly in your browser.

---

## Name, Registry & Trademark Check

Names checked on 2026-12-25 via web search:
- **`waivergate`** — **Avoided:** conflicts with an existing Android digital liability waiver app (*WaiverGate* by ClearStack Apps).
- **`ignorelint`** — **Avoided:** conflicts with an existing ignore-file linter (`ignorelint` for `.gitignore` / `.dockerignore`).
- **`lockvet` / `lockwarden` / `lockwatch` / `lockgate`** — **Avoided:** all in use by existing GitHub/npm/Go projects.
- **`waiverlint`** — **Clear:** no matching npm package, PyPI package, GitHub repository, or obvious software trademark conflict found. (In web results, the phrase appears only generically in discussion of hardware/EDA lint waivers such as SpyGlass/Verilator.)

> **Before publishing to npm and GitHub:** verify live availability of `waiverlint` on `https://www.npmjs.com/package/waiverlint`, `https://github.com/Harsh-sudo-ctrl/waiverlint`, and your jurisdiction's trademark database (e.g., USPTO TESS / TMview).

---

## Dependency & License Audit

| Dependency Type | Package | Version | License |
| --- | --- | --- | --- |
| Runtime (`dependencies`) | *(None)* | — | — |
| Development (`devDependencies`) | *(None)* | — | — |
| Runtime Platform | Node.js built-ins (`node:fs`, `node:path`, `node:util`, `node:child_process` in lint/tests, `node:test`, `node:assert/strict`) | `>=20.0.0` | MIT (Node.js) |
| Project License | `waiverlint` | `0.1.0` | MIT |

Because `waiverlint` has **zero external npm dependencies**, there are no GPL/AGPL/incompatible transitive licenses and zero third-party runtime supply-chain risk.
