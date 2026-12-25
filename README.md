# waiverlint

**Zero-dependency CLI, library, and GitHub Action to audit, expire, and ratchet security and linter suppressions across your entire repo.**

Developers (and AI coding agents) regularly silence checks with inline comments like `// nosemgrep`, `// eslint-disable-next-line`, `# nosec`, `# noqa`, `//nolint`, `.trivyignore`, or `osv-scanner.toml`. Most tools never enforce whether those waivers have a reason, an owner, a ticket, or an expiration date—so temporary exceptions silently become permanent blind spots.

`waiverlint` gives you one tiny, offline, zero-dependency gate across **16 suppression formats** with **text, JSON, Markdown, and SARIF 2.1.0** output.

---

## Why waiverlint?

- **Zero runtime dependencies** — uses only Node.js built-ins (`>=20`). Minimal supply-chain footprint for security-sensitive CI pipelines.
- **Cross-ecosystem** — governs Semgrep, Gitleaks, CodeQL, Bandit, Trivy, OSV-Scanner, ESLint, Oxlint, Biome, TypeScript, Ruff/Flake8, mypy, Pylint, Go, Rust, and coverage ignores in one pass.
- **Expiry & metadata enforcement** — flags expired waivers, upcoming expirations, invalid calendar dates (like `2026-02-30`), excessive future horizons (`--max-days`), blanket (rule-less) suppressions, file-wide disables, and missing reasons/tickets/owners.
- **Baseline ratchet** — commit a snapshot of existing debt once; fail PRs whenever a *new* suppression is introduced, even if existing comments move lines.
- **GitHub-native** — composite `action.yml`, Markdown summaries for PR comments, and SARIF 2.1.0 for GitHub Code Scanning.

---

## Install & Quickstart

Requires **Node.js `>=20`**.

```sh
# Once published to npm:
npx waiverlint check .

# Or from a local clone (no npm install required):
node bin/waiverlint.js check examples --today 2026-12-25
```

Create a starter configuration file:

```sh
waiverlint init
```

---

## Real Examples

### 1. Check the bundled examples

```sh
node bin/waiverlint.js check examples --today 2026-12-25
```

Flags:
- Expired waivers in `examples/sample.js`, `examples/.trivyignore`, and `examples/osv-scanner.toml` (`[expired]`)
- Blanket `// eslint-disable-next-line` and `# noqa` suppressions (`[blanket-suppression]`)
- Security waivers missing `exp:YYYY-MM-DD` or a justification reason (`[missing-expiry]`, `[missing-reason]`)

### 2. Enforce a suppression ratchet in CI

```sh
# Snapshot existing suppressions once and commit the file:
waiverlint baseline . --output .waiverlint-baseline.json

# Fail CI if any net-new suppression is added or any waiver expires:
waiverlint check . --baseline .waiverlint-baseline.json
```

### 3. Generate a SARIF 2.1.0 report for GitHub Code Scanning

```sh
waiverlint check . --format sarif --output waiverlint.sarif
```

### 4. View a full suppression inventory

```sh
waiverlint inventory . --format markdown
```

### 5. Use as a library

```js
import { scanContent, evaluatePolicy, formatSarif } from "waiverlint";

const waivers = scanContent(
  "// nosemgrep: sql-injection -- parameterized (exp:2026-01-10, SEC-42, @alice)\n",
  "src/db.js"
);
const result = evaluatePolicy(waivers, { today: "2026-12-25" });

console.log(result.passed); // false
console.log(result.findings[0].ruleId); // "expired"
const sarifJson = formatSarif(result);
```

TypeScript declarations are included at `types/index.d.ts`.

---

## Supported Tools & Formats (16)

| Tool ID | Category | Syntax / File |
| --- | --- | --- |
| `eslint` | `lint` | `eslint-disable`, `eslint-disable-next-line`, `eslint-disable-line` |
| `typescript` | `type` | `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` |
| `biome` | `lint` | `biome-ignore`, `biome-ignore-all` |
| `oxlint` | `lint` | `oxlint-disable`, `oxlint-disable-next-line`, `oxlint-disable-line` |
| `coverage` | `coverage` | `c8 ignore`, `istanbul ignore`, `v8 ignore` |
| `noqa` | `lint` | `# noqa`, `# noqa: E501,F401` |
| `type-ignore` | `type` | `# type: ignore`, `# type: ignore[arg-type]` |
| `bandit` | `security` | `# nosec`, `# nosec B101` |
| `pylint` | `lint` | `# pylint: disable=...` |
| `semgrep` | `security` | `nosemgrep`, `nosem` |
| `gitleaks` | `security` | `gitleaks:allow` |
| `codeql` | `security` | `codeql[...]`, `lgtm[...]` |
| `go-nolint` | `lint` | `//nolint`, `//nolint:errcheck,gosec` |
| `rust-allow` | `lint` | `#[allow(...)]`, `#![allow(...)]` |
| `trivyignore` | `security` | `.trivyignore` (`CVE-... exp:YYYY-MM-DD # reason`) |
| `osv-scanner` | `security` | `osv-scanner.toml` / `.osv-scanner.toml` (`[[IgnoredVulns]]`) |

### Recognized Waiver Metadata

In trailing comment text on any suppression:

- **Expiry date:** `exp:YYYY-MM-DD`, `expires:YYYY-MM-DD`, `expires=YYYY-MM-DD`, `expiry:YYYY-MM-DD`, `until:YYYY-MM-DD`, `ignoreUntil = "YYYY-MM-DD"`, `effectiveUntil = "YYYY-MM-DD"` (strictly validated against the Gregorian calendar)
- **Ticket / Issue:** `SEC-123`, `JIRA-45`, `GH-12`, `#42`, or GitHub issue/PR URL
- **Owner:** `@handle`, `owner:@team`, `owner: team-name`
- **Reason:** `-- explanation text`, `reason: "..."`, or trailing `# explanation` (in `.trivyignore`)

---

## Configuration (`.waiverlint.json`)

```json
{
  "warnDays": 14,
  "maxDays": 90,
  "requireExpiry": "security",
  "requireReason": "security",
  "requireTicket": "off",
  "requireOwner": "off",
  "blanketSeverity": "warning",
  "securityBlanketSeverity": "error",
  "fileWideSeverity": "warning",
  "failOn": "error",
  "ignore": [".git/**", "node_modules/**", "dist/**", "coverage/**"],
  "includeTools": [],
  "excludeTools": []
}
```

---

## GitHub Actions Usage

```yaml
name: Waiver Governance

on:
  pull_request:

permissions:
  contents: read
  security-events: write # only needed if uploading SARIF

jobs:
  waiverlint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Harsh-sudo-ctrl/waiverlint@v0.1.0
        with:
          format: sarif
          output: waiverlint.sarif
          max-days: "90"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: waiverlint.sarif
```

---

## CLI Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Passed (no findings at or above `--fail-on`) |
| `1` | Policy or baseline ratchet violation |
| `2` | Usage, config, or runtime error |

---

## Limitations (v0.1)

- Uses line-oriented comment scanning rather than full language AST parsers. Exotic multi-line strings containing literal comment markers (e.g., `/*` inside a template literal) may confuse block-comment state tracking.
- Does not verify whether a referenced ticket/issue is actually open or closed (offline by design).
- Does not verify whether a suppressed finding is stale (i.e., whether removing the suppression would now pass the upstream tool).
- `osv-scanner.toml` parsing covers the `[[IgnoredVulns]]` table subset (`id`, `ignoreUntil`, `effectiveUntil`, `reason`), not full TOML.
- Multi-line `# noqa` or chained `eslint-disable` continuation lines are not merged across lines in v0.1.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) to help improve these!

---

## License

[MIT](LICENSE)
