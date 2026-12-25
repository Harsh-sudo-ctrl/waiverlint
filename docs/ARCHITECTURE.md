# Architecture Guide

`waiverlint` is intentionally small, modular, and zero-dependency. Every core step except file-system walking is a pure function, making it easy to embed, reason about, and test.

## Pipeline Overview

```text
files / strings
      │
      ▼
 src/scanner.js     ← walks dirs safely (symlink root check, binary/size limits)
      │                dispatches to adapters per file type/extension
      ▼
 src/adapters.js    ← 16 suppression adapters (JS/TS, Python, Go, Rust, security files)
   ├── src/metadata.js  ← extracts exp, ticket, owner, and reason prose
   ├── src/toml.js      ← focused [[IgnoredVulns]] parser for osv-scanner.toml
   └── src/dates.js     ← strict UTC YYYY-MM-DD validation and day diffs
      │
      ▼
 src/policy.js      ← evaluates expiry, metadata, blanket, file-wide, max-days rules
      │
      ▼
 src/baseline.js    ← optional ratchet diff against committed baseline snapshot
      │
      ▼
 src/formatters.js  ← renders text, json, markdown, SARIF 2.1.0, or inventory
      │
      ▼
 bin/waiverlint.js  ← thin CLI wrapper (parseArgs, config discovery, exit codes 0/1/2)
```

## Module Map

| File | Responsibility |
| --- | --- |
| `src/dates.js` | Strict Gregorian `YYYY-MM-DD` parsing (`2026-02-30` → `null`), UTC formatting, signed day difference. |
| `src/metadata.js` | Extracts expiry date, ticket/issue ID, `@owner`, and meaningful justification reason from comment prose using linear-time regexes. |
| `src/toml.js` | Minimal, zero-dependency parser for `[[IgnoredVulns]]` tables in `osv-scanner.toml`. |
| `src/adapters.js` | Registry (`TOOL_ADAPTERS`), string-aware single-line comment finder (`findCommentOnLine`), and parsers for all 16 tools. |
| `src/scanner.js` | Safe recursive file discovery (`scanPath`), pure string scanning (`scanContent`), glob matching (`compileGlob`), binary/size/symlink guards, deterministic sorting. |
| `src/policy.js` | Pure policy evaluator producing structured findings, counts summary, and boolean `passed`. |
| `src/baseline.js` | Deterministic grouping keys (`file::tool::sortedRules`), baseline creation, and ratchet diffing. |
| `src/config.js` | Config discovery (`.waiverlint.json`, `waiverlint.config.json`), JSON loading, and strict schema validation. |
| `src/formatters.js` | Formatters for `text`, `json`, `markdown`, `sarif` (2.1.0), and `inventory`. |
| `src/index.js` | Public ES module entry point re-exporting the library API. |
| `bin/waiverlint.js` | CLI entry point handling `check`, `inventory`, `baseline`, and `init`. |
| `types/index.d.ts` | Hand-maintained TypeScript definitions matching `src/index.js`. |

## Key Safety Invariants

1. **Zero runtime dependencies** — verified automatically by `npm run lint`.
2. **No shell execution** in `src/` or `bin/` — enforced automatically by `npm run lint`.
3. **No ReDoS regexes** — line-by-line scanning with flat, non-backtracking expressions.
4. **Bounded I/O** — skips binary files (null-byte check in first 8 KiB) and files above `maxFileSizeBytes` (default 2 MiB).
5. **Symlink containment** — refuses to follow symlinks whose resolved `realpath` escapes the scan root.
6. **Determinism** — all waivers, findings, and baseline keys are stably sorted, and `evaluatePolicy` accepts an explicit `today` date.
