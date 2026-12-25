# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Zero-dependency Node.js (`>=20`) CLI (`waiverlint`) and ES module library with TypeScript declarations (`types/index.d.ts`).
- 16 built-in suppression adapters across source code and security ignore files:
  - JS/TS: `eslint`, `typescript`, `biome`, `oxlint`, `coverage`
  - Python: `noqa`, `type-ignore`, `bandit`, `pylint`
  - Security scanners: `semgrep`, `gitleaks`, `codeql`, `trivyignore`, `osv-scanner`
  - Systems languages: `go-nolint`, `rust-allow`
- Metadata extraction for expiration dates (`exp:`, `expires:`, `until:`, `ignoreUntil`), ticket/issue IDs (`PROJ-123`, `GH-12`, `#42`, GitHub URLs), owner handles (`@user`, `owner:@team`), and justification reasons.
- Policy checks: `expired`, `expiring-soon`, `invalid-date`, `max-days`, `blanket-suppression`, `file-wide-suppression`, `missing-expiry`, `missing-reason`, `missing-ticket`, `missing-owner`, and `ratchet`.
- Baseline snapshot (`waiverlint baseline`) and PR ratchet enforcement (`waiverlint check --baseline`).
- Output formatters: `text`, `json`, `markdown`, and SARIF `2.1.0`.
- Commands: `check`, `inventory`, `baseline`, `init`.
- Safe file-system traversal (skips binary files, oversized files, and symlinks outside scan root).
- Composite GitHub Action (`action.yml`) and CI workflow (`.github/workflows/ci.yml`).
- Documentation: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `docs/RESEARCH.md`, `docs/APPLICATION.md`, `docs/ARCHITECTURE.md`, and `docs/RELEASE_CHECKLIST.md`.
