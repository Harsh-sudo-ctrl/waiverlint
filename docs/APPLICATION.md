# Codex for Open Source Application Guide

This document explains how **`waiverlint`** fits OpenAI's **Codex for Open Source** program criteria, what real-world evidence you need to gather *before* submitting an application, and draft answers to typical form fields—each strictly under **500 characters** and using only true facts (with explicit blanks for metrics you do not have yet).

---

## Program Overview (Verified 2026-12-25)

Benefits awarded at OpenAI's discretion include:
- **6 months of ChatGPT Pro with Codex** (coding, issue triage, PR review, maintainer work)
- **API credits** via the Codex Open Source Fund (automated PR reviews, CI workflows, release tasks)
- **Codex Security** (conditional, case-by-case, for core maintainers of repositories needing deeper security coverage)

What OpenAI evaluates (rolling basis):
1. You are a **primary or core maintainer** with write/admin access on a **public** GitHub repository (and your GitHub profile is public).
2. The project shows **meaningful usage, adoption, or an important role in the ecosystem**.
3. The project has an **active, public maintenance history** (commits, issue triage, PR review, releases).
4. A concrete plan for how Codex, API credits, and Codex Security will help maintain the project.

> **Important honesty note:** A brand-new `v0.1.0` repo with zero external users is unlikely to be accepted right away. Publish it, ship real releases, gather genuine adoption and maintenance history, and **then** apply with real numbers filled into the blanks below.

---

## How `waiverlint` Fits the Criteria

| Criterion | How `waiverlint` fits |
| --- | --- |
| **Broad developer / ecosystem reach** | Works across JS/TS, Python, Go, Rust, Semgrep, Gitleaks, CodeQL, Trivy, and OSV-Scanner via CLI, ES module library, composite GitHub Action, and SARIF 2.1.0—any repo with CI and inline suppressions can adopt it. |
| **Security & reliability angle** | Directly prevents "suppression rot": expired CVE waivers, blanket `nosemgrep`/`nosec` disables, missing justifications, and AI-introduced escape hatches that bypass SAST/SCA gates. Zero runtime dependencies keep its own supply-chain surface minimal. |
| **Ongoing maintenance workload** | Each new tool adapter (ShellCheck, Hadolint, Checkov, RuboCop, Cargo audit, Kotlin, Swift), parser edge case (AST/multi-line comments, false-positive reports), and SARIF/GitHub Action improvement produces regular issues, PR reviews, regression tests, and releases. |
| **Clear use for Codex + API credits + Codex Security** | Codex assists with triaging false-positive bug reports and writing regression tests for new adapters. API credits power automated PR review checks and release note drafts on public PRs. Codex Security helps audit `waiverlint`'s own regexes, path traversal handling, and symlink safety because it runs on untrusted CI repositories. |

---

## Real Usage Evidence to Collect Before Applying

Do **not** apply until you can replace the `[...]` blanks below with real, verifiable public numbers:

- [ ] Public GitHub repo URL created under your real account, with `README`, `LICENSE`, `SECURITY.md`, and green CI.
- [ ] Published to npm (`waiverlint`) and tagged release(s) (`v0.1.0`, ideally `v0.2.0+` with community-driven fixes).
- [ ] **Active adoption:** `[__]` npm downloads/month, `[__]` GitHub stars, `[__]` downstream repos/CI workflows using `waiverlint` (include links to 2–3 real adopters if available).
- [ ] **Maintenance track record:** `[__]` commits, `[__]` merged PRs (including `[__]` external contributor PRs), `[__]` closed issues, `[__]` tagged releases over `[__]` weeks/months.
- [ ] **Real CI/security integration:** Enabled `waiverlint` self-check and GitHub Code Scanning (SARIF) on the repository, with Private Vulnerability Reporting turned on.
- [ ] **Public GitHub profile:** Matches the email tied to your ChatGPT account (required for benefit provisioning).

---

## Draft Application Form Answers (Each < 500 Characters)

Every answer below contains **only true facts** about `waiverlint` v0.1.0 plus explicit `[...]` placeholders for metrics you must fill in after launch.

### 1. Project URL
```text
https://github.com/Harsh-sudo-ctrl/waiverlint
```

### 2. Maintainer Role
```text
Primary maintainer
```

### 3. Brief Project Description (What does the project do?)
```text
waiverlint is a zero-dependency MIT-licensed CLI, Node.js library, and GitHub Action that audits, enforces expiration dates on, and ratchets security and linter suppressions across 16 formats (Semgrep, Gitleaks, CodeQL, Bandit, Trivy, OSV-Scanner, ESLint, TypeScript, Ruff/Flake8, mypy, Go, Rust, and more). It outputs text, JSON, Markdown, and SARIF 2.1.0 so temporary waivers do not become permanent blind spots.
```
*(Character count: 414 / 500)*

### 4. Ecosystem Impact & Adoption
```text
Teams and AI coding agents often add inline ignores to pass CI, and those waivers silently rot. waiverlint gives JS/TS, Python, Go, and Rust repos one offline, zero-dependency CI gate with baseline ratcheting and SARIF output for GitHub Code Scanning. Current public traction: [__] GitHub stars, [__] monthly npm downloads, [__] releases, and [__] external PRs/issues resolved.
```
*(Character count: 377 / 500)*

### 5. Why Codex & API Credits Help (Ongoing Maintenance Plan)
```text
I maintain waiverlint solo and plan to grow its adapter catalog (ShellCheck, Hadolint, Checkov, Cargo audit, Kotlin) and multi-line parser accuracy. ChatGPT Pro with Codex helps triage false-positive bug reports, review contributor PRs, and add edge-case tests. API credits will power opt-in automated PR review and changelog workflows in GitHub Actions as issue and PR volume grows.
```
*(Character count: 383 / 500)*

### 6. Why Codex Security Helps
```text
waiverlint runs in CI on untrusted pull requests and parses arbitrary source and config files across many languages. Even with zero runtime dependencies, I need rigorous security review against ReDoS inputs, symlink/path-traversal escapes, malformed TOML/ignore files, and GitHub Action injection risks. Codex Security would help continuously audit releases and contributor PRs before users run them in CI.
```
*(Character count: 406 / 500)*
