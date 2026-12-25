# Release Checklist, First-Users Plan & Starter Issues

## Release Checklist (`v0.1.0`)

Before publishing publicly:

- [x] Replace GitHub username in `package.json` and `README.md` with `Harsh-sudo-ctrl`.
- [x] Replace security contact email in `SECURITY.md` with `harshgirishpatel01092005@gmail.com`.
- [ ] Enable GitHub Private Vulnerability Reporting in repo settings.
- [ ] Verify live availability of `waiverlint` on npm (`npm view waiverlint`), GitHub, and trademark registries.
- [ ] Create a public GitHub repository named `waiverlint` and push `main`.
- [ ] Confirm GitHub Actions CI passes on both Node 20 and Node 22.
- [ ] Run `npm pack --dry-run` to confirm only intended files (`bin/`, `src/`, `types/`, `action.yml`, `README.md`, `LICENSE`, `CHANGELOG.md`) are included.
- [ ] Create git tag `v0.1.0` and publish a GitHub Release with notes copied from `CHANGELOG.md`.
- [ ] Publish to npm using trusted publishing / `--provenance` (`npm publish --provenance --access public`).
- [ ] Test `npx waiverlint check .` on at least 2 real open-source repos you own or contribute to.
- [ ] (Optional) Pin `actions/checkout` and `actions/setup-node` in `.github/workflows/ci.yml` and `action.yml` to full 40-char commit SHAs.

---

## Plan for Finding First Users

1. **Dogfood & write a real case study (Week 1):** Run `waiverlint inventory` on 3–5 well-known public repos (locally, read-only) to collect real, anonymized examples of suppression rot (e.g., how many blanket `# noqa`, missing-expiry `# nosec`, or stale `@ts-ignore` comments accumulate).
2. **Launch posts (Week 1–2):**
   - Share a concise **"Show HN"** post focusing on the real problem: *"Temporary security suppressions (and AI-added ignores) become permanent blind spots — I built a zero-dep CLI + SARIF gate to expire and ratchet them."*
   - Share on **r/netsec**, **r/javascript**, **r/typescript**, **r/python**, and **r/devops** where appropriate (respecting each subreddit's self-promotion rules).
   - Post a short walkthrough on **DEV.to / Hashnode** showing how to add `waiverlint` + SARIF upload in 10 lines of GitHub Actions YAML.
3. **Awesome lists & GitHub Marketplace (Week 2–3):**
   - Publish `action.yml` to the GitHub Actions Marketplace (free).
   - Submit PRs to curated lists such as `awesome-appsec`, `awesome-devsecops`, `awesome-ci`, or `awesome-github-actions` where `waiverlint` meets inclusion criteria.
4. **Targeted PR/issue outreach (Week 3–4):**
   - Look for open GitHub issues asking how to expire `eslint-disable`, `nosemgrep`, or `# noqa` comments and reply helpfully (no spam) with a link and minimal example.
   - Ask 3–5 developer friends to run `waiverlint inventory .` on a work or side repo and file real false-positive bugs — fixing those quickly builds visible maintenance history.
5. **Convert interest into recurring usage:**
   - Release `v0.1.1` / `v0.2.0` quickly in response to user feedback so the repo demonstrates active maintenance.
   - Track stars, npm downloads, downstream adopters, and closed issues/PRs in preparation for `docs/APPLICATION.md`.

---

## 5 Starter Issues (Ready to Open on GitHub)

### 1. `[Adapter]: Add ShellCheck (# shellcheck disable=...) support`
- **Labels:** `adapter`, `good first issue`
- **Scope:** Parse `# shellcheck disable=SC2086,SC2046` (and blanket/missing-rule edge cases) in `.sh`, `.bash`, and `.zsh` files under `category: "lint"`. Add metadata extraction and unit tests covering inline trailing comments and quoted strings.

### 2. `[Adapter]: Add Stylelint (stylelint-disable*) support`
- **Labels:** `adapter`, `good first issue`
- **Scope:** Extend `src/scanner.js` extensions to include `.css`, `.scss`, and `.less` and parse `/* stylelint-disable */`, `stylelint-disable-next-line`, and `stylelint-disable-line` in `src/adapters.js` with tests.

### 3. `[Adapter]: Add Hadolint (# hadolint ignore=...) support for Dockerfiles`
- **Labels:** `adapter`, `good first issue`
- **Scope:** Recognize `Dockerfile` / `Dockerfile.*` / `*.dockerfile` in `classifyFile()` and parse `# hadolint ignore=DL3008,DL3006` directives (plus global ignores) with unit tests.

### 4. `[Enhancement]: Improve multi-line block-comment state tracking inside JS/TS string literals`
- **Labels:** `bug`, `enhancement`
- **Scope:** Right now `src/scanner.js` tracks `/*` / `*/` across lines with a simple `indexOf` check. A string literal containing `"/*"` can flip `inBlockComment` erroneously. Track quotes on the line so literal strings never corrupt block-comment state, and add regression tests.

### 5. `[Enhancement]: Add --diff <git-ref> mode to check only newly added waivers in a PR`
- **Labels:** `enhancement`, `ci`
- **Scope:** Allow CI workflows to compare waivers added on lines modified since a base ref (without needing a committed baseline file). Carefully use `execFileSync` with an argument array (no shell) or a pure unified-diff parser so `src/` keeps its zero-shell security invariant. Document usage in `README.md`.
