# Contributing to waiverlint

Thank you for helping keep security and lint waivers accountable!

## Principles

1. **Zero runtime dependencies.** `waiverlint` uses only Node.js built-ins so teams can run it in security-sensitive CI pipelines without pulling in transitive packages.
2. **Linear-time parsing.** Avoid nested regex quantifiers to prevent ReDoS on untrusted repositories.
3. **Deterministic output.** Sort waivers and findings stably, and accept explicit `--today` dates in tests.
4. **Original code.** Do not copy code from other repositories without compatible licensing and attribution.

## Local Development

Requirements: Node.js `>= 20` (tested on 20 and 22). No `npm install` is needed.

```sh
npm run lint
npm test
npm run test:coverage
npm run self-check
```

## Adding a New Tool Adapter

1. Open or pick an `[Adapter]` issue describing the official suppression syntax.
2. Add the adapter metadata entry to `TOOL_ADAPTERS` in `src/adapters.js`.
3. Add parsing logic in `src/adapters.js` (keeping comment handling string-safe and linear-time).
4. Add unit tests covering:
   - Rule-specific suppression
   - Blanket suppression
   - File-wide suppression (if applicable)
   - Expiry date, reason, ticket, and owner metadata
   - Non-suppression prose or string literals (no false positives)
5. Update `README.md` supported tools table and `CHANGELOG.md`.

## Submitting a Pull Request

- Keep PRs focused and small.
- Run `npm run lint`, `npm test`, and `npm run self-check` before pushing.
- Use the PR template checklist so reviewers can verify quickly.
