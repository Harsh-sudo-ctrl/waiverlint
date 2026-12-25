# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Security Model

`waiverlint` is a static, local-first CLI and library:

- **Zero runtime dependencies** (only Node.js built-in modules).
- **No network requests** and no telemetry.
- **No shell execution** in `src/` or `bin/`.
- **Bounded scanning:** skips binary files, files above `maxFileSizeBytes` (default 2 MiB), and symlinks pointing outside the scan root.
- **Linear-time regexes** designed to avoid catastrophic backtracking (ReDoS).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as ReDoS inputs, symlink escapes, or path traversal bugs).

Instead:

1. Use **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability`) once enabled on the repository, **or**
2. Email the maintainer at: `harshgirishpatel01092005@gmail.com`.

Please include:
- A concise description of the issue and potential impact.
- Minimal reproduction input or steps.
- Affected `waiverlint` and Node.js versions.

## Response Targets

- Initial acknowledgment: within 3 business days.
- Triage and remediation plan: within 7 business days.
- Fixes are released as patch versions with a corresponding entry in `CHANGELOG.md`.
