# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes only |

## Threat Model

TestTrust inspects potentially untrusted repositories modified by AI coding agents or pull requests. Its security invariants are:

1. Never execute Python code from the scanned repository.
2. Never access the network during scanning.
3. Harden Git invocations against malicious `.git/config` directives (`fsmonitor`, `hooksPath`, `diff.external`, `filter.*` including subsections containing `=`, `textconv`, partial-clone lazy fetch, `refs/replace`, and `diff.renameLimit`).
4. Prevent path traversal, symlink escapes (`O_NOFOLLOW`, `O_NONBLOCK`, component traversal), oversized file/stdout/stderr/total-scan DoS, and parser `RecursionError` crashes.
5. Enforce repository-root containment for `baseline` paths declared inside `.testtrust.toml` / `[tool.testtrust]`.
6. Sanitize untrusted strings before rendering to terminals (Rich markup, ANSI/C1 escapes, BiDi overrides, control chars), Markdown PR comments (HTML tags, pipes, backticks, links/images), and SARIF output (percent-encoded URIs).

> **Important CI note:** When running TestTrust on untrusted pull requests, pass an explicit trusted `--config` file (e.g., outside the PR branch) because an auto-loaded `.testtrust.toml` inside the scanned repo can set `fail_on = "none"` or `exclude_rules`.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately by opening a [GitHub Security Advisory](https://github.com/ravichauhan/testtrust/security/advisories/new) on `ravichauhan/testtrust` rather than filing a public issue. Include:

- A minimal reproduction scenario
- Affected TestTrust, Python, and Git versions
- Expected vs actual behavior

We aim to acknowledge reports within **5 business days** and release fixes for confirmed issues as soon as practical.
