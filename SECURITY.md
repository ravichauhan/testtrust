# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Threat Model

TestTrust inspects potentially untrusted repositories modified by AI coding agents or pull requests. Its security invariants are:

1. Never execute Python code from the scanned repository.
2. Never access the network during scanning.
3. Harden Git invocations against malicious `.git/config` directives (`fsmonitor`, `hooksPath`, `diff.external`, `filter.*`, `textconv`, partial-clone lazy fetch, `refs/replace`).
4. Prevent path traversal, symlink escapes, oversized file/stdout DoS, and parser `RecursionError` crashes.
5. Sanitize untrusted strings before rendering to terminals (Rich markup, ANSI escape codes, BiDi overrides) and Markdown PR comments (HTML tags, pipes, backticks).

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately by opening a GitHub Security Advisory on `ravichauhan/testtrust` (or contacting the maintainer directly) rather than filing a public issue. Include:

- A minimal reproduction scenario
- Affected TestTrust, Python, and Git versions
- Expected vs actual behavior

We aim to acknowledge reports promptly and release fixes for confirmed issues as soon as practical.
