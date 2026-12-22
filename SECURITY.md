# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by opening a private security advisory on the repository rather than a public issue.

Include:
- Starcy version and OS
- Steps to reproduce or a minimal non-sensitive fixture
- Potential impact

## Design Boundaries
- All Rust crates enforce `#![forbid(unsafe_code)]`.
- Untrusted APKs are extracted with strict size, count, and compression-ratio limits and zip-slip path sanitization.
- Reports redact local absolute paths by default (`--keep-abs-paths` opts out).
- HTML reports are offline, self-contained, and strictly escape all untrusted content.
