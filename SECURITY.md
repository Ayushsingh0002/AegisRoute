# Security Policy

## Scope & Threat Model

AegisRoute processes local developer conversation transcripts and optionally validates standard external proxy URLs. Its core security invariants are:

1. **Local-first by default:** Offline search (`aegis context query`), handoff generation (`aegis handoff`), and the MCP server (`aegis-mcp`) perform zero outbound network requests.
2. **Read-only source acquisition:** Native transcript watchers (`codex`, `claude-code`, `claude-desktop`, `exports`) never mutate source directories, refuse symlink/reparse traversal outside allowed roots, and enforce strict line and record size limits.
3. **No credential scraping:** AegisRoute never reads provider cookies, browser login databases, `auth.json`, or API keys. Best-effort pattern redaction replaces recognized bearer/API token patterns with `[REDACTED_AUTH]` before SQLite writes, though no static redactor guarantees 100% secret detection.
4. **No embedded proxy credentials:** Proxy URLs containing `user:pass@` and secret-looking keys in `agents.yaml` are rejected at config validation time so credentials cannot leak into logs, JSON receipts, or child process arguments.
5. **Encrypted off-device backups:** Full SQLite backups can be encrypted locally with streaming AES-256-GCM (`.aegisenc`) using per-chunk AAD binding and SHA-256 integrity verification.
6. **Honest network boundaries:** Optional external proxy checks (`aegis proxy check`, `aegis doctor`) inspect local TCP reachability only; AegisRoute never modifies OS firewalls or routing tables and makes no OS-wide traffic isolation claims.

## Supported Versions

Security fixes are applied to the latest `main` branch and the most recent tagged release.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability** on this repository). Include:

- A clear description of the vulnerability and affected module(s)
- Minimal reproduction steps or proof-of-concept test
- Impact assessment (e.g., path traversal, secret exposure, archive tampering)

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
