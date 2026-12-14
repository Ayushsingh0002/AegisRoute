# Contributing to AegisRoute

Thank you for your interest in contributing to AegisRoute.

## Project Scope & Architectural Boundaries

AegisRoute is a **local-first open-source tool** for AI agent conversation memory, cross-agent handoff/orchestration, MCP serving, and optional standard proxy configuration.

To keep the repository focused, compliant, and auditable, contributions **must stay within these boundaries**:

- **In scope:**
  - Read-only local transcript capture adapters for official local coding-agent files and official user-downloaded exports
  - Offline SQLite/FTS5 storage, provenance preservation, snapshots, and streaming AES-256-GCM encrypted backups
  - Cross-agent handoff generation, declarative agent execution profiles, and the zero-dependency stdlib MCP server
  - Optional standard external proxy support (`HTTP`/`HTTPS`/`SOCKS5`/`SOCKS5H` env injection and TCP reachability checks) and deterministic offline routing policy evaluation
- **Out of scope (will be declined):**
  - VPN clients, TUN/WFP/firewall drivers, proxy-bypass rule generators, or subscription managers
  - Web-UI DOM scraping, browser anti-detect/timezone/fingerprint overrides, or credential/cookie extraction
  - Mandatory cloud SaaS backends or mandatory LLM calls for local search and handoffs

## Local Setup

```bash
python -m venv .venv
source .venv/bin/activate   # or .\.venv\Scripts\Activate.ps1 on Windows
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest -q -W error::pytest.PytestUnhandledThreadExceptionWarning
```

## Pull Request Guidelines

1. Keep changes focused and add regression tests for bug fixes.
2. Preserve core safety invariants:
   - Never log credentials, tokens, or untrusted config values in error messages.
   - Mutating operations (autostart registration, agent launches, remote configuration) must preview by default and require explicit `--apply`.
   - Avoid adding third-party runtime dependencies unless clearly justified; keep the MCP server and core storage stdlib-based.
3. Ensure CI passes on both Linux and Windows runners.
