# Agent Guidelines for AegisRoute

This repository is a clean, public, open-source Python codebase for local-first AI agent memory, cross-agent orchestration/MCP, and optional standard HTTP/SOCKS5 proxy configuration.

## Architectural Boundaries

1. **Strict local-first, vendor-neutral scope:**
   - Never add VPN client code, OS firewall/TUN drivers, proxy-bypass rule generators, browser fingerprint/timezone overrides, web-UI scraping, subscription URLs, or personal operational diaries to this repository.
   - External proxy support (`src/aegis/proxy/`, `src/aegis/routing/`) must remain **strictly optional** and vendor-neutral. All core memory, handoff, backup, and MCP workflows must work cleanly with `proxy.url = null`.
2. **Safety & privacy invariants:**
   - Keep transcript capture strictly read-only on source files and reject symlink/reparse path traversal.
   - Never log or persist credentials in configs, CLI output, JSON receipts, or tests.
   - Mutating CLI actions (`agent run`, `autostart enable/disable`, `remote connect`) default to read-only preview and require explicit `--apply`.
3. **Minimal dependencies:**
   - Keep core runtime dependencies minimal (`typer`, `pydantic`, `PyYAML`).
   - Keep `src/aegis/mcp/server.py` pure Python stdlib so any agent can run `aegis-mcp` with minimal setup.
   - Optional encryption uses the `[crypto]` extra (`cryptography`).

## Verification Before Committing

Run the full test suite and ensure zero regressions:

```bash
pytest -q -W error::pytest.PytestUnhandledThreadExceptionWarning
```

## Documentation & Language

- All repository code, docs, CLI help, comments, and commit messages are in English.
- Keep documentation concise, accurate, and grounded in verified behavior.
