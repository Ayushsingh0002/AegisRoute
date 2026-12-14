# Changelog

All notable changes to AegisRoute are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added
- **Local-first AI conversation archive (`aegis context`):** SQLite + FTS5 storage with provenance, revision tracking, attachment/image deduplication, best-effort auth redaction, and low-I/O `os.scandir()` incremental watchers for Codex CLI/Desktop, Claude Code, Claude Desktop, official user-downloaded ZIP exports, Git repo docs, and optional SSH remote dev hosts.
- **Built-in stdio MCP server (`aegis-mcp` / `aegis mcp serve`):** Zero-dependency Python stdlib JSON-RPC 2.0 server exposing `memory_search`, `memory_list_conversations`, `memory_get_conversation`, `memory_status`, `build_handoff`, `explain_route`, and `check_proxy`, plus `aegis://memory/*` resources.
- **Multi-agent orchestration (`aegis agent`):** Declarative YAML agent profiles (`config/agents.example.yaml`), SHA-256 verified local handoff bundles (`handoff-create`, `handoffs`, `handoff-show`), and preview-first execution (`agent run`) with `AEGIS_HANDOFF_FILE` and optional standard proxy env injection.
- **Optional external proxy & policy tooling (`aegis proxy`, `aegis route`, `aegis doctor`):** Strictly optional vendor-neutral `HTTP`/`HTTPS`/`SOCKS5`/`SOCKS5H` proxy validation, TCP reachability preflight, `HTTP_PROXY`/`NO_PROXY` env builder, and deterministic offline domain routing evaluation.
- **Snapshots & encrypted backups (`aegis snapshot`, `aegis context backup*`):** Portable verified JSON snapshots, consistent SQLite WAL backups, and streaming AES-256-GCM encrypted backups (`.aegisenc`) supporting both Windows DPAPI and POSIX `0600` local keys.
- **Cross-platform CI:** Automated pytest and CLI smoke checks across Linux and Windows on Python 3.12 and 3.13.
