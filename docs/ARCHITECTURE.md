# Architecture & Module Boundaries

AegisRoute is structured around three cleanly decoupled layers so developers can use local AI agent memory and cross-agent MCP orchestration without ever configuring proxy features.

## 1. Local Memory & Capture (`src/aegis/context/`)

- **Storage (`store.py`, `models.py`, `chunk_index.py`):** Local SQLite database in WAL mode with an FTS5 full-text search index (`chunks`), normalized conversation records with full provenance (`origin`, `source_event_ref`, message IDs, timestamps), and transactional cursor checkpoints (`capture_sources`).
- **Native Watchers (`native.py`, `desktop_sources.py`, `watch.py`, `startup.py`):** Read-only incremental polling using `os.scandir()` and an idle-cache check over directory signatures and SQLite WAL headers so idle watchers consume minimal CPU and filesystem I/O. Every data path rejects symlinks and Windows reparse points (`safety.py`).
- **Additional Ingestion (`adapters.py`, `provider_exports.py`, `remote.py`):**
  - `GenericAdapter` (`.json`, `.txt`, `.md`) and `ProjectAdapter` (Git-tracked documentation).
  - Official user-downloaded ZIP export watcher (`provider_exports.py`) that reads `conversations.json` without extracting archives to disk.
  - Generic SSH pull synchronization (`remote.py`) for capturing Codex and Claude Code transcripts from remote development hosts without opening inbound listeners.
- **Attachments & Backups (`artifacts.py`, `file_artifacts.py`, `transfer.py`, `backup.py`, `encrypted_backup.py`):** Content-addressed image/file preservation, portable verified JSON snapshots, consistent SQLite WAL backups, and streaming AES-256-GCM encrypted archives.

## 2. Orchestration & MCP (`src/aegis/orchestration/`, `src/aegis/mcp/`)

- **Stdlib MCP Server (`mcp/server.py`):** Pure Python stdlib JSON-RPC 2.0 server over stdio supporting both newline-delimited and `Content-Length` framing. Exposes local read-only search, conversation browsing, handoff generation, route explanation, and proxy reachability checks to any MCP-compatible agent.
- **Declarative Agent Profiles (`orchestration/profiles.py`, `orchestration/runner.py`):** Validated YAML profiles (`config/agents.example.yaml`) defining local agent commands, workspaces, optional standard proxy overrides, and handoff budgets. Rejects secret-looking env keys in YAML and previews execution plans before `--apply`.
- **Managed Handoff Bundles (`orchestration/handoff.py`):** Persists provenance-backed Markdown handoffs alongside SHA-256 metadata (`meta.json`) under `<data_dir>/handoffs/<id>/` and passes `AEGIS_HANDOFF_FILE` to launched agents.

## 3. Optional Standard Proxy & Policy (`src/aegis/proxy/`, `src/aegis/routing/`, `src/aegis/diagnostics/`)

- **Vendor-Neutral External Proxy (`proxy/client.py`):** Accepts any user-supplied `http://`, `https://`, `socks5://`, or `socks5h://` endpoint (no embedded credentials). Provides non-invasive local TCP reachability checks and clean `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` environment generation.
- **Deterministic Routing Engine (`config/`, `routing/`):** Pure-Python domain grammar (`exact`, `.suffix`, `*.subdomains`), priority resolution, and `require_proxy` overlap validation—zero DNS lookups during offline evaluation.
- **Read-Only Doctor (`diagnostics/`):** Inspects local config, optional external proxy TCP reachability, and read-only host indicators; performs outbound probes only when `--online` is explicitly passed.
