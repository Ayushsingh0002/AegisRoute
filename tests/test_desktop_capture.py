import json
from pathlib import Path
import socket

import pytest

from aegis.context.desktop_sources import project_roots
from aegis.context.native import NativeSessionAdapter
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff
from aegis.context.startup import Source, StartupConfig


def transcript(root, account="account-a", session="wrapper-one", *, agent=False):
    bucket = root / account / session / ("agent/runtime" if agent else "bucket")
    projects = bucket / ".claude/projects/workspace"
    projects.mkdir(parents=True)
    path = projects / "native-session.jsonl"
    append(path, "m-one", "Desktop provenance should remain distinct")
    return path


def append(path, mid, text):
    with path.open("ab") as stream:
        stream.write(json.dumps({"type": "user", "sessionId": "native-session", "uuid": mid,
                                "cwd": "/sessions/native-session/workspace", "timestamp": "2026-10-02T12:00:00Z",
                                "message": {"content": text}}).encode() + b"\n")


def forbidden(*args, **kwargs):
    raise AssertionError("no network/DNS during Desktop capture or retrieval")


def test_realistic_wrapper_capture_incremental_offline_handoff(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    root = tmp_path / "local-agent-mode-sessions"
    path = transcript(root)
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    adapter = NativeSessionAdapter("claude-desktop", [root])
    assert adapter.discover() == [path]
    assert adapter.incremental_sync(store)["created"] == 1
    record = store.export()["records"][0]
    assert record["provider"] == "claude-desktop" and record["adapter"] == "claude-desktop"
    assert record["namespace"].startswith("local:desktop:")
    assert "account-a" not in record["namespace"]
    assert record["origin"]["runtime"] == "unknown" and record["origin"]["machine_id"] == "unknown"
    assert record["origin"]["capture_machine_name"]
    assert record["origin"]["workspace"] == "/sessions/native-session/workspace"
    append(path, "m-two", "Desktop newly appended handoff context")
    restarted = NativeSessionAdapter("claude-desktop", [root])
    assert restarted.incremental_sync(store)["messages"] == 1
    assert store.status()["messages"] == 2
    path.unlink()
    content = handoff(store, "codex", task="newly appended", provider="claude-desktop")
    assert "newly appended handoff context" in content and "capture_machine_name" in content
    assert restarted.incremental_sync(store)["processed"] == 0


def test_dynamic_discovery_different_layouts_and_account_source_namespaces(tmp_path):
    root = tmp_path / "local-agent-mode-sessions"
    transcript(root)
    adapter = NativeSessionAdapter("claude-desktop", [root])
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    adapter.incremental_sync(store)
    # An already-running adapter discovers newly created Desktop sessions.
    transcript(root, account="account-b", agent=True)
    assert len(project_roots([root])) == 2 and len(adapter.discover()) == 2
    assert adapter.incremental_sync(store)["created"] == 1
    records = store.export()["records"]
    assert records[0]["namespace"] != records[1]["namespace"]
    assert {r["conversation"]["id"] for r in records} == {"native-session"}
    # The same native ID in CLI history cannot overwrite the mirrored source.
    cli = tmp_path / "cli"
    cli.mkdir()
    path = cli / "native-session.jsonl"
    append(path, "m-one", "CLI provenance must be independent")
    assert NativeSessionAdapter("claude-code", [cli]).incremental_sync(store)["created"] == 1
    assert store.status()["conversations"] == 3


def test_indexes_credentials_tool_workspaces_and_sidechains_never_captured(tmp_path, monkeypatch):
    root = tmp_path / "local-agent-mode-sessions"
    path = transcript(root)
    bucket = path.parents[3]
    mixed = [bucket / ".claude/.credentials.json", root / "account-a/index.json",
             bucket / "session-log.jsonl", bucket / "output.jsonl",
             bucket / "arbitrary/deep/.claude/projects/workspace/hidden.jsonl"]
    for candidate in mixed:
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_text('{"access_token":"never open"}', encoding="utf-8")
    subagent = path.parent / "subagents/agent-log.jsonl"
    subagent.parent.mkdir()
    append(subagent, "side", "subagent text must not appear")
    opened = []
    original = Path.open
    def recorded(self, *args, **kwargs):
        if self in mixed or self == subagent:
            raise AssertionError("excluded mixed/auth/tool source opened")
        if self == path:
            opened.append(self)
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", recorded)
    adapter = NativeSessionAdapter("claude-desktop", [root])
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    assert adapter.incremental_sync(store)["messages"] == 1
    assert opened == [path] and not store.query("never subagent")["results"]


def test_desktop_reparse_agent_is_skipped_without_losing_valid_session(tmp_path):
    root = tmp_path / "local-agent-mode-sessions"
    path = transcript(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / "account-a/wrapper-one/agent"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Windows symlink permission unavailable")
    assert NativeSessionAdapter("claude-desktop", [root]).discover() == [path]


def test_four_supervised_sources_and_missing_roots_are_explicit(tmp_path):
    sources = [Source(provider=p, roots=[str(tmp_path / p)])
               for p in ("codex", "claude-code", "exports", "claude-desktop")]
    config = StartupConfig(interpreter=str(tmp_path / "pythonw.exe"), store=str(tmp_path / "store.sqlite3"), sources=sources)
    assert config.sources[-1].adapter().discover() == []
    with pytest.raises(ContextError):
        NativeSessionAdapter("claude", [tmp_path])
