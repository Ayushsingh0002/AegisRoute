from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import threading
import time

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context.native import NativeSessionAdapter, PASS_BYTES, MAX_LINE
from aegis.context.store import SQLiteStore
from aegis.context.watch import capture_status, control_paths, run_capture, start_capture, stop_capture


def append(path, record):
    with path.open("ab") as stream:
        stream.write(json.dumps(record, ensure_ascii=False).encode("utf-8") + b"\n")


def codex_message(identity, text, role="user"):
    return {"timestamp": "2026-10-01T15:30:00Z", "type": "event_msg", "payload": {
        "type": "item_completed", "item": {"type": "UserMessage" if role == "user" else "AgentMessage",
                                            "id": identity, "content": [{"type": "text", "text": text}]}}}


@pytest.fixture
def native_source(tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    path = root / "rollout-test.jsonl"
    append(path, {"type": "session_meta", "payload": {"id": "real-session-id", "originator": "Codex Desktop",
                                                        "timestamp": "2026-10-01T15:00:00Z", "cwd": str(tmp_path / "ProjectX")}})
    return path, NativeSessionAdapter("codex", [root]), SQLiteStore(tmp_path / "store.sqlite3")


def test_capture_incremental_restart_without_exports(native_source, monkeypatch):
    path, adapter, store = native_source
    def forbidden(*args, **kwargs):
        raise AssertionError("capture must not create network traffic")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    append(path, codex_message("user-1", "Browser isolation project X"))
    result = adapter.incremental_sync(store)
    assert result["created"] == 1 and result["messages"] == 1
    cursor = next(iter(store.capture_states().values()))["offset"]
    append(path, codex_message("assistant-1", "Use dedicated loopback proxy preflight.", "assistant"))
    # New instance after a crash/restart consumes only the appended record.
    restarted = NativeSessionAdapter("codex", adapter.roots)
    assert restarted.incremental_sync(store)["messages"] == 1
    assert next(iter(store.capture_states().values()))["offset"] > cursor
    assert store.status()["messages"] == 2
    assert restarted.incremental_sync(store)["processed"] == 0
    path.unlink()
    assert store.query("loopback")["results"][0]["provider"] == "codex"


def test_partial_json_and_upsert_and_exclude_tools(native_source):
    path, adapter, store = native_source
    append(path, codex_message("m1", "Original browser decision"))
    adapter.incremental_sync(store)
    line = json.dumps(codex_message("m1", "Updated browser decision")).encode() + b"\n"
    with path.open("ab") as stream:
        stream.write(line[:30])
    assert adapter.incremental_sync(store)["messages"] == 0
    with path.open("ab") as stream:
        stream.write(line[30:])
    append(path, {"type": "response_item", "payload": {"type": "function_call_output", "output": "password=hidden-secret"}})
    append(path, {"type": "response_item", "payload": {"type": "reasoning", "summary": "private reasoning"}})
    append(path, {"type": "response_item", "payload": {"type": "message", "id": "duplicate-injected",
                                                        "role": "user", "content": [{"type": "input_text", "text": "injected environment"}]}})
    assert adapter.incremental_sync(store)["messages"] == 1
    assert store.status()["messages"] == 1
    assert "Updated" in store.query("decision")["results"][0]["text"]
    assert not store.query("hidden environment reasoning")["results"]


def test_recognized_secrets_redacted_without_losing_conversation(native_source):
    path, adapter, store = native_source
    secret = "sk-" + "x" * 30
    append(path, codex_message("m1", 'Browser plan\nAPI key="' + secret + '"\nAuthorization: Bearer secretsecret'))
    result = adapter.incremental_sync(store)
    assert result["redacted_messages"] == 1
    data = json.dumps(store.export())
    assert secret not in data and "secretsecret" not in data and "Browser plan" in data
    assert "[REDACTED_AUTH]" in data


def test_huge_tool_line_streamed_and_later_messages_captured(native_source):
    path, adapter, store = native_source
    with path.open("ab") as stream:
        stream.write(b'{"type":"tool","output":"' + b"x" * (PASS_BYTES + MAX_LINE) + b'"}\n')
    append(path, codex_message("m1", "Browser message after large tool output"))
    first = adapter.incremental_sync(store)
    assert first["oversize_records"] == 1 and first["pending_files"] == 1
    selected = 0
    for _ in range(4):
        result = adapter.incremental_sync(store)
        assert result["oversize_records"] == 0
        selected += result["messages"]
        if not result["pending_files"]:
            break
    assert selected == 1 and result["pending_files"] == 0
    assert store.query("large tool")["results"]


def test_truncation_retains_prior_memory(native_source):
    path, adapter, store = native_source
    append(path, codex_message("old", "Old browser decision"))
    adapter.incremental_sync(store)
    path.write_bytes(b"")
    append(path, {"type": "session_meta", "payload": {"id": "real-session-id", "originator": "Codex Desktop"}})
    append(path, codex_message("new", "New browser decision"))
    assert adapter.incremental_sync(store)["rewritten_sources"] == 1
    assert store.status()["messages"] == 2


def test_cli_legacy_rollout(native_source):
    path, _, store = native_source
    path.write_bytes(b"")
    append(path, {"type": "session_meta", "payload": {"id": "cli-session", "originator": "codex_cli_rs"}})
    append(path, {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "u1",
                                                        "content": [{"type": "input_text", "text": "Actual CLI browser prompt"}]}})
    append(path, {"type": "response_item", "payload": {"type": "message", "role": "assistant", "id": "a1",
                                                        "content": [{"type": "output_text", "text": "Actual CLI answer"}]}})
    result = CliRunner().invoke(app, ["context", "sync", "codex", "--root", str(path.parent), "--store", str(store.path), "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["messages"] == 2


@pytest.mark.parametrize("transport", ["desktop_item", "desktop_legacy", "cli"])
@pytest.mark.parametrize("field,value", [("channel", "analysis"), ("phase", "analysis"),
                                         ("channel", "unknown_private_channel")])
def test_explicit_nonvisible_codex_message_not_archived_but_cursor_advances(native_source, transport, field, value):
    path, adapter, store = native_source
    if transport == "cli":
        path.write_bytes(b"")
        append(path, {"type": "session_meta", "payload": {"id": "cli-session", "originator": "codex_cli_rs"}})
        private = {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                   "id": "private", "content": [{"type": "output_text", "text": "privatechannelmarker"}], field: value}}
        visible = {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                   "id": "visible", "content": [{"type": "output_text", "text": "Visible boundary decision"}],
                   "channel": "final", "phase": "final_answer"}}
    elif transport == "desktop_legacy":
        private = {"type": "event_msg", "payload": {"type": "agent_message", "id": "private",
                   "message": "privatechannelmarker", field: value}}
        visible = {"type": "event_msg", "payload": {"type": "agent_message", "id": "visible",
                   "message": "Visible boundary decision", "channel": "commentary", "phase": "commentary"}}
    else:
        private = codex_message("private", "privatechannelmarker", "assistant")
        private["payload"]["item"][field] = value
        visible = codex_message("visible", "Visible boundary decision", "assistant")
        visible["payload"]["item"]["channel"] = "final"
    append(path, private)
    append(path, visible)
    assert adapter.incremental_sync(store)["messages"] == 1
    assert next(iter(store.capture_states().values()))["offset"] == path.stat().st_size
    assert "privatechannelmarker" not in json.dumps(store.export())
    assert not store.query("privatechannelmarker")["results"]
    assert store.query("boundary decision")["results"]
    restarted = NativeSessionAdapter("codex", adapter.roots)
    assert restarted.incremental_sync(store)["processed"] == 0
    assert store.status()["messages"] == 1


@pytest.mark.parametrize("location", ["record", "payload"])
def test_outer_private_channel_also_excludes_completed_desktop_message(native_source, location):
    path, adapter, store = native_source
    private = codex_message("private", "privatechannelmarker", "assistant")
    (private if location == "record" else private["payload"])["channel"] = "analysis"
    append(path, private)
    append(path, codex_message("visible", "Visible browser decision"))
    assert adapter.incremental_sync(store)["messages"] == 1
    assert "privatechannelmarker" not in json.dumps(store.export())


def test_claude_native_text_and_uuid_no_tools(tmp_path):
    root = tmp_path / "projects"
    root.mkdir()
    path = root / "session.jsonl"
    for identity, role, content in [("u1", "user", "Real Claude Code conversation"),
                                    ("a1", "assistant", [{"type": "text", "text": "Use browser proxy"},
                                                         {"type": "thinking", "thinking": "excluded"},
                                                         {"type": "tool_use", "input": {"password": "excluded"}}]),
                                    ("t1", "user", [{"type": "tool_result", "content": "password=excluded"}])]:
        append(path, {"type": role, "sessionId": "claude-session", "uuid": identity, "cwd": str(tmp_path / "X"),
                      "timestamp": "2026-10-01T15:00:00Z", "message": {"role": role, "content": content}})
    store = SQLiteStore(tmp_path / "store.sqlite3")
    result = NativeSessionAdapter("claude-code", [root]).incremental_sync(store)
    assert result["messages"] == 2
    assert "excluded" not in json.dumps(store.export())
    assert store.query("browser")["results"][0]["source"] == "claude-code-session:claude-session"


def test_foreground_watcher_saves_appends_and_instance_stop(native_source):
    path, adapter, store = native_source
    errors = []
    def run():
        try:
            run_capture(adapter, store, interval=0.1, instance="test-instance", duration=10)
        except Exception as error:
            errors.append(error)
    thread = threading.Thread(target=run)
    thread.start()
    deadline = time.monotonic() + 5
    while capture_status(store.path, "codex")["state"] == "not_started" and time.monotonic() < deadline:
        time.sleep(0.02)
    append(path, codex_message("live-message", "New actual-shape browser message while watcher runs"))
    while not store.query("watcher")["results"] and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        assert store.query("watcher")["results"], (capture_status(store.path, "codex"), errors)
    finally:
        stop_capture(store, "codex")
        thread.join(timeout=5)
    assert not thread.is_alive() and not errors
    assert capture_status(store.path, "codex")["state"] == "stopped"


def test_project_scope_and_missing_source(native_source, tmp_path):
    path, _, store = native_source
    append(path, codex_message("m1", "Private other project"))
    result = NativeSessionAdapter("codex", [path.parent], project=tmp_path / "Other").incremental_sync(store)
    assert result["created"] == 0
    assert store.status()["conversations"] == 0
    result = CliRunner().invoke(app, ["context", "sync", "codex", "--root", str(tmp_path / "missing"),
                                      "--store", str(store.path), "--json"])
    assert result.exit_code == 1 and json.loads(result.output)["discovered"] == 0


def test_failed_transaction_does_not_advance_cursor(native_source, monkeypatch):
    from aegis.context.safety import ContextError
    path, adapter, store = native_source
    append(path, codex_message("m1", "Important durable browser decision"))
    original = store._ingest
    def failed(db, records):
        original(db, records)
        raise ContextError("Simulated failed write")
    monkeypatch.setattr(store, "_ingest", failed)
    assert adapter.incremental_sync(store)["errors"] == 1
    assert store.capture_states() == {}
    assert store.status()["messages"] == 0
    monkeypatch.setattr(store, "_ingest", original)
    # Restart clears volatile failure backoff; durable cursor still hasn't moved.
    adapter = NativeSessionAdapter("codex", adapter.roots)
    assert adapter.incremental_sync(store)["created"] == 1
    assert store.query("durable")["results"]


def test_background_capture_and_duplicate_start_and_stop(native_source,retained_capture_launchers):
    from aegis.context.safety import ContextError
    path, adapter, store = native_source
    status = start_capture(adapter, store, interval=0.1)
    try:
        assert status["state"] in {"starting", "running"}
        with pytest.raises(ContextError, match="already running"):
            start_capture(adapter, store, interval=0.1)
        append(path, codex_message("new", "Provider conversation created after capture start"))
        deadline = time.monotonic() + 5
        while not store.query("created")["results"] and time.monotonic() < deadline:
            time.sleep(0.05)
        assert store.query("created")["results"]
    finally:
        stop_capture(store, "codex")
        deadline = time.monotonic() + 5
        while capture_status(store.path, "codex")["state"] != "stopped" and time.monotonic() < deadline:
            time.sleep(0.05)
    assert capture_status(store.path, "codex")["state"] == "stopped"


def test_same_size_rewrite_reindexes_changed_message(native_source):
    path, adapter, store = native_source
    append(path, codex_message("m1", "Old browser wording"))
    adapter.incremental_sync(store)
    data = path.read_bytes().replace(b"Old browser wording", b"New browser wording")
    # Move timestamp explicitly: filesystem timestamp precision should not decide this test.
    path.write_bytes(data)
    import os
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    result = adapter.incremental_sync(store)
    assert result["rewritten_sources"] == 1
    assert store.status()["messages"] == 1
    assert "New" in store.query("wording")["results"][0]["text"]


def test_real_cli_pipe_preserves_unicode(native_source):
    import subprocess,sys,os
    path, adapter, store = native_source
    append(path, codex_message("unicode", "Storage → café über memory → handoff ✓"))
    adapter.incremental_sync(store)
    import shutil
    name = "aegis.exe" if os.name == "nt" else "aegis"
    exe = Path(sys.executable).with_name(name)
    if not exe.is_file():
        alt = Path(sys.executable).parent / "Scripts" / name
        exe = alt if alt.is_file() else Path(shutil.which(name) or exe)
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
    result = subprocess.run([str(exe), "context", "query", "Storage", "--store", str(store.path), "--json"],
                            capture_output=True, env=env, timeout=10)
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    data = json.loads(result.stdout.decode("utf-8"))
    assert data["results"][0]["text"] == "Storage → café über memory → handoff ✓"


def test_transient_permission_error_retries_without_false_error(native_source, monkeypatch):
    path, adapter, store = native_source
    append(path, codex_message("m1", "Transient lock recovery message"))
    original_open = Path.open
    calls = {"n": 0}

    def flaky_open(self, *args, **kwargs):
        if self == path and args and args[0] == "rb" and calls["n"] == 0:
            calls["n"] += 1
            raise PermissionError(13, "sharing violation")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", flaky_open)
    result = adapter.incremental_sync(store)
    assert result["errors"] == 0 and result["created"] == 1 and calls["n"] == 1
