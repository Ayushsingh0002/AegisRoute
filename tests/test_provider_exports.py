import io
import json
import os
from pathlib import Path
import socket
import threading
import time
import zipfile

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context import provider_exports as exports
from aegis.context.safety import ContextError
from aegis.context.startup import Source, make_config
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff, snapshot, verify_snapshot
from aegis.context.watch import run_capture, stop_capture, capture_status


def claude(text="Atlas retains the launch decision", date="2026-10-02T10:00:00Z"):
    return {"uuid": "c-1", "name": "Atlas", "created_at": "2026-10-01T10:00:00Z", "updated_at": date,
            "chat_messages": [{"uuid": "m-1", "sender": "human", "created_at": date,
                               "content": [{"type": "text", "text": text}],
                               "attachments": [{"file_name": "diagram.png", "url": "https://private.invalid/token"}]}]}


def chatgpt():
    def node(parent, role, text):
        return {"parent": parent, "message": {"id": text, "author": {"role": role},
                "create_time": 1790920800, "content": {"content_type": "text", "parts": [text]}, "metadata": {}}}
    return {"id": "c-gpt", "title": "Atlas branches", "create_time": 1790920800, "update_time": 1790920900,
            "current_node": "b", "mapping": {"root": {"parent": None, "message": None},
             "u": node("root", "user", "Atlas choices"), "a": node("u", "assistant", "Atlas alternative"),
             "b": node("u", "assistant", "Atlas selected")}}


def write(path, data):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("conversations.json", json.dumps(data, ensure_ascii=False))
        # Must never be opened or copied even if it contains credential-like data.
        archive.writestr("users.json", '{"access_token":"do-not-read"}')
        archive.writestr("attachments/diagram.png", b"not a real image")


def forbid(*args, **kwargs):
    raise AssertionError("no external traffic or DNS in export acquisition")


def test_claude_official_shape_to_offline_query_handoff_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    path = tmp_path / "claude-export.zip"
    write(path, [claude()])
    opened = []
    original = zipfile.ZipFile.open
    def recorded(self, member, *args, **kwargs):
        opened.append(member.filename if hasattr(member, "filename") else member)
        return original(self, member, *args, **kwargs)
    monkeypatch.setattr(zipfile.ZipFile, "open", recorded)
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    result = exports.ingest_export(path, store)
    assert opened == ["conversations.json"]
    assert result["created"] == 1 and result["checkpoint"]["attachment_references"] == 1
    assert store.query("Atlas", provider="claude")["results"]
    assert "launch decision" in handoff(store, "codex", task="Atlas", provider="claude")
    saved = json.dumps(store.export())
    assert "export-attachment:diagram.png" in saved and "private.invalid" not in saved and "do-not-read" not in saved
    path.unlink()
    assert store.query("Atlas")["results"]
    backup = tmp_path / "backup.zip"
    snapshot(store, backup)
    assert verify_snapshot(backup)[0].adapter == "provider-export"


def test_chatgpt_branches_are_separate_and_ordered(tmp_path):
    path = tmp_path / "conversations.json"
    path.write_text(json.dumps([chatgpt()]), encoding="utf-8")
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    result = exports.ingest_export(path, store, provider="chatgpt")
    assert result["checkpoint"]["alternative_branches"] == 1
    records = store.export()["records"]
    main = next(r for r in records if r["conversation"]["id"] == "c-gpt")
    alternate = next(r for r in records if r["conversation"]["id"] == "c-gpt:branch:a")
    assert [m["text"] for m in main["conversation"]["messages"]] == ["Atlas choices", "Atlas selected"]
    assert alternate["conversation"]["title"].endswith("[alternative branch]")
    assert "selected" not in json.dumps(alternate)


def test_redaction_dedup_rename_older_export_and_missing_messages(tmp_path):
    path = tmp_path / "claude-one.zip"
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    write(path, [claude("Atlas api_key=" + "x" * 20)])
    assert exports.ingest_export(path, store)["checkpoint"]["redacted_messages"] == 1
    moved = tmp_path / "claude-two.zip"
    path.rename(moved)
    repeated = exports.ingest_export(moved, store)
    assert repeated["unchanged"] == 1 and repeated["messages_committed"] == 0
    write(moved, [claude("Atlas newer decision", "2026-10-03T10:00:00Z")])
    assert exports.ingest_export(moved, store)["updated"] == 1
    write(moved, [claude("Atlas stale decision")])
    assert exports.ingest_export(moved, store)["unchanged"] == 1
    assert "newer decision" in json.dumps(store.query("Atlas"))
    assert "x" * 20 not in json.dumps(store.export())
    added = claude("Atlas subsequent question", "2026-10-04T10:00:00Z")
    added["chat_messages"][0]["uuid"] = "m-2"
    write(moved, [added])
    exports.ingest_export(moved, store)
    assert len(store.export()["records"][0]["conversation"]["messages"]) == 2
    historic = claude("Atlas previously missing history", "2026-10-01T10:00:00Z")
    historic["chat_messages"][0]["uuid"] = "historic-m"
    write(moved, [historic])
    assert exports.ingest_export(moved, store)["updated"] == 1
    saved = store.export()["records"][0]["conversation"]
    assert len(saved["messages"]) == 3 and saved["updated_at"].startswith("2026-10-04")
    assert any(m["text"] == "Atlas newer decision" for m in saved["messages"])


@pytest.mark.parametrize("data", [
    [claude(), {"uuid": "invalid", "chat_messages": {}}],
    [claude(), claude()], [claude(), chatgpt()],
    [{"name": "private-source-content"}], [],
])
def test_invalid_or_empty_export_never_partially_commits(tmp_path, data):
    path = tmp_path / "export.zip"
    write(path, data)
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    with pytest.raises(ContextError) as failure:
        exports.ingest_export(path, store)
    assert "private-source-content" not in str(failure.value)
    assert not store.status()["exists"] and not store.capture_states()


@pytest.mark.parametrize("data", [b'[{"uuid":"secret-value","uuid":"second"}]', b'[{"uuid":',
                                 b'[] trailing-secret', b'[{},]', b'{"account":"secret-value"}'])
def test_json_syntax_streaming_limits_and_safe_errors(tmp_path, data):
    path = tmp_path / "conversations.json"
    path.write_bytes(data)
    with pytest.raises(ContextError) as failure:
        exports.ingest_export(path, SQLiteStore(tmp_path / "archive.sqlite3"))
    assert "secret-value" not in str(failure.value) and "trailing-secret" not in str(failure.value)
    padded = "[" + json.dumps(claude("Atlas " + "z" * 70_000)) + "]"
    assert list(exports.objects(io.StringIO(padded)))[0]["uuid"] == "c-1"


@pytest.mark.parametrize("extra", ["../escape", "C:/escape", "conversations.json"])
def test_unsafe_or_duplicate_zip_entries_refused(tmp_path, extra):
    path = tmp_path / "export.zip"
    write(path, [claude()])
    with zipfile.ZipFile(path, "a") as archive:
        if extra == "conversations.json":
            with pytest.warns(UserWarning):
                archive.writestr(extra, "[]")
        else:
            archive.writestr(extra, "do-not-extract")
    with pytest.raises(ContextError):
        exports.ingest_export(path, SQLiteStore(tmp_path / "archive.sqlite3"))
    assert not (tmp_path / "escape").exists()


def test_users_only_archive_not_success_and_broken_branch(tmp_path):
    path = tmp_path / "export.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("users.json", '{"access_token":"never-read"}')
    with pytest.raises(ContextError, match="no conversations"):
        exports.ingest_export(path, SQLiteStore(tmp_path / "archive.sqlite3"))
    data = chatgpt()
    data["mapping"]["u"]["parent"] = "b"
    write(path, [data])
    with pytest.raises(ContextError, match="cyclic"):
        exports.ingest_export(path, SQLiteStore(tmp_path / "archive.sqlite3"))


def test_watcher_final_download_stabilization_restart_and_fairness(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    directory = tmp_path / "downloads"
    directory.mkdir()
    path = directory / "claude-export.zip.crdownload"
    write(path, [claude()])
    adapter = exports.ExportDirectoryAdapter([directory])
    assert not adapter.discover()
    finished = path.with_suffix("")
    path.rename(finished)
    assert adapter.incremental_sync(store)["pending_files"] == 1
    assert not store.status()["exists"]
    assert adapter.incremental_sync(store)["created"] == 1
    assert exports.ExportDirectoryAdapter([directory]).incremental_sync(store)["pending_files"] == 0
    for i in range(3):
        data = claude("Atlas additional " + str(i))
        data["uuid"] = "c-" + str(i + 2)
        write(directory / ("claude-next" + str(i) + ".zip"), [data])
    adapter.incremental_sync(store, max_files=1)
    for _ in range(3):
        assert adapter.incremental_sync(store, max_files=1)["created"] == 1
    assert store.status()["conversations"] == 4


def test_automatic_worker_download_query_handoff_without_network(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    errors = []
    def worker():
        try:
            run_capture(exports.ExportDirectoryAdapter([tmp_path]), store, interval=0.1, duration=5)
        except Exception as failure:
            errors.append(failure)
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        write(tmp_path / "claude-live.zip", [claude()])
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline and not store.query("Atlas")["results"]:
            time.sleep(0.05)
        assert "launch decision" in handoff(store, "chatgpt", task="Atlas", provider="claude")
        assert not errors
    finally:
        stop_capture(store, "exports")
        thread.join(6)
    assert not thread.is_alive() and capture_status(store.path, "exports")["state"] == "stopped"


def test_cli_and_supervisor_scope(tmp_path):
    path = tmp_path / "claude-export.zip"
    write(path, [claude()])
    store = tmp_path / "archive.sqlite3"
    runner = CliRunner()
    output = runner.invoke(app, ["context", "exports", "ingest", str(path), "--store", str(store), "--json"])
    assert output.exit_code == 0 and json.loads(output.output)["provider"] == "claude"
    output = runner.invoke(app, ["context", "exports", "ingest", str(path), "--provider", "chatgpt", "--store", str(store), "--json"])
    assert output.exit_code == 2 and "Atlas" not in output.output
    config = make_config(["codex", "claude-code", "exports"], store)
    assert len(config.sources) == 3
    assert isinstance(Source(provider="exports", roots=[str(tmp_path)]).adapter(), exports.ExportDirectoryAdapter)


def test_bad_export_cooldown_does_not_starve_valid_download(tmp_path):
    with zipfile.ZipFile(tmp_path / "claude-a.zip", "w") as archive:
        archive.writestr("users.json", "do-not-read")
    write(tmp_path / "claude-b.zip", [claude()])
    adapter = exports.ExportDirectoryAdapter([tmp_path])
    store = SQLiteStore(tmp_path / "archive.sqlite3")
    adapter.incremental_sync(store, max_files=1)
    failed = adapter.incremental_sync(store, max_files=1)
    assert failed["errors"] == 1 and "no conversations" in failed["source_errors"][0]["reason"]
    recovered = adapter.incremental_sync(store, max_files=1)
    assert recovered["created"] == 1 and recovered["source_errors"]


def test_rejected_download_persists_without_success_and_retries_after_change(tmp_path, monkeypatch):
    path = tmp_path / "claude-incomplete.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("users.json", "do-not-read")
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    adapter = exports.ExportDirectoryAdapter([tmp_path])
    adapter.incremental_sync(store)
    failed = adapter.incremental_sync(store)
    assert failed["errors"] == 1 and failed["rejected_files"] == 1 and failed["pending_files"] == 0
    states = store.capture_states()
    assert len(states) == 1 and next(iter(states)).startswith("provider-export-rejected:")
    assert "completed_at" not in next(iter(states.values()))
    assert store.status()["conversations"] == 0
    original = exports.ingest_export
    calls = []
    def observed(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(exports, "ingest_export", observed)
    restarted = exports.ExportDirectoryAdapter([tmp_path])
    for _ in range(3):
        unchanged = restarted.incremental_sync(store)
        assert unchanged["errors"] == 0 and unchanged["rejected_files"] == 1
        assert unchanged["pending_files"] == 0 and unchanged["source_errors"]
    assert not calls
    write(path, [claude("Atlas recovered from completed download")])
    assert restarted.incremental_sync(store)["pending_files"] == 1
    received = restarted.incremental_sync(store)
    assert received["created"] == 1 and received["messages"] == 1 and not received["rejected_files"]
    assert store.query("recovered")["results"] and len(calls) == 1
    assert not any(key.startswith("provider-export-rejected:") for key in store.capture_states())


def test_rejected_download_parser_upgrade_and_replaced_file_are_rechecked(tmp_path, monkeypatch):
    path = tmp_path / "claude-malformed.zip"
    path.write_bytes(b"not-a-zip")
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    adapter = exports.ExportDirectoryAdapter([tmp_path])
    adapter.incremental_sync(store)
    assert adapter.incremental_sync(store)["rejected_files"] == 1
    monkeypatch.setattr(exports, "PARSER_REVISION", exports.PARSER_REVISION + 1)
    upgraded = exports.ExportDirectoryAdapter([tmp_path])
    assert upgraded.incremental_sync(store)["pending_files"] == 1
    assert upgraded.incremental_sync(store)["errors"] == 1
    original = path.stat()
    replacement = tmp_path / "replacement"
    replacement.write_bytes(path.read_bytes())
    os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
    os.replace(replacement, path)
    assert upgraded.incremental_sync(store)["pending_files"] == 1
    assert upgraded.incremental_sync(store)["errors"] == 1


def test_transient_export_and_commit_errors_are_not_persistent_rejections(tmp_path, monkeypatch):
    path = tmp_path / "claude-valid.zip"
    write(path, [claude()])
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    original = exports.ingest_export
    clock = [0]
    monkeypatch.setattr(exports.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(exports, "ingest_export", lambda *args, **kwargs: (_ for _ in ()).throw(PermissionError("private detail")))
    adapter = exports.ExportDirectoryAdapter([tmp_path])
    adapter.incremental_sync(store)
    failed = adapter.incremental_sync(store)
    assert failed["errors"] == 1 and failed["pending_files"] == 1 and not failed["rejected_files"]
    assert not store.capture_states() and "private detail" not in json.dumps(failed)
    monkeypatch.setattr(exports, "ingest_export", original)
    clock[0] = 61
    assert adapter.incremental_sync(store)["created"] == 1
    # A failed store commit is retryable even after the input has validated.
    fresh = SQLiteStore(tmp_path / "fresh.sqlite3")
    monkeypatch.setattr(fresh, "export_commit", lambda *args, **kwargs: (_ for _ in ()).throw(ContextError("Store temporarily unavailable")))
    with pytest.raises(ContextError) as failure:
        exports.ingest_export(path, fresh)
    assert not isinstance(failure.value, exports.ExportRejected)


def test_rejected_update_retains_success_checkpoint_and_changed_download_retries(tmp_path, monkeypatch):
    path = tmp_path / "claude-history.zip"
    write(path, [claude()])
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    exports.ingest_export(path, store)
    previous = store.capture_states().copy()
    path.write_bytes(b"broken-new-download")
    adapter = exports.ExportDirectoryAdapter([tmp_path])
    adapter.incremental_sync(store)
    assert adapter.incremental_sync(store)["rejected_files"] == 1
    assert all(store.capture_states()[key] == value for key, value in previous.items())
    assert store.query("Atlas")["results"]
    write(path, [claude()])
    monkeypatch.setattr(exports, "ingest_export", lambda *args, **kwargs: (_ for _ in ()).throw(exports.ExportChanged("Export changed while reading; checkpoint not advanced")))
    adapter.incremental_sync(store)
    result = adapter.incremental_sync(store)
    assert result["pending_files"] == 1 and not result["rejected_files"]
    assert store.query("Atlas")["results"]


@pytest.mark.skipif(os.name != "nt", reason="Windows atomic replacement sharing")
def test_startup_metadata_transient_read_is_retried_without_restart(tmp_path, monkeypatch):
    from aegis.context.startup import read_json
    path = tmp_path / "status.json"
    path.write_text('{"state":"running"}', encoding="utf-8")
    original = Path.open
    calls = []
    def replaced(self, *args, **kwargs):
        if self == path:
            calls.append(1)
            if len(calls) == 1:
                raise PermissionError(13, "private source detail")
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", replaced)
    assert read_json(path)["state"] == "running" and len(calls) == 2
