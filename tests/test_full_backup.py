import json
from pathlib import Path
import socket
import sqlite3
import threading
import time
import zipfile
from types import SimpleNamespace
from contextlib import contextmanager

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context import backup
from aegis.context.models import NormalizedConversation, Conversation, Message
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff
from aegis.context.native import NativeSessionAdapter
from aegis.context import startup


def record(text="Retained context before source loss", mid="m1"):
    return NormalizedConversation(adapter="codex", namespace="fixture", provider="codex", source_ref="native-session:fixture",
        conversation=Conversation(id="session", title="Continuity", messages=[Message(id=mid, role="user", text=text)]))


def populated(tmp_path):
    store = SQLiteStore(tmp_path / "store.sqlite3", journal=True)
    store.capture_commit("native-source", {"offset": 120, "native_id": "session"}, record())
    with store.connection(write=True) as db:
        db.execute("CREATE TABLE browser_versions (conversation_id TEXT, message_id TEXT, digest TEXT, data TEXT, observed_at TEXT)")
        db.execute("INSERT INTO browser_versions VALUES ('history','message','hash','old displayed version','2026-10-02')")
        db.execute("CREATE TABLE browser_deliveries (source TEXT, delivery_id TEXT, digest TEXT)")
        db.execute("INSERT INTO browser_deliveries VALUES ('browser','delivery','digest')")
    return store


def test_full_backup_keeps_revisions_cursors_journal_and_offline_recovery(tmp_path, monkeypatch):
    store = populated(tmp_path)
    def no_network(*args, **kwargs):
        raise AssertionError("full backups/recovery must remain local")
    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    result = backup.make_backup(store.path, tmp_path / "backups")
    assert result["manifest"]["database"]["counts"]["browser_versions"] == 1
    assert result["manifest"]["database"]["counts"]["relay_events"] >= 1
    restored = tmp_path / "restored.sqlite3"
    backup.restore_backup(Path(result["output"]), restored)
    memory = SQLiteStore(restored)
    assert memory.capture_states()["native-source"]["offset"] == 120
    with memory.connection() as db:
        assert db.execute("SELECT data FROM browser_versions").fetchone()[0] == "old displayed version"
        assert db.execute("SELECT delivery_id FROM browser_deliveries").fetchone()[0] == "delivery"
    store.path.unlink()  # Only this test's own source, simulate archive loss.
    assert memory.query("Retained context")["results"]
    assert "source loss" in handoff(memory, "claude", task="Retained context")


def test_active_wal_writer_does_not_block_backup_or_leak_uncommitted_data(tmp_path):
    store = populated(tmp_path)
    locked, release = threading.Event(), threading.Event()
    errors = []
    def writer():
        try:
            with store.connection(write=True) as db:
                store._merge_capture(db, record("Uncommitted later context", "m2"))
                locked.set()
                assert release.wait(10)
        except Exception as error:
            errors.append(error)
    thread = threading.Thread(target=writer)
    thread.start()
    assert locked.wait(3)
    try:
        result = backup.make_backup(store.path, tmp_path / "backups", timeout=8)
        target = tmp_path / "restored.sqlite3"
        backup.restore_backup(Path(result["output"]), target)
        assert not SQLiteStore(target).query("Uncommitted")["results"]
        assert thread.is_alive()  # Copy finished while source's write transaction stayed open.
    finally:
        release.set()
        thread.join(3)
    assert not errors
    assert store.query("Uncommitted")["results"]


def test_committed_capture_during_backup_keeps_one_snapshot_and_live_progress(tmp_path, monkeypatch):
    store = populated(tmp_path)
    first = backup.make_backup(store.path, tmp_path / "backups", keep=2)
    first_bytes = Path(first["output"]).read_bytes()
    begin, committed = threading.Event(), threading.Event()
    errors = []
    def writer():
        try:
            assert begin.wait(10)
            store.capture_commit("native-source", {"offset": 160, "native_id": "session"},
                                 record("Committed concurrent capture", "m2"))
        except BaseException as error:
            errors.append(error)
        finally:
            committed.set()
    thread = threading.Thread(target=writer)
    real_inventory = backup.inventory
    observed = []
    def inventory_with_commit(db):
        counts = real_inventory(db)
        path = db.execute("PRAGMA database_list").fetchone()[2]
        if Path(path) == store.path:
            assert not observed
            observed.append(counts)
            begin.set()
            assert committed.wait(10) and not errors
        return counts
    monkeypatch.setattr(backup, "inventory", inventory_with_commit)
    thread.start()
    try:
        result = backup.make_backup(store.path, tmp_path / "backups", keep=2)
    finally:
        begin.set()
        thread.join(10)
    assert not thread.is_alive() and not errors
    assert result["manifest"]["database"]["counts"] == observed[0]
    restored = tmp_path / "restored-concurrent.sqlite3"
    backup.restore_backup(Path(result["output"]), restored)
    memory = SQLiteStore(restored)
    assert memory.capture_states()["native-source"]["offset"] == 120
    assert memory.query("Retained context")["results"]
    assert not memory.query("Committed concurrent")["results"]
    assert store.capture_states()["native-source"]["offset"] == 160
    assert store.query("Committed concurrent")["results"]
    assert Path(first["output"]).read_bytes() == first_bytes


def test_failure_and_retention_preserve_prior_good_foreign_and_modified_archives(tmp_path, monkeypatch):
    store = populated(tmp_path)
    directory = tmp_path / "backups"
    first = backup.make_backup(store.path, directory, keep=2)
    real_digest = backup.digest
    monkeypatch.setattr(backup, "digest", lambda *a, **k: (_ for _ in ()).throw(ContextError("test cancellation")))
    with pytest.raises(ContextError):
        backup.make_backup(store.path, directory, keep=2)
    assert list(directory.glob("*.zip")) == [Path(first["output"])]
    monkeypatch.setattr(backup, "digest", real_digest)
    unknown = directory / "my-personal-backup.zip"
    unknown.write_bytes(b"private foreign bytes")
    modified = directory / (Path(first["output"]).name[:-4] + "-modified.zip")
    modified.write_bytes(b"private corrupted archive")
    backup.make_backup(store.path, directory, keep=2)
    third = backup.make_backup(store.path, directory, keep=2)
    assert not Path(first["output"]).exists() and third["pruned_owned_archives"] == 1
    assert modified.read_bytes() == b"private corrupted archive" and unknown.exists()
    assert third["unrecognized_archives_untouched"] == 1


@pytest.mark.parametrize('interrupt', ['deadline', 'cancelled'])
def test_retention_interruption_is_not_archive_corruption(tmp_path, monkeypatch, interrupt):
    store = populated(tmp_path)
    directory = tmp_path/'backups'
    first = backup.make_backup(store.path, directory)
    previous = Path(first['output']).read_bytes()
    clock, cancel = [0.0], threading.Event()
    monkeypatch.setattr(backup, 'time', SimpleNamespace(monotonic=lambda:clock[0]))
    real_zip = zipfile.ZipFile
    def opening(file, *args, **kwargs):
        # Interrupt only after the new ZIP has been verified and published.
        if isinstance(file, (str, Path)) and Path(file).parent == directory:
            if interrupt == 'deadline':clock[0] = 61
            else:cancel.set()
        return real_zip(file, *args, **kwargs)
    monkeypatch.setattr(backup.zipfile, 'ZipFile', opening)
    result = backup.make_backup(store.path, directory, keep=1, cancel=cancel)
    assert result['unrecognized_archives_untouched'] == 0
    assert result['pruned_owned_archives'] == 0
    assert result['retention']['state'] == 'incomplete'
    assert result['retention']['reason'] == interrupt
    assert Path(first['output']).read_bytes() == previous
    restored = tmp_path/'restored-after-retention.sqlite3'
    backup.restore_backup(Path(result['output']), restored)
    assert SQLiteStore(restored).capture_states()['native-source']['offset'] == 120


def test_retention_deadline_after_scan_prevents_pruning(tmp_path, monkeypatch):
    store = populated(tmp_path)
    directory = tmp_path/'backups'
    prior = [backup.make_backup(store.path, directory, keep=2) for _ in range(2)]
    originals = {p['output']:Path(p['output']).read_bytes() for p in prior}
    clock, closed = [0.0], []
    monkeypatch.setattr(backup, 'time', SimpleNamespace(monotonic=lambda:clock[0]))
    real_zip = zipfile.ZipFile
    @contextmanager
    def retained(file, *args, **kwargs):
        with real_zip(file, *args, **kwargs) as archive:
            yield archive
        closed.append(file)
        if len(closed) == 3:clock[0] = 61
    def opening(file, *args, **kwargs):
        return retained(file, *args, **kwargs) if isinstance(file, (str, Path)) and Path(file).parent == directory else real_zip(file, *args, **kwargs)
    monkeypatch.setattr(backup.zipfile, 'ZipFile', opening)
    result = backup.make_backup(store.path, directory, keep=1)
    assert result['retention'] == {'state':'incomplete','reason':'deadline'}
    assert result['pruned_owned_archives'] == result['unrecognized_archives_untouched'] == 0
    assert result['retained'] == 3 and Path(result['output']).is_file()
    assert all(Path(name).read_bytes() == raw for name, raw in originals.items())


@pytest.mark.parametrize("manifest", [[], {"format": "private-secret-value"}, {"database": []}])
def test_malformed_restore_is_safe_without_partial_destination(tmp_path, manifest):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        archive.writestr("context.sqlite3", b"invalid database")
    target = tmp_path / "restore.sqlite3"
    result = CliRunner().invoke(app, ["context", "backup", "--restore", str(path), "--output", str(target), "--json"])
    assert result.exit_code == 2 and set(json.loads(result.output)) == {"error"}
    assert "private-secret-value" not in result.output and not target.exists()


def test_restore_refuses_live_destination_and_reparse_paths(tmp_path):
    store = populated(tmp_path)
    result = backup.make_backup(store.path, tmp_path / "backups")
    with pytest.raises(ContextError):
        backup.restore_backup(Path(result["output"]), store.path)
    link = tmp_path / "linked"
    try:
        link.symlink_to(tmp_path / "backups", target_is_directory=True)
    except OSError:
        pytest.skip("symlink privilege unavailable")
    with pytest.raises(ContextError):
        backup.make_backup(store.path, link)


def test_manager_nonblocking_and_warning_retry_preserves_capture(tmp_path, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    def operation(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        raise OSError("private failure must not appear")
    monkeypatch.setattr(backup, "make_backup", operation)
    manager = backup.BackupManager(tmp_path / "store", tmp_path / "backups", every=60)
    begin = time.monotonic()
    manager.tick()
    assert time.monotonic() - begin < .5 and entered.wait(1)
    assert manager.tick()["state"] == "running"
    release.set()
    manager.thread.join(2)
    assert manager.tick()["state"] == "warning" and "private failure" not in json.dumps(manager.status)
    manager.close()


def test_manager_retention_warning_keeps_created_backup_and_normal_schedule(tmp_path, monkeypatch):
    calls = []
    def operation(*args, **kwargs):
        calls.append(1)
        assert kwargs['timeout'] == 300
        return {'manifest':{'created_at':'2026-10-31T06:40:00+00:00'},
                'output':str(tmp_path/'own.zip'), 'bytes':123, 'retained':0,
                'unrecognized_archives_untouched':0,
                'retention':{'state':'incomplete','reason':'deadline'}}
    monkeypatch.setattr(backup, 'make_backup', operation)
    manager = backup.BackupManager(tmp_path/'store', tmp_path/'backups', every=60)
    try:
        manager.tick();manager.thread.join(2)
        status = manager.tick()
        assert status['state'] == 'warning' and status['last_success'] == '2026-10-31T06:40:00+00:00'
        assert status['retention'] == {'state':'incomplete','reason':'deadline'}
        assert status['detail'] == 'Backup created; retention incomplete; remaining copies retained'
        assert calls == [1] and manager.next_due > time.monotonic()
    finally:
        manager.close()


def test_enabled_supervisor_creates_full_backup_alongside_real_capture_process(tmp_path, retained_capture_launchers):
    root = tmp_path / "sessions"
    root.mkdir()
    source = root / "rollout-backup.jsonl"
    events = [{"type": "session_meta", "payload": {"id": "automatic-backup-session", "cwd": str(tmp_path), "originator": "Codex Desktop"}},
              {"type": "event_msg", "payload": {"type": "item_completed", "item": {
                  "type": "UserMessage", "id": "m1", "content": [{"type": "text", "text": "Automatic memory backup"}]}}}]
    source.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    assert NativeSessionAdapter("codex", [root]).incremental_sync(store)["messages"] == 1
    config = startup.make_config(["codex"], store.path, interval=.1)
    config.sources[0].roots = [str(root)]
    config.backup = startup.BackupSettings(enabled=True, directory=str(tmp_path / "full-backups"), every_seconds=60)
    settings = tmp_path / "startup.json"
    startup.atomic_json(settings, config.model_dump())
    startup.run_supervisor(settings, duration=.8, interval=.05)
    status = startup.supervisor_status(settings)
    assert status["backup"]["state"] == "ok" and status["children"]["codex"]["owned"]
    restored = tmp_path / "recovered.sqlite3"
    backup.restore_backup(Path(status["backup"]["output"]), restored)
    assert SQLiteStore(restored).query("Automatic memory")["results"]


def test_restored_hash_and_unknown_database_tables_are_rejected(tmp_path):
    store = populated(tmp_path)
    with store.connection(write=True) as db:
        db.execute("CREATE TABLE unrelated_auth_store (value TEXT)")
    with pytest.raises(ContextError, match="table inventory"):
        backup.make_backup(store.path, tmp_path / "backups")
    assert not list((tmp_path / "backups").glob("*.zip"))
    with store.connection(write=True) as db:
        db.execute("DROP TABLE unrelated_auth_store")
    result = backup.make_backup(store.path, tmp_path / "backups")
    bad = tmp_path / "tampered.zip"
    with zipfile.ZipFile(result["output"]) as original, zipfile.ZipFile(bad, "w") as altered:
        altered.writestr("manifest.json", original.read("manifest.json"))
        image = bytearray(original.read("context.sqlite3"))
        image[-1] ^= 1
        altered.writestr("context.sqlite3", image)
    with pytest.raises(ContextError, match="hash mismatch"):
        backup.restore_backup(bad, tmp_path / "refused.sqlite3")
    assert not (tmp_path / "refused.sqlite3").exists()


def test_automatic_backup_preview_preserves_existing_scope_and_registration(tmp_path, monkeypatch):
    providers = ["codex", "claude-desktop"] if backup.os.name == "nt" else ["codex", "claude-code"]
    config = startup.make_config(providers, tmp_path / "memory.sqlite3")
    config.sources[0].roots = [str(tmp_path / "custom-codex")]
    config.sources[0].namespace = "preserved-native-scope"
    config.sources[1].roots = [str(tmp_path / "custom-desktop")]
    settings = tmp_path / "startup.json"
    startup.atomic_json(settings, config.model_dump())
    command = startup.command(settings, config)
    startup.atomic_json(startup.paths(settings)["registration"], {"schema_version": 1, "command": command})
    class Registry:
        def read(self): return (command, 1)
        def write(self, value): raise AssertionError("preview wrote registry")
        def delete(self): raise AssertionError("preview deleted registry")
    monkeypatch.setattr(startup, "WindowsRun", Registry)
    monkeypatch.setattr(startup, "supervisor_status", lambda path: {"state": "running"})
    before = settings.read_bytes()
    result = CliRunner().invoke(app, ["context", "backup", "--enable-automatic", "--settings", str(settings), "--json"])
    assert result.exit_code == 0
    preview = json.loads(result.output)
    assert not preview["applied"] and preview["requires_supervisor_stop"]
    assert preview["configuration"]["sources"] == config.model_dump()["sources"] and settings.read_bytes() == before


def test_unc_paths_refused_before_any_filesystem_metadata_access(monkeypatch):
    if backup.os.name != "nt":
        pytest.skip("Windows UNC semantics")
    monkeypatch.setattr(backup, "checked_path", lambda path: (_ for _ in ()).throw(AssertionError("network filesystem inspected")))
    with pytest.raises(ContextError, match="network paths"):
        backup.local_path(Path(r"\\server\share\private.sqlite3"))


def test_uninitialized_database_is_safe_json_failure_without_partial_restore(tmp_path):
    empty = tmp_path / "empty.sqlite3"
    with sqlite3.connect(empty) as db:
        db.execute("PRAGMA user_version=0")
    with pytest.raises(ContextError, match="initialized"):
        backup.make_backup(empty, tmp_path / "backups")
    archive = tmp_path / "empty.zip"
    manifest = {"format": backup.FORMAT, "schema_version": 1, "encrypted": False,
        "created_at": "2026-10-02T00:00:00Z", "source_identity": "a" * 64,
        "database": {"bytes": empty.stat().st_size, "sha256": backup.digest(empty), "counts": {}}}
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.writestr("manifest.json", json.dumps(manifest))
        zipped.write(empty, "context.sqlite3")
    result = CliRunner().invoke(app, ["context", "backup", "--restore", str(archive), "--output", str(tmp_path / "target.sqlite3"), "--json"])
    assert result.exit_code == 2 and "initialized" in json.loads(result.output)["error"]
    assert not (tmp_path / "target.sqlite3").exists()
