import json
import socket
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context import startup, watch
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore


class Registry:
    def __init__(self, value=None):
        self.value = value
        self.writes = []

    def read(self):
        return self.value

    def write(self, value):
        self.writes.append(value)
        self.value = (value, 1)

    def delete(self):
        self.writes.append(None)
        self.value = None


@pytest.fixture
def setup(tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    config = startup.make_config(["codex"], tmp_path / "memory.sqlite3", interval=0.1)
    config.sources[0].roots = [str(root)]
    return tmp_path / "startup.json", config, Registry()


def wait_for(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    assert predicate()


def append(path, value):
    with path.open("ab") as stream:
        stream.write(json.dumps(value).encode() + b"\n")


def message(identity, text):
    return {"type": "event_msg", "payload": {"type": "item_completed", "item": {
        "type": "UserMessage", "id": identity, "content": [{"type": "text", "text": text}]}}}


def test_preview_is_read_only_and_rollback_is_owned(setup, monkeypatch):
    path, config, registry = setup
    def forbidden(*args, **kwargs):
        raise AssertionError("no network/DNS in lifecycle")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = startup.enable(path, config, registry=registry)
    assert not result["applied"] and not path.exists() and not registry.writes
    assert not startup.paths(path)["registration"].exists()
    startup.enable(path, config, registry=registry, apply=True, start=False)
    assert startup.registration_status(path, registry)["installed"]
    assert json.loads(path.read_text())["enabled"]
    assert not startup.disable(path, registry=registry)["applied"]
    assert registry.value is not None
    startup.disable(path, registry=registry, apply=True)
    assert registry.value is None and not startup.load_config(path).enabled
    startup.enable(path, config, registry=registry, apply=True, start=False)
    assert startup.registration_status(path, registry)["installed"]


def test_foreign_or_changed_registration_is_never_overwritten(setup):
    path, config, registry = setup
    registry.value = ("some other private program", 1)
    with pytest.raises(ContextError, match="ownership"):
        startup.enable(path, config, registry=registry, apply=True, start=False)
    assert not path.exists() and not registry.writes
    registry.value = None
    startup.enable(path, config, registry=registry, apply=True, start=False)
    registry.value = ("externally modified", 1)
    with pytest.raises(ContextError, match="changed externally"):
        startup.disable(path, registry=registry, apply=True)
    assert registry.value[0] == "externally modified"


def test_registration_observation_uses_only_local_read_and_keeps_effective_state_unknown(setup, monkeypatch):
    path, config, registry = setup
    startup.enable(path, config, registry=registry, apply=True, start=False)
    from aegis.context import windows_registry
    from types import SimpleNamespace
    # Exercise the observation rather than mocking registration_status: a read
    # must not enter the old request-file/CIM helper path even under MSIX.
    before = {p.name: p.read_bytes() for p in path.parent.iterdir() if p.is_file()}
    calls = []
    def read_only(data):
        calls.append(data)
        return {'ok':True, 'current':list(registry.value)}
    def forbidden(*args, **kwargs):
        pytest.fail('Local registration observation must not write or start helper')
    monkeypatch.setattr(startup, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(windows_registry, 'native_operation', read_only)
    monkeypatch.setattr(windows_registry, 'request', forbidden)
    monkeypatch.setattr(windows_registry, 'atomic_json', forbidden)
    monkeypatch.setattr(startup, 'WindowsRun', forbidden)
    result = startup.registration_observation(path)
    assert result['installed'] is True and result['helper_started'] is False
    assert result['effective_logon_registration'] == 'unknown'
    assert result['evidence'] == 'current_process_registry_view_and_local_receipt'
    assert calls == [{'operation':'read', 'key':startup.RUN_KEY, 'name':startup.RUN_NAME,
                      'value':None, 'expected':None}]
    assert before == {p.name: p.read_bytes() for p in path.parent.iterdir() if p.is_file()}


def test_scope_change_preview_while_running_is_read_only(setup, monkeypatch):
    path, config, registry = setup
    startup.enable(path, config, registry=registry, apply=True, start=False)
    original = path.read_bytes()
    previous_writes = list(registry.writes)
    monkeypatch.setattr(startup, "supervisor_status", lambda p: {"state": "running"})
    updated = config.model_copy(deep=True)
    updated.sources.append(startup.Source(provider="exports", roots=[str(path.parent)]))
    result = startup.enable(path, updated, registry=registry)
    assert result["requires_supervisor_stop"] and not result["applied"]
    assert path.read_bytes() == original and registry.writes == previous_writes
    with pytest.raises(ContextError, match="Stop/disable"):
        startup.enable(path, updated, registry=registry, apply=True)
    assert path.read_bytes() == original and registry.writes == previous_writes


def test_failed_registration_retains_files_and_marks_unknown(setup):
    path, config, registry = setup
    def denied(value):
        raise PermissionError("private error content")
    registry.write = denied
    with pytest.raises(ContextError, match="unconfirmed") as failure:
        startup.enable(path, config, registry=registry, apply=True, start=False)
    assert 'private error content' not in str(failure.value)
    assert path.exists() and startup.paths(path)["registration"].exists()
    from aegis.context import capture_change
    assert capture_change.inspect(path)['phase']=='unknown'


def test_command_quotes_direct_argv_and_checks_run_limit(setup, tmp_path):
    path, config, _ = setup
    # This is an argv-format test, independent of pytest's temporary-path
    # length. The oversized command is exercised separately below.
    config.interpreter = str(Path("C:/Python Space/pythonw.exe"))
    value = startup.command(Path("C:/Aegis State/startup.json"), config)
    assert value.startswith('"') and '-m aegis.context.startup --config ' in value
    assert "cmd.exe" not in value and "powershell" not in value
    with pytest.raises(ContextError, match="260"):
        startup.command(tmp_path / ("a" * 250) / "startup.json", config)


@pytest.mark.parametrize("data", [
    '{"schema_version":1,"schema_version":1}', '[]',
    '{"api_key":"private-value"}', '{"store":"relative","sources":[]}',
    '{"extra":"private-value"}',
])
def test_bad_settings_values_are_not_exposed(setup, data):
    path, _, _ = setup
    path.write_text(data)
    with pytest.raises(ContextError) as failure:
        startup.load_config(path)
    assert "private-value" not in str(failure.value)


def test_cli_preview_and_apply_do_not_need_admin(setup, monkeypatch):
    path, _, registry = setup
    monkeypatch.setattr(startup, "WindowsRun", lambda: registry)
    monkeypatch.setattr(startup, "start_supervisor", lambda path: {"state": "running"})
    args = ["context", "capture", "autostart", "enable", "--provider", "codex", "--settings", str(path),
            "--store", str(path.parent / "store.sqlite3"), "--json"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0 and not json.loads(result.output)["applied"]
    assert not path.exists() and not registry.writes
    result = CliRunner().invoke(app, args + ["--apply"])
    assert result.exit_code == 0 and json.loads(result.output)["installed"]
    result = CliRunner().invoke(app, ["context", "capture", "autostart", "disable", "--settings", str(path), "--apply", "--json"])
    assert result.exit_code == 0 and registry.value is None


def test_supervisor_restarts_only_own_crashed_worker_and_keeps_cursor(setup, monkeypatch):
    path, config, _ = setup
    startup.atomic_json(path, config.model_dump())
    source = Path(config.sources[0].roots[0]) / "rollout-test.jsonl"
    append(source, {"type": "session_meta", "payload": {"id": "startup-session", "originator": "Codex Desktop"}})
    append(source, message("m1", "Durable conversation before restart"))
    spawned = []
    original = watch.spawn_local
    def recorded(command):
        process = original(command)
        spawned.append(process)
        return process
    monkeypatch.setattr(watch, "spawn_local", recorded)
    errors = []
    def run():
        try:
            startup.run_supervisor(path, interval=0.05)
        except Exception as error:
            errors.append(error)
    thread = threading.Thread(target=run)
    thread.start()
    store = SQLiteStore(Path(config.store))
    try:
        wait_for(lambda: bool(store.query("Durable")["results"]))
        initial = watch.capture_status(store.path, "codex")["instance"]
        # This is the exact Popen handle created by this test, never a user's PID.
        spawned[0].terminate()
        spawned[0].wait(timeout=5)
        append(source, message("m2", "Recovered conversation after restart"))
        wait_for(lambda: bool(store.query("Recovered")["results"]))
        assert watch.capture_status(store.path, "codex")["instance"] != initial
        assert store.status()["messages"] == 2
        # The worker can commit before its supervisor publishes ownership.
        wait_for(lambda: startup.supervisor_status(path)["children"]["codex"].get("owned")
                 and startup.supervisor_status(path)["children"]["codex"]["restart_attempts"] >= 2)
        child = startup.supervisor_status(path)["children"]["codex"]
        assert child["owned"] and child["restart_attempts"] >= 2
    finally:
        startup.request_stop(path)
        thread.join(timeout=8)
        for process in spawned:
            try:
                process.wait(timeout=5)
            except Exception:
                process.terminate()
                process.wait(timeout=5)
    assert not thread.is_alive() and not errors
    assert watch.capture_status(store.path, "codex")["state"] == "stopped"


def test_supervisor_adopts_but_does_not_stop_manual_worker(setup, retained_capture_launchers):
    path, config, _ = setup
    startup.atomic_json(path, config.model_dump())
    store = SQLiteStore(Path(config.store))
    child = watch.start_capture(config.sources[0].adapter(), store, interval=0.1)
    try:
        wait_for(lambda: watch.capture_status(store.path, "codex")["state"] == "running")
        startup.run_supervisor(path, duration=0.2, interval=0.05)
        status = startup.supervisor_status(path)
        assert not status["children"]["codex"]["owned"]
        assert watch.capture_status(store.path, "codex")["instance"] == child["instance"]
        assert watch.capture_status(store.path, "codex")["state"] == "running"
    finally:
        watch.stop_capture(store, "codex", expected_instance=child["instance"])
        wait_for(lambda: watch.capture_status(store.path, "codex")["state"] == "stopped")


def test_damaged_stopped_metadata_is_replaced_by_new_lock_owner(setup, retained_capture_launchers):
    path, config, _ = setup
    store = SQLiteStore(Path(config.store))
    startup.atomic_json(path, config.model_dump())
    control = watch.control_paths(store.path, "codex")
    control["status"].write_text("{broken old status")
    try:
        startup.run_supervisor(path, interval=0.05, duration=0.3)
        assert startup.supervisor_status(path)["children"]["codex"]["owned"]
        wait_for(lambda: watch.capture_status(store.path, "codex")["state"] == "stopped")
    finally:
        try:
            watch.stop_capture(store, "codex")
        except ContextError:
            pass


def test_scope_mismatch_does_not_capture_or_stop_other_scope(setup, retained_capture_launchers):
    path, config, _ = setup
    startup.atomic_json(path, config.model_dump())
    store = SQLiteStore(Path(config.store))
    adapter = config.sources[0].adapter()
    adapter.namespace = "other"
    child = watch.start_capture(adapter, store, interval=0.1)
    try:
        wait_for(lambda: watch.capture_status(store.path, "codex")["state"] == "running")
        startup.run_supervisor(path, duration=0.2, interval=0.05)
        assert startup.supervisor_status(path)["children"]["codex"]["state"] == "configuration_mismatch"
        assert watch.capture_status(store.path, "codex")["instance"] == child["instance"]
        assert watch.stop_capture(store, "codex", expected_instance="wrong-instance")["state"] == "instance_changed"
    finally:
        watch.stop_capture(store, "codex", expected_instance=child["instance"])
        wait_for(lambda: watch.capture_status(store.path, "codex")["state"] == "stopped")


def test_manual_sync_refuses_concurrent_watcher(setup):
    _, config, _ = setup
    store = SQLiteStore(Path(config.store))
    with watch.capture_lock(watch.control_paths(store.path, "codex")["lock"]):
        result = CliRunner().invoke(app, ["context", "sync", "codex", "--store", str(store.path), "--json"])
    assert result.exit_code == 2 and "already running" in json.loads(result.output)["error"]


def test_status_publication_retries_windows_reader_sharing_violation(tmp_path, monkeypatch):
    original = watch.os.replace
    attempts = []
    def transient(source, destination):
        attempts.append(1)
        if len(attempts) < 3:
            raise PermissionError("File temporarily open by a reader")
        return original(source, destination)
    monkeypatch.setattr(watch.os, "replace", transient)
    path = tmp_path / "status.json"
    watch.atomic_json(path, {"state": "running"})
    assert len(attempts) == 3 and json.loads(path.read_text())["state"] == "running"
    assert list(tmp_path.iterdir()) == [path]
