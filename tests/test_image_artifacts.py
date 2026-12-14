import base64
import hashlib
import json
from pathlib import Path
import socket

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context import artifacts
from aegis.context.backup import make_backup, restore_backup
from aegis.context.native import NativeSessionAdapter
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jC7sAAAAASUVORK5CYII=")


def source(tmp_path, *, text="Actual pipeline fixture screenshot", machine=None, images=None):
    image = tmp_path / "attached.png"
    image.write_bytes(PNG)
    path = tmp_path / "rollout-fixture.jsonl"
    content = ([{"type": "text", "text": text}] if text else []) + [
        {"type": "local_image", "path": str(p)} for p in (images or [image])]
    records = [{"type": "session_meta", "payload": {"id": "image-session", "cwd": str(tmp_path), "originator": "Codex Desktop"}},
               {"type": "event_msg", "payload": {"type": "item_completed", "item": {"id": "image-message", "type": "UserMessage", "content": content}}}]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    store = SQLiteStore(tmp_path / "memory.sqlite3")
    return image, path, NativeSessionAdapter("codex", [path], machine=machine), store


def test_native_image_acquisition_offline_query_handoff_export_and_full_restore(tmp_path, monkeypatch):
    image, path, adapter, store = source(tmp_path)
    def forbidden(*args, **kwargs):
        raise AssertionError("Network forbidden")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert adapter.incremental_sync(store)["image_artifacts"]["captured"] == 1
    digest = hashlib.sha256(PNG).hexdigest()
    image.unlink(); path.unlink()
    results = store.query("screenshot")["results"]
    assert results[0]["artifacts"][0]["sha256"] == digest
    assert results[0]["artifacts"][0]["message_id"] == "image-message"
    assert digest in handoff(store, "codex", task="screenshot")
    assert artifacts.export_image(store, digest, tmp_path / "exported.png")["bytes"] == len(PNG)
    assert (tmp_path / "exported.png").read_bytes() == PNG
    archive = make_backup(store.path, tmp_path / "backups")
    recovered = tmp_path / "recovered.sqlite3"
    restore_backup(Path(archive["output"]), recovered)
    store.path.unlink()
    restored = SQLiteStore(recovered)
    assert artifacts.status(restored)["images"] == 1
    assert artifacts.export_image(restored, digest, tmp_path / "restored.png")["sha256"] == digest
    assert (tmp_path / "restored.png").read_bytes() == PNG


def test_image_only_message_preserved_and_restart_deduplicates(tmp_path):
    image, path, adapter, store = source(tmp_path, text="")
    assert adapter.incremental_sync(store)["messages"] == 1
    assert store.query("attached image")["results"][0]["artifacts"][0]["state"] == "ready"
    restarted = NativeSessionAdapter("codex", [path])
    assert restarted.incremental_sync(store)["image_artifacts"]["captured"] == 0
    assert artifacts.status(store)["images"] == 1 and store.status()["messages"] == 1


def test_remote_native_paths_are_never_opened_on_receiver(tmp_path, monkeypatch):
    image, path, adapter, store = source(tmp_path, machine={"machine_id": "remote", "machine_name": "remote", "runtime": "ssh"})
    original = Path.open
    def checked(self, *args, **kwargs):
        if self == image: raise AssertionError("Remote image path opened locally")
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", checked)
    assert adapter.incremental_sync(store)["messages"] == 1
    assert artifacts.status(store)["images"] == 0
    assert artifacts.capture_images(store)["captured"] == 0


@pytest.mark.parametrize("name", [".env", "auth.json", "Cookies", "not-image.svg", "picture.png:other.png"])
def test_auth_or_unsupported_paths_refused_before_open(tmp_path, monkeypatch, name):
    path = tmp_path / name
    monkeypatch.setattr(Path, "open", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Refused path opened")))
    with pytest.raises(artifacts.ImageRefused):
        artifacts.read_image(artifacts.PREFIX + str(path))


def test_missing_image_retries_and_recovers_without_source_replay(tmp_path, monkeypatch):
    image, path, adapter, store = source(tmp_path)
    image.unlink()
    assert adapter.incremental_sync(store)["image_artifacts"]["retry"] == 1
    path.unlink()
    image.write_bytes(PNG)
    clock = artifacts.time.time()
    monkeypatch.setattr(artifacts.time, "time", lambda: clock + 61)
    assert artifacts.capture_images(store)["captured"] == 1
    assert artifacts.status(store)["states"] == {"ready": 1}


def test_preexisting_native_reference_backfills_without_resetting_cursor(tmp_path):
    image, path, adapter, store = source(tmp_path)
    # Simulate the earlier release: message/cursor preserved, no image tables.
    _, delta, _ = adapter._read(path, {})
    store.ingest([delta])
    before = store.capture_states()
    assert artifacts.capture_images(store)["captured"] == 1
    assert store.capture_states() == before


def test_signature_secret_reparse_size_and_export_tamper_refused(tmp_path, monkeypatch):
    image, path, adapter, store = source(tmp_path)
    image.write_bytes(b"Not an image")
    assert adapter.incremental_sync(store)["image_artifacts"]["refused"] == 1
    assert store.status()["messages"] == 1
    image.write_bytes(PNG[:-8] + b"api_key=" + b"q" * 24 + PNG[-8:])
    with pytest.raises(artifacts.ImageRefused, match="authentication"):
        artifacts.read_image(artifacts.PREFIX + str(image))
    image.write_bytes(PNG)
    monkeypatch.setattr(artifacts, "MAX_IMAGE", len(PNG) - 1)
    with pytest.raises(artifacts.ImageRefused, match="8 MiB"):
        artifacts.read_image(artifacts.PREFIX + str(image))
    monkeypatch.setattr(artifacts, "MAX_IMAGE", 8 * 1024**2)
    digest = hashlib.sha256(PNG).hexdigest()
    with store.connection(write=True) as db:
        db.execute("INSERT INTO image_artifacts VALUES (?,?,?,?)", (digest, "image/png", b"tampered", artifacts.now()))
    with pytest.raises(ContextError, match="integrity"):
        artifacts.export_image(store, digest, tmp_path / "export.png")
    assert not (tmp_path / "export.png").exists()


def test_cli_readonly_status_and_exclusive_image_export(tmp_path):
    missing = tmp_path / "missing.sqlite3"
    runner = CliRunner()
    assert json.loads(runner.invoke(app, ["context", "artifacts", "status", "--store", str(missing), "--json"]).output)["images"] == 0
    assert not missing.exists()
    image, path, adapter, store = source(tmp_path)
    adapter.incremental_sync(store)
    digest = hashlib.sha256(PNG).hexdigest()
    output = tmp_path / "exported.png"
    args = ["context", "artifacts", "export", digest, "--store", str(store.path), "--output", str(output), "--json"]
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, args).exit_code == 2 and output.read_bytes() == PNG


def test_image_pass_failure_never_stops_text_capture(tmp_path, monkeypatch):
    _, _, adapter, store = source(tmp_path)
    monkeypatch.setattr(artifacts, "capture_images", lambda *args, **kwargs: (_ for _ in ()).throw(ContextError("Local store operation failed; database details omitted")))
    result = adapter.incremental_sync(store)
    assert result["messages"] == 1 and result["errors"] == 0
    assert result["image_artifacts"]["state"] == "warning"
    assert store.query("screenshot")["results"]


def test_reparse_and_network_image_paths_refused_before_open(tmp_path, monkeypatch):
    image = tmp_path / "attached.png"
    monkeypatch.setattr(artifacts, "local_path", lambda *args: (_ for _ in ()).throw(ContextError("Reparse refused")))
    monkeypatch.setattr(Path, "open", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Unsafe image path opened")))
    with pytest.raises(artifacts.ImageRefused, match="reparse"):
        artifacts.read_image(artifacts.PREFIX + str(image))


def test_concurrent_workers_keep_one_confirmed_image_observation(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    _, path, adapter, store = source(tmp_path)
    _, delta, _ = adapter._read(path, {})
    store.ingest([delta])
    original = artifacts.read_image
    barrier = threading.Barrier(2)
    def concurrent(reference):
        data = original(reference)
        barrier.wait(timeout=5)
        return data
    monkeypatch.setattr(artifacts, "read_image", concurrent)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(artifacts.capture_images, store) for _ in range(2)]
        results = [f.result(timeout=10) for f in futures]
    assert sum(r["captured"] for r in results) == 1
    assert artifacts.status(store)["images"] == 1
    with store.connection() as db:
        assert db.execute("SELECT attempts FROM image_sources").fetchone()[0] == 1
