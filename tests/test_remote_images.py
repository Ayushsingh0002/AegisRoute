import base64
import hashlib
import json
from pathlib import Path
import socket

import pytest

from aegis.context import artifacts
from aegis.context.backup import make_backup, restore_backup
from aegis.context.image_delivery import CHUNK, image_page, image_chunk, receive_step
from aegis.context.native import NativeSessionAdapter
from aegis.context.remote import sync_once
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff
from test_remote_context import config
from test_image_artifacts import PNG


def pipeline(tmp_path, *, data=PNG, provider="codex", only_image=False):
    source = tmp_path / ("rollout-images.jsonl" if provider == "codex" else "images.jsonl")
    block = ({"type": "input_image", "image_url": "data:image/png;base64," + base64.b64encode(data).decode()}
             if provider == "codex" else {"type": "image", "source": {
                 "type": "base64", "media_type": "image/png", "data": base64.b64encode(data).decode()}})
    content = ([] if only_image else [{"type": "text", "text": "Remote screenshot network requirement"}]) + [block]
    records = ([{"type": "session_meta", "payload": {"id": "real-session", "cwd": "/work/project", "originator": "codex_cli"}},
                {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "image-message", "content": content}}]
               if provider == "codex" else [{"type": "user", "uuid": "image-message", "sessionId": "real-session",
                    "cwd": "/work/project", "message": {"content": content}}])
    source.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    adapter = NativeSessionAdapter(provider, [source], namespace="ssh:fixture:machine-1",
        machine={"machine_id": "machine-1", "machine_name": "agent-host", "runtime": "ssh"})
    sender = SQLiteStore(tmp_path / "sender.sqlite3", journal=True)
    settings = config(tmp_path).model_copy(update={"image_delivery": True})
    receiver = SQLiteStore(Path(settings.store))
    return source, adapter, sender, settings, receiver


def transports(sender):
    def text(_, after):
        return sender.relay_page(after)
    def images(mode, request):
        return image_page(sender, request["after"]) if mode == "image-feed" else image_chunk(sender, request)
    return text, images


def test_text_feed_retains_legacy_v1_shape_without_new_optional_null_fields(tmp_path):
    _, adapter, sender, _, _ = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    page = sender.relay_page()
    assert set(page) == {"schema_version", "feed_id", "head", "events"}
    record = page["events"][0]["record"]
    assert "observed_at" not in record["conversation"]["messages"][0]
    assert "capture_machine_name" not in record["origin"]
    assert sender.export()["records"][0]["origin"]["capture_machine_name"] is None


def test_idle_image_poll_retains_last_durable_success_and_completion_metadata(tmp_path):
    _, adapter, sender, settings, receiver = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    completed = sync_once(settings, transport=text, image_transport=images)['image_delivery']
    assert completed['cursor'] == 1 and completed['image_ready'] and completed['last_success']
    def idle(mode, request):
        assert mode == 'image-feed', 'Completed bytes must not be fetched again'
        return images(mode, request)
    for _ in range(3):
        assert sync_once(settings, transport=text, image_transport=idle)['image_delivery'] == completed
    key = 'images:ssh-relay:' + settings.host + ':' + settings.remote_store
    assert receiver.capture_states()[key] == completed
    assert artifacts.status(receiver)['images'] == 1


def test_partial_next_image_retains_previous_success_until_atomic_completion(tmp_path, monkeypatch):
    from aegis.context import image_delivery
    path, adapter, sender, settings, receiver = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    current = ['2026-10-08T00:00:01+00:00']
    monkeypatch.setattr(image_delivery, 'now', lambda: current[0])
    completed = sync_once(settings, transport=text, image_transport=images)['image_delivery']
    assert completed['last_success'] == current[0]
    large = PNG[:-12] + b'x' * (CHUNK + 100) + PNG[-12:]
    with path.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps({'type':'response_item','payload':{'type':'message','role':'user',
            'id':'second-image','content':[{'type':'input_image','image_url':'data:image/png;base64,' +
                                          base64.b64encode(large).decode()}]}}) + '\n')
    adapter.incremental_sync(sender)
    current[0] = '2026-10-08T00:00:02+00:00'
    partial = sync_once(settings, transport=text, image_transport=images)['image_delivery']
    assert partial['cursor'] == 1 and not partial['image_ready']
    assert partial['last_success'] == completed['last_success']
    current[0] = '2026-10-08T00:00:03+00:00'
    final = sync_once(settings, transport=text, image_transport=images)['image_delivery']
    assert final['cursor'] == 2 and final['image_ready'] and final['last_success'] == current[0]


@pytest.mark.parametrize("provider", ["codex", "claude-code"])
def test_local_ordinary_sync_restores_historical_image_without_native_cursor_reset(tmp_path, provider, monkeypatch):
    path, adapter, _, _, _ = pipeline(tmp_path, provider=provider, only_image=True)
    adapter.machine = {"machine_id": "local:" + socket.gethostname(), "machine_name": socket.gethostname(), "runtime": "local"}
    adapter.namespace = "local"
    memory = SQLiteStore(tmp_path / "old-local.sqlite3")
    key = json.dumps([provider, "local", None, str(path)])
    state, _, _ = adapter._read(path, {})
    memory.capture_commit(key, state, None)  # Old text parser reached EOF, image-only record lost.
    def forbidden(*args, **kwargs):raise AssertionError("Local acquisition requested network")
    monkeypatch.setattr(socket, "socket", forbidden);monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = adapter.incremental_sync(memory)
    assert result["messages"] == 0 and result["inline_image_backfill"]["images"] == 1
    assert memory.capture_states()[key] == state
    digest = hashlib.sha256(PNG).hexdigest()
    assert digest in handoff(memory, "codex", task="attached")
    assert artifacts.status(memory)["images"] == 1
    restarted = NativeSessionAdapter(provider, [path])
    assert restarted.incremental_sync(memory)["inline_image_backfill"]["processed"] == 0
    assert memory.capture_states()[key] == state
    assert artifacts.export_image(memory, digest, tmp_path / "historical.png")["bytes"] == len(PNG)


def test_local_historical_failure_does_not_stop_new_text(tmp_path, monkeypatch):
    _, adapter, _, _, _ = pipeline(tmp_path)
    adapter.machine = {"machine_id": "local:" + socket.gethostname(), "machine_name": socket.gethostname(), "runtime": "local"}
    memory = SQLiteStore(tmp_path / "local.sqlite3")
    def failed(*args, **kwargs):raise ContextError("Historical pass failed")
    monkeypatch.setattr(adapter, "incremental_image_backfill", failed)
    result = adapter.incremental_sync(memory)
    assert result["messages"] == 1 and result["errors"] == 0
    assert result["inline_image_backfill"]["state"] == "warning"
    assert memory.query("screenshot")["results"]


def test_typed_source_file_image_delivered_as_bytes_never_opened_by_receiver(tmp_path, monkeypatch):
    from test_image_artifacts import source
    image, path, adapter, _ = source(tmp_path, machine={"machine_id": "source-host", "machine_name": "agent-host", "runtime": "ssh"})
    sender = SQLiteStore(tmp_path / "remote.sqlite3", journal=True)
    adapter.incremental_sync(sender)
    captured = artifacts.capture_images(sender, source_machine=adapter.machine, namespace=adapter.namespace)
    assert captured["captured"] == 1
    assert image_page(sender, 0)["events"][0]["reference"] == artifacts.PREFIX + str(image)
    # A subsequent source pass is idempotent, including the immutable image journal.
    assert artifacts.capture_images(sender, source_machine=adapter.machine, namespace=adapter.namespace)["captured"] == 0
    assert image_page(sender, 0)["head"] == 1
    settings = config(tmp_path).model_copy(update={"image_delivery": True})
    text, images = transports(sender)
    image.unlink(); path.unlink()
    original = Path.open
    def restricted(self, *args, **kwargs):
        if self == image or self.suffix == ".jsonl":raise AssertionError("Receiver opened source filesystem")
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", restricted)
    assert sync_once(settings, transport=text, image_transport=images)["image_delivery"]["cursor"] == 1
    receiver = SQLiteStore(Path(settings.store))
    assert artifacts.capture_images(receiver)["captured"] == 0
    digest = hashlib.sha256(PNG).hexdigest()
    assert digest in handoff(receiver, "claude", task="screenshot")
    assert artifacts.export_image(receiver, digest, tmp_path / "delivered.png")["sha256"] == digest


def test_source_file_capture_requires_source_journal_and_never_reads_foreign_origin(tmp_path, monkeypatch):
    from test_image_artifacts import source
    image, path, adapter, receiver = source(tmp_path, machine={"machine_id": "foreign-host", "machine_name": "foreign", "runtime": "ssh"})
    adapter.incremental_sync(receiver)
    with pytest.raises(ContextError):
        artifacts.capture_images(receiver, source_machine=adapter.machine, namespace=adapter.namespace)
    sender = SQLiteStore(tmp_path / "source.sqlite3", journal=True)
    adapter.incremental_sync(sender)
    original = Path.open
    def forbidden(self, *args, **kwargs):
        if self == image:raise AssertionError("Foreign-origin file opened")
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", forbidden)
    actual = {"machine_id": "actual-host", "machine_name": "actual", "runtime": "ssh"}
    assert artifacts.capture_images(sender, source_machine=actual, namespace=adapter.namespace)["captured"] == 0
    assert artifacts.capture_images(sender)["captured"] == 0


def test_image_parser_upgrade_replays_only_image_cursor_without_noop_text_events(tmp_path):
    _, adapter, sender, _, _ = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    adapter.incremental_image_backfill(sender)
    primary = sender.capture_states()
    text_head = sender.relay_page()["head"]
    image_head = image_page(sender, 0)["head"]
    with sender.connection(write=True) as db:
        rows = db.execute("SELECT source,state FROM image_cursors").fetchall()
        for row in rows:
            state = json.loads(row[1]);state.pop("image_revision")
            db.execute("UPDATE image_cursors SET state=? WHERE source=?", (json.dumps(state), row[0]))
    assert adapter.incremental_image_backfill(sender)["processed"] == 1
    assert sender.capture_states() == primary
    assert sender.relay_page()["head"] == text_head and image_page(sender, 0)["head"] == image_head


def test_preexisting_acknowledged_file_ref_provenance_backfills_without_path_resolution(tmp_path):
    from test_image_artifacts import source
    image, _, adapter, _ = source(tmp_path, machine={"machine_id": "source-host", "machine_name": "agent-host", "runtime": "ssh"})
    sender = SQLiteStore(tmp_path / "remote.sqlite3", journal=True)
    adapter.incremental_sync(sender)
    artifacts.capture_images(sender, source_machine=adapter.machine, namespace=adapter.namespace)
    settings = config(tmp_path).model_copy(update={"image_delivery": True})
    receiver = SQLiteStore(Path(settings.store))
    text, images = transports(sender)
    sync_once(settings.model_copy(update={"image_delivery": False}), transport=text)
    with receiver.connection(write=True) as db:db.execute("DELETE FROM image_sources")
    image.unlink()
    assert sync_once(settings, transport=text, image_transport=images)["image_delivery"]["cursor"] == 1
    assert artifacts.status(receiver)["images"] == 1


@pytest.mark.parametrize("provider", ["codex", "claude-code"])
def test_native_inline_remote_bytes_offline_query_handoff_and_restored_backup(tmp_path, monkeypatch, provider):
    path, adapter, sender, settings, receiver = pipeline(tmp_path, provider=provider)
    def forbidden(*args, **kwargs):
        raise AssertionError("No network or URL retrieval")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert adapter.incremental_sync(sender)["messages"] == 1
    text, images = transports(sender)
    result = sync_once(settings, transport=text, image_transport=images)
    assert result["image_delivery"]["cursor"] == 1
    assert artifacts.status(receiver)["images"] == 1
    digest = hashlib.sha256(PNG).hexdigest()
    found = receiver.query("screenshot")["results"][0]
    assert found["artifacts"][0]["sha256"] == digest
    assert found["artifacts"][0]["message_id"] == "image-message"
    assert found["origin"]["runtime"] == "ssh"
    assert digest in handoff(receiver, "claude", task="screenshot")
    backup = make_backup(receiver.path, tmp_path / "backups")
    recovered = tmp_path / "restored.sqlite3"
    restore_backup(Path(backup["output"]), recovered)
    path.unlink(); sender.path.unlink(); receiver.path.unlink()
    assert artifacts.export_image(SQLiteStore(recovered), digest, tmp_path / "recovered.png")["bytes"] == len(PNG)
    assert (tmp_path / "recovered.png").read_bytes() == PNG


def test_incremental_chunk_resume_across_restarts_preserves_text_during_failure(tmp_path):
    # The byte signature validator checks format boundaries, not a pixel decoder.
    # Padding creates a large transfer to exercise durable chunk resume.
    large = PNG[:-12] + b"x" * (CHUNK + 100) + PNG[-12:]
    path, adapter, sender, settings, receiver = pipeline(tmp_path, data=large)
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    first = sync_once(settings, transport=text, image_transport=images)
    assert first["image_delivery"]["bytes_received"] == CHUNK
    assert first["image_delivery"]["cursor"] == 0
    assert artifacts.status(receiver)["images"] == 0
    # Add a genuine-shaped text event while binary transport is disconnected.
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"type": "response_item", "payload": {"type": "message", "role": "assistant",
            "id": "new-text", "content": [{"type": "text", "text": "Text capture continues"}]}}) + "\n")
    adapter.incremental_sync(sender)
    def disconnected(mode, request):
        if mode == "image-chunk":
            raise ContextError("Disconnected")
        return images(mode, request)
    result = sync_once(settings, transport=text, image_transport=disconnected)
    assert result["events"] == 1 and result["image_delivery"]["state"] == "warning"
    assert receiver.query("continues")["results"]
    seen = []
    def reconnect(mode, request):
        if mode == "image-chunk":
            seen.append(request["offset"])
        return images(mode, request)
    result = sync_once(settings, transport=text, image_transport=reconnect)
    assert seen == [CHUNK] and result["image_delivery"]["cursor"] == 1
    assert artifacts.status(SQLiteStore(receiver.path))["images"] == 1
    assert sync_once(settings, transport=text, image_transport=reconnect)["image_delivery"]["cursor"] == 1
    assert seen == [CHUNK]


@pytest.mark.parametrize("mutation", ["hash", "offset", "feed", "size", "unknown_field"])
def test_invalid_binary_never_ready_or_acknowledged(tmp_path, mutation):
    _, adapter, sender, settings, receiver = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    def bad(mode, request):
        result = images(mode, request)
        if mode == "image-chunk":
            if mutation == "hash":
                data = bytearray(PNG); data[25] ^= 1
                result["data"] = base64.b64encode(data).decode()
            elif mutation == "size":
                result["data"] = base64.b64encode(PNG[:-1]).decode()
            elif mutation == "offset":
                result["offset"] = 1
            elif mutation == "feed":
                result["feed_id"] = "00000000-0000-0000-0000-000000000000"
            else:
                result["private"] = "must-not-appear"
        return result
    result = sync_once(settings, transport=text, image_transport=bad)
    assert result["image_delivery"]["state"] == "warning"
    assert receiver.query("screenshot")["results"]
    assert artifacts.status(receiver)["images"] == 0
    assert not any(s.get("cursor") for k, s in receiver.capture_states().items() if k.startswith("images:"))
    assert "must-not-appear" not in json.dumps(result)
    assert sync_once(settings, transport=text, image_transport=images)["image_delivery"]["cursor"] == 1


def test_image_page_feed_gap_and_unmentioned_reference_never_fetch(tmp_path):
    _, adapter, sender, settings, receiver = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    text, _ = transports(sender)
    sync_once(settings.model_copy(update={"image_delivery": False}), transport=text)
    source = "ssh-relay:" + settings.host + ":" + settings.remote_store
    def forbidden(request):
        raise AssertionError("Untrusted image must not be fetched")
    page = image_page(sender, 0)
    page["feed_id"] = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(ContextError):
        receive_step(receiver, source, page, fetch=forbidden)
    page = image_page(sender, 0); page["head"] = 2; page["events"][0]["seq"] = 2
    with pytest.raises(ContextError):
        receive_step(receiver, source, page, fetch=forbidden)
    page = image_page(sender, 0); page["events"][0]["message_id"] = "unmentioned"
    assert receive_step(receiver, source, page, fetch=forbidden)["state"] == "waiting_for_text"
    assert artifacts.status(receiver)["images"] == 0


def test_recognizable_auth_never_persisted_in_binary_partial(tmp_path):
    large = PNG[:-12] + b"x" * (CHUNK + 100) + PNG[-12:]
    _, adapter, sender, settings, receiver = pipeline(tmp_path, data=large)
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    def sensitive(mode, request):
        result = images(mode, request)
        if mode == "image-chunk":
            content = bytearray(base64.b64decode(result["data"]))
            marker = b" Bearer sensitive-test-value "
            content[40:40+len(marker)] = marker
            result["data"] = base64.b64encode(content).decode()
        return result
    result = sync_once(settings, transport=text, image_transport=sensitive)
    assert result["image_delivery"]["state"] == "warning"
    with receiver.connection() as db:
        assert db.execute("SELECT count(*) FROM image_downloads").fetchone()[0] == 0
    assert "sensitive-test-value" not in json.dumps(result)


def test_historical_inline_backfill_does_not_reset_native_cursor_or_rename_conversation(tmp_path):
    _, adapter, sender, _, _ = pipeline(tmp_path, only_image=True)
    adapter.incremental_sync(sender)
    before = sender.capture_states()
    existing = sender.export()["records"][0]
    existing["conversation"]["title"] = "Newer title"
    existing["conversation"]["messages"][0]["text"] = "Newer message text"
    from aegis.context.models import NormalizedConversation
    sender.ingest([NormalizedConversation.model_validate(existing)])
    with sender.connection(write=True) as db:
        # Simulate a pre-upgrade store whose primary text cursor reached EOF.
        db.execute("DELETE FROM image_events"); db.execute("DELETE FROM image_sources"); db.execute("DELETE FROM image_artifacts")
    summary = adapter.incremental_image_backfill(sender)
    assert summary["images"] == 1
    assert sender.capture_states() == before
    assert artifacts.status(sender)["images"] == 1
    head = image_page(sender, 0)["head"]
    assert adapter.incremental_image_backfill(sender)["processed"] == 0
    assert image_page(sender, 0)["head"] == head
    found = sender.query("Newer")["results"][0]
    assert found["title"] == "Newer title" and found["text"] == "Newer message text"


def test_image_revisions_same_message_same_text_page_preserve_both_observations(tmp_path):
    path, adapter, sender, settings, receiver = pipeline(tmp_path)
    adapter.incremental_sync(sender)
    changed = PNG[:-12] + b"different image observation" + PNG[-12:]
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user", "id": "image-message",
            "content": [{"type": "text", "text": "Edited remote screenshot"}, {"type": "input_image",
                "image_url": "data:image/png;base64," + base64.b64encode(changed).decode()}]}}) + "\n")
    adapter.incremental_sync(sender)
    text, images = transports(sender)
    assert sync_once(settings, transport=text, image_transport=images)["image_delivery"]["cursor"] == 1
    assert sync_once(settings, transport=text, image_transport=images)["image_delivery"]["cursor"] == 2
    assert artifacts.status(receiver)["images"] == 2
    found = receiver.query("Edited")["results"][0]
    assert {a["sha256"] for a in found["artifacts"]} == {hashlib.sha256(PNG).hexdigest(), hashlib.sha256(changed).hexdigest()}


@pytest.mark.parametrize("block", [
    {"type": "input_image", "image_url": "https://example.test/private.png"},
    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "invalid@@"}},
    {"type": "input_image", "image_url": "data:image/svg+xml;base64,AAAA"},
])
def test_unsupported_inline_sources_refused_without_url_or_raw_data_retention(block):
    parts = artifacts.inline_parts([block])
    assert len(parts) == 1 and parts[0]["content"] is None
    assert "example.test" not in json.dumps(parts)
    assert "invalid@@" not in json.dumps(parts)


def test_reconcile_remote_pending_marks_missing_tmp_files_refused(tmp_path):
    store = SQLiteStore(tmp_path / "rx.sqlite3")
    from aegis.context.models import NormalizedConversation, Conversation, Message, Origin
    rec = NormalizedConversation(
        adapter="codex",
        namespace="ssh:remote-box:vm",
        provider="codex",
        source_ref="codex-session:s1",
        origin=Origin(machine_id="m1", machine_name="vm", runtime="ssh", session_id="s1"),
        conversation=Conversation(id="s1", title="T", messages=[
            Message(id="m1", role="user", text="hi", artifact_refs=["attachment-reference:/tmp/codex-remote-attachments/x.png"]),
        ]),
    )
    store.ingest([rec])
    with store.connection(write=True) as db:
        artifacts.index_inline_refs(db, rec)
        db.execute("INSERT INTO capture_sources VALUES (?, ?)", (
            "remote:remote-box", json.dumps({"last_sync": {"backlog_events": 0, "image_delivery": {"backlog_events": 0}}})
        ))
    cfg = config(tmp_path).model_copy(update={"image_delivery": True})
    (tmp_path / f"remote-{cfg.host}.json").write_text(cfg.model_dump_json(), encoding="utf-8")
    from datetime import datetime, timezone
    (tmp_path / f"remote-{cfg.host}.json.relay.json").write_text(json.dumps({
        "state": "running",
        "heartbeat": datetime.now(timezone.utc).isoformat(),
        "last_sync": {"backlog_events": 0, "image_delivery": {"backlog_events": 0}},
    }), encoding="utf-8")

    preview = artifacts.reconcile_remote_pending(
        store, host=cfg.host, apply=False,
        probe_remote=lambda h, s, refs: {r: {"remote_states": ["retry"], "file_exists": False} for r in refs},
    )
    assert preview["eligible_to_refuse"] == 1 and preview["reconciled"] == 0

    applied = artifacts.reconcile_remote_pending(
        store, host=cfg.host, apply=True,
        probe_remote=lambda h, s, refs: {r: {"remote_states": ["retry"], "file_exists": False} for r in refs},
    )
    assert applied["reconciled"] == 1 and applied["remaining_remote_pending"] == 0
    assert artifacts.status(store)["states"] == {"refused": 1}
