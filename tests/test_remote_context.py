import json
from pathlib import Path
import sys
import os
import subprocess

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context.models import Conversation, Message, NormalizedConversation, Origin
from aegis.context.native import NativeSessionAdapter
from aegis.context.remote import RemoteConfig, configure, sync_once, ssh_command
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff
from test_native_capture import append, codex_message


def delta(text="Remote network decision", identity="m1"):
    return NormalizedConversation(adapter="codex", provider="codex", namespace="ssh:fixture:machine-1",
        source_ref="codex-session:session-1",
        origin=Origin(machine_id="machine-1", machine_name="agent-host", runtime="ssh",
                      workspace="/opt/project", session_id="session-1"),
        conversation=Conversation(id="session-1", title="Remote conversation", project="project",
                                  messages=[Message(id=identity, role="user", text=text)]))


def config(tmp_path):
    return RemoteConfig(host="fixture", remote_python="/home/user/venv/bin/python",
                        remote_store="/home/user/buffer.sqlite3", store=str(tmp_path / "windows.sqlite3"),
                        interpreter=sys.executable)


def test_remote_buffer_disconnect_catchup_query_handoff(tmp_path):
    remote = SQLiteStore(tmp_path / "remote.sqlite3", journal=True)
    remote.capture_commit("native-file", {"offset": 100}, delta())
    settings = config(tmp_path)
    calls = []
    def transport(_, cursor):
        calls.append(cursor)
        return remote.relay_page(cursor)
    assert sync_once(settings, transport=transport)["events"] == 1
    remote.capture_commit("native-file", {"offset": 200}, delta("Remote browser isolation decision", "m2"))
    def disconnected(*args):
        raise ContextError("Unavailable")
    with pytest.raises(ContextError):
        sync_once(settings, transport=disconnected)
    local = SQLiteStore(Path(settings.store))
    assert local.query("network")["results"]
    assert not local.query("isolation")["results"]
    assert sync_once(settings, transport=transport)["events"] == 1
    assert calls == [0, 1]
    result = local.query("isolation")["results"][0]
    assert result["origin"]["workspace"] == "/opt/project"
    assert result["origin"]["runtime"] == "ssh"
    assert "agent-host" in handoff(local, "claude", task="browser isolation")
    assert sync_once(settings, transport=transport)["events"] == 0
    assert local.status()["messages"] == 2


def test_journal_and_source_cursor_atomic_on_merge_failure(tmp_path):
    store = SQLiteStore(tmp_path / "remote.sqlite3", journal=True)
    store.capture_commit("source", {"offset": 1}, delta())
    bad = delta(identity="m2")
    bad.conversation.messages[0].text = "password=" + "sensitive-value"
    with pytest.raises(ValueError):
        store.capture_commit("source", {"offset": 2}, bad)
    assert store.capture_states()["source"]["offset"] == 1
    assert store.relay_page()["head"] == 1


@pytest.mark.parametrize("mutation", ["gap", "duplicate", "wrong_feed", "secret", "unknown_field"])
def test_receive_refuses_entire_invalid_page(tmp_path, mutation):
    sender = SQLiteStore(tmp_path / "remote.sqlite3", journal=True)
    sender.capture_commit("file", {}, delta())
    sender.capture_commit("file", {}, delta(identity="m2"))
    receiver = SQLiteStore(tmp_path / "local.sqlite3")
    page = sender.relay_page()
    if mutation == "gap":
        page["events"][1]["seq"] = 3
        page["head"] = 3
    elif mutation == "duplicate":
        page["events"][1]["seq"] = 1
    elif mutation == "secret":
        page["events"][1]["record"]["conversation"]["messages"][0]["text"] = "Bearer " + "sensitive-value"
    elif mutation == "unknown_field":
        page["events"][1]["record"]["unexpected"] = "value"
    else:
        receiver.receive_page("source", page)
        page["feed_id"] = "00000000-0000-0000-0000-000000000000"
    before = receiver.status()["messages"]
    with pytest.raises(ContextError):
        receiver.receive_page("source", page)
    assert receiver.status()["messages"] == before
    if mutation != "wrong_feed":
        assert not receiver.capture_states()


def test_replay_old_ack_is_idempotent_and_large_delta_is_chunked(tmp_path):
    sender = SQLiteStore(tmp_path / "source.sqlite3", journal=True)
    record = delta()
    record.conversation.messages = [Message(id=str(i), role="assistant", text="Context " * 30000) for i in range(5)]
    sender.capture_commit("file", {}, record)
    page = sender.relay_page(max_bytes=700000)
    assert len(page["events"]) == 1 and page["head"] > 1
    receiver = SQLiteStore(tmp_path / "receiver.sqlite3")
    assert receiver.receive_page("source", page)["events"] == 1
    assert receiver.receive_page("source", page)["events"] == 0
    cursor = 1
    while cursor < page["head"]:
        cursor = receiver.receive_page("source", sender.relay_page(cursor, max_bytes=700000))["cursor"]
    assert receiver.status()["messages"] == 5


def test_actual_earlier_desktop_format_and_parser_upgrade(tmp_path):
    source = tmp_path / "rollout-fixture.jsonl"
    append(source, {"type": "session_meta", "payload": {"id": "session-1", "originator": "Codex Desktop", "cwd": "/opt/project"}})
    append(source, {"type": "event_msg", "payload": {"type": "user_message", "message": "Network requirement", "client_id": "same-client"}})
    append(source, {"type": "event_msg", "payload": {"type": "agent_message", "phase": "final_answer", "message": "Guarded browser route"}})
    append(source, {"type": "response_item", "payload": {"type": "message", "role": "user", "content": "Duplicate injected requirement"}})
    store = SQLiteStore(tmp_path / "buffer.sqlite3", journal=True)
    adapter = NativeSessionAdapter("codex", [source], namespace="ssh:test",
                                   machine={"machine_id": "m", "machine_name": "host", "runtime": "ssh"})
    assert adapter.incremental_sync(store)["messages"] == 2
    key, state = next(iter(store.capture_states().items()))
    del state["parser_revision"]
    store.capture_commit(key, state, None)
    assert adapter.incremental_sync(store)["rewritten_sources"] == 1
    assert store.status()["messages"] == 2
    assert not any("Duplicate injected" in r["text"] for r in store.query("requirement")["results"])


def test_preview_no_ssh_or_disk_mutation_and_alias_validation(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Preview must not start SSH")
    monkeypatch.setattr("subprocess.Popen", forbidden)
    path = tmp_path / "remote.json"
    configure("fixture", "/home/user/venv/bin/python", "/home/user/buffer.sqlite3", path=path)
    assert not path.exists()
    with pytest.raises(ValueError):
        RemoteConfig.model_validate(config(tmp_path).model_dump() | {"host": "-oProxyCommand=bad"})
    command = ssh_command(config(tmp_path))
    assert "BatchMode=yes" in command and "StrictHostKeyChecking=yes" in command
    assert "-T" in command and "feed" in command[-1]
    assert "token" not in " ".join(command)


def test_remote_cli_preview_and_invalid_config_no_partial_output(tmp_path):
    runner = CliRunner()
    result = runner.invoke(app, ["context", "remote", "connect", "fixture", "--remote-python", "/home/u/python",
                                "--remote-store", "/home/u/buffer", "--settings", str(tmp_path / "settings.json"), "--json"])
    assert result.exit_code == 0 and not json.loads(result.stdout)["apply"]
    result = runner.invoke(app, ["context", "remote", "connect", "bad;host", "--remote-python", "/python",
                                "--remote-store", "/buffer", "--json"])
    assert result.exit_code == 2 and set(json.loads(result.stdout)) == {"error"}


@pytest.mark.skipif(os.name != "nt", reason="Windows OpenSSH runtime environment")
def test_receiver_spawn_retains_windows_openssh_runtime_without_provider_credentials(tmp_path, monkeypatch):
    from aegis.context.watch import spawn_local
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-not-be-inherited")
    output = tmp_path / "environment.json"
    code = ("import os,json,pathlib,subprocess; "
            "r=subprocess.run(['ssh','-V'],capture_output=True); "
            "pathlib.Path(" + repr(str(output)) + ").write_text(json.dumps({'ssh':r.returncode, "
            "'provider_key_present':'ANTHROPIC_API_KEY' in os.environ, 'programdata':'PROGRAMDATA' in os.environ}))")
    process = spawn_local([sys.executable, "-c", code])
    assert process.wait(timeout=10) == 0
    result = json.loads(output.read_text())
    assert result == {"ssh": 0, "provider_key_present": False, "programdata": True}


@pytest.mark.parametrize("scenario", ["timeout", "oversize", "stderr"])
def test_ssh_response_time_size_and_error_secrecy(tmp_path, monkeypatch, scenario):
    from aegis.context.remote import fetch_page, MAX_PAGE
    scripts = {"timeout": "import sys,time; sys.stdin.read(); time.sleep(10)",
               "oversize": "import sys; sys.stdin.read(); sys.stdout.write('x'*" + str(MAX_PAGE + 1) + ")",
               "stderr": "import sys; sys.stdin.read(); print('private-credential-value',file=sys.stderr); sys.exit(1)"}
    monkeypatch.setattr("aegis.context.remote.ssh_command", lambda _: [sys.executable, "-c", scripts[scenario]])
    with pytest.raises(ContextError) as error:
        fetch_page(config(tmp_path), 0, timeout=.2 if scenario == "timeout" else 5)
    assert "private-credential-value" not in str(error.value)


def test_long_native_session_exceeds_generic_import_limit_without_losing_tail(tmp_path):
    from aegis.context.models import ConversationExport
    from pydantic import ValidationError
    record = delta()
    record.conversation.messages = [Message(id=str(i), role="user", text="Long history") for i in range(20001)]
    store = SQLiteStore(tmp_path / "long.sqlite3")
    store.capture_commit("file", {"offset": 1}, record)
    assert store.status()["messages"] == 20001
    store.capture_commit("file", {"offset": 2}, delta("Tail remains captured", "tail"))
    assert store.status()["messages"] == 20002
    assert store.query("Tail")["results"]
    # Generic one-shot imports retain their separate 20k total-input bound.
    with pytest.raises(ValidationError):
        ConversationExport(schema_version=1, provider="codex", conversations=[record.conversation])


def test_failed_file_does_not_starve_other_native_sources(tmp_path, monkeypatch):
    a = tmp_path / "rollout-a.jsonl"
    b = tmp_path / "rollout-b.jsonl"
    for p in (a, b):
        append(p, {"type": "session_meta", "payload": {"id": p.stem, "originator": "Codex Desktop"}})
        append(p, codex_message("m1", "Valid remaining conversation"))
    adapter = NativeSessionAdapter("codex", [a,b])
    monkeypatch.setattr(adapter, "discover", lambda: [a,b])
    original = adapter._read
    def read(path, previous, **kwargs):
        if path == a:
            raise ContextError("Persistent bad source; details omitted")
        return original(path, previous, **kwargs)
    monkeypatch.setattr(adapter, "_read", read)
    store = SQLiteStore(tmp_path / "store.sqlite3")
    assert adapter.incremental_sync(store,max_files=1)["errors"] == 1
    assert adapter.incremental_sync(store,max_files=1)["messages"] == 1
    assert store.query("remaining")["results"]


def test_concurrent_initial_creation_and_readers_never_observe_partial_schema(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    path = tmp_path / "new.sqlite3"
    def write(i):
        SQLiteStore(path).capture_commit(str(i), {}, delta(identity=str(i)))
    def read(_):
        return SQLiteStore(path).query("Remote")["results"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(write if i % 2 else read, i) for i in range(12)]
        for future in futures:
            future.result()
    assert SQLiteStore(path).status()["messages"] == 6


def test_query_sees_committed_history_while_backfill_writer_holds_transaction(tmp_path):
    store = SQLiteStore(tmp_path / "wal.sqlite3")
    store.ingest([delta()])
    with store.connection(write=True) as writer:
        writer.execute("UPDATE conversations SET imported_at='pending' WHERE id=?", (delta().local_id,))
        # In rollback-journal mode a PENDING commit can block fresh readers.
        # WAL keeps the existing committed snapshot readable concurrently.
        assert store.query("Remote")["results"]
        with store.connection() as reader:
            assert reader.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_retrieval_reads_only_selected_provenance_and_filters_provider(tmp_path):
    store = SQLiteStore(tmp_path / "query.sqlite3")
    a = delta()
    a.conversation.messages.append(Message(id="large",role="assistant",text="Unselected " * 20000))
    store.ingest([a])
    b = delta("Remote network Claude decision")
    b.adapter, b.provider = "claude-code", "claude-code"
    store.ingest([b])
    result = store.query("network",provider="codex")
    assert result["results"] and {r["provider"] for r in result["results"]} == {"codex"}
    assert all(r["message_ids"] == ["m1"] for r in result["results"])
    assert "agent-host" in handoff(store,"claude",task="network",provider="codex")
