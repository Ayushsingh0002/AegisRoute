import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context import remote, remote_transport, ssh_transport
from aegis.context.safety import ContextError
from aegis.context.watch import capture_lock
from test_remote_context import config


def interface():
    return ssh_transport.InterfaceTransport(interface_index=4, local_ipv4="192.168.3.4",
                                             target_ipv4="203.0.113.10", target_port=22)


@pytest.mark.parametrize("change", [
    {"interface_index": 0}, {"interface_index": True}, {"interface_index": 2**32},
    {"target_ipv4": "example.com"}, {"target_ipv4": "::1"}, {"target_ipv4": "127.0.0.1"},
    {"local_ipv4": "0.0.0.0"}, {"local_ipv4": "224.0.0.1"}, {"target_port": 0},
    {"unexpected": "secret"},
])
def test_transport_rejects_ambiguous_or_unbounded_settings(change):
    with pytest.raises(ValueError):
        ssh_transport.InterfaceTransport.model_validate(interface().model_dump() | change)


def test_default_ssh_unchanged_and_explicit_target_verified_for_all_feeds(tmp_path, monkeypatch):
    settings = config(tmp_path)
    original = remote.ssh_command(settings)
    assert not any("ProxyCommand" in part for part in original)
    calls = []
    monkeypatch.setattr(remote, "verify_ssh_target", lambda host, transport: calls.append((host, transport)))
    settings.interface_transport = interface()
    for mode in ("feed", "image-feed", "image-chunk"):
        command = remote.ssh_command(settings, mode)
        assert "StrictHostKeyChecking=yes" in command and "BatchMode=yes" in command
        assert "ProxyJump=none" in command and "AddressFamily=inet" in command
        assert "ControlPath=none" in command and "ControlMaster=no" in command
        assert "ClearAllForwardings=yes" in command and "ForwardAgent=no" in command
        assert "PermitLocalCommand=no" in command and "ForkAfterAuthentication=no" in command
        assert "Hostname=203.0.113.10" in command and "Port=22" in command
        assert any(part.startswith("ProxyCommand=") for part in command)
        assert mode in command[-1] and command[-2] == "fixture"
    assert len(calls) == 3
    monkeypatch.setattr(remote, "verify_ssh_target", lambda *_: (_ for _ in ()).throw(ContextError("Changed")))
    with pytest.raises(ContextError):
        remote.ssh_command(settings)


@pytest.mark.skipif(os.name != "nt", reason="Windows transport")
@pytest.mark.parametrize("output", [b"hostname 203.0.113.11\nport 22", b"hostname 203.0.113.10\nport 23",
                                   b"hostname 203.0.113.10\nport 22\nproxyjump jump-host"])
def test_ssh_alias_drift_refused_without_network_or_secret_error(output, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0, output, b"private-secret"))
    with pytest.raises(ContextError) as error:
        ssh_transport.verify_ssh_target("fixture", interface())
    assert "private-secret" not in str(error.value)


@pytest.mark.skipif(os.name != "nt", reason="Windows socket option")
@pytest.mark.parametrize("failure", ["none", "readback", "connect", "bind", "local_address"])
def test_socket_interface_network_order_and_no_default_fallback(monkeypatch, failure):
    calls = []
    class Socket:
        def settimeout(self, timeout): calls.append(("timeout", timeout))
        def setsockopt(self, *args): calls.append(("set", args))
        def getsockopt(self, *args): return 5 if failure == "readback" else 4
        def bind(self, address):
            calls.append(("bind", address))
            if failure == "bind": raise OSError("private socket detail")
        def connect(self, address):
            calls.append(("connect", address))
            if failure == "connect": raise OSError("private socket detail")
        def getsockname(self): return ("192.168.3.5" if failure == "local_address" else "192.168.3.4", 3456)
        def close(self): calls.append(("close",))
    instance = Socket()
    monkeypatch.setattr(socket, "socket", lambda *a: calls.append(("socket", a)) or instance)
    if failure == "none":
        assert ssh_transport.connect_interface(interface()) is instance
        assert ("set", (socket.IPPROTO_IP, 31, struct.pack("!I", 4))) in calls
        assert ("bind", ("192.168.3.4", 0)) in calls
    else:
        with pytest.raises((OSError, ContextError)):
            ssh_transport.connect_interface(interface())
        assert ("close",) in calls
    assert sum(call[0] == "socket" for call in calls) == 1


def test_binary_bridge_preserves_response_after_stdin_eof():
    left, right = socket.socketpair()
    left.settimeout(.02)
    right.settimeout(2)
    request, response = bytes(range(256)) * 1300, bytes(reversed(range(256))) * 1500
    received = bytearray()
    def peer():
        with right:
            while chunk := right.recv(65536):
                received.extend(chunk)
            right.sendall(response)
    worker = threading.Thread(target=peer)
    worker.start()
    output = io.BytesIO()
    ssh_transport.bridge(left, io.BytesIO(request), output, lifetime=3)
    worker.join(timeout=3)
    assert not worker.is_alive() and bytes(received) == request
    assert output.getvalue() == response


def test_bridge_bounded_without_parent_or_peer_response():
    left, right = socket.socketpair()
    left.settimeout(.01)
    started = time.monotonic()
    try:
        ssh_transport.bridge(left, io.BytesIO(b""), io.BytesIO(), lifetime=.1)
        assert time.monotonic() - started < 1
        assert left.fileno() == -1
    finally:
        right.close()


def test_effective_target_check_consumes_same_operation_deadline(tmp_path, monkeypatch):
    clock = iter([100, 102])
    monkeypatch.setattr(remote.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(remote, "ssh_command", lambda *_: ["ssh"])
    calls = []
    monkeypatch.setattr(remote, "fetch_request", lambda *a, **kw: calls.append(kw["timeout"]) or {})
    remote.fetch_config_request(config(tmp_path), "image-feed", {}, timeout=3)
    assert calls == [1]
    clock = iter([100, 104])
    monkeypatch.setattr(remote.time, "monotonic", lambda: next(clock))
    with pytest.raises(ContextError):
        remote.fetch_config_request(config(tmp_path), "feed", {}, timeout=3)
    assert calls == [1]


def test_configuration_preview_apply_ownership_and_byte_exact_rollback(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    original = json.dumps(config(tmp_path).model_dump(), indent=3).encode() + b"\n"
    path.write_bytes(original)
    monkeypatch.setattr(remote_transport, "verify_ssh_target", lambda *_: None)
    preview = remote_transport.update_transport(path, interface())
    assert not preview["apply"] and path.read_bytes() == original
    assert list(tmp_path.glob("*.transport-*")) == []
    with capture_lock(remote.paths(path)["lock"]):
        with pytest.raises(ContextError):
            remote_transport.update_transport(path, interface(), apply=True)
    assert path.read_bytes() == original
    applied = remote_transport.update_transport(path, interface(), apply=True)
    journal = Path(applied["journal"])
    assert Path(applied["backup"]).read_bytes() == original
    assert remote.load_settings(path).interface_transport == interface()
    assert not remote_transport.rollback_transport(path, journal)["apply"]
    changed = path.read_bytes()
    path.write_bytes(changed + b" ")
    with pytest.raises(ContextError):
        remote_transport.rollback_transport(path, journal, apply=True)
    path.write_bytes(changed)
    with capture_lock(remote.paths(path)["lock"]):
        with pytest.raises(ContextError):
            remote_transport.rollback_transport(path, journal, apply=True)
    assert remote_transport.rollback_transport(path, journal, apply=True)["changed"]
    assert path.read_bytes() == original
    assert not remote_transport.rollback_transport(path, journal, apply=True)["changed"]


def test_apply_failure_retains_prepared_journal_and_rollback(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    original = json.dumps(config(tmp_path).model_dump()).encode()
    path.write_bytes(original)
    monkeypatch.setattr(remote_transport, "verify_ssh_target", lambda *_: None)
    actual = remote_transport.atomic_json
    def fail(path, record):
        raise OSError("Failed replacement")
    monkeypatch.setattr(remote_transport, "atomic_json", fail)
    with pytest.raises(OSError):
        remote_transport.update_transport(path, interface(), apply=True)
    assert path.read_bytes() == original
    journal = next(p for p in tmp_path.glob("*.transport-*.json") if not str(p).endswith(".before.json"))
    assert json.loads(journal.read_text())["state"] == "prepared"
    monkeypatch.setattr(remote_transport, "atomic_json", actual)
    remote_transport.rollback_transport(path, journal, apply=True)
    assert path.read_bytes() == original


def test_cli_preview_has_no_output_or_file_partial_on_bad_option(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(config(tmp_path).model_dump()))
    monkeypatch.setattr(remote, "settings_path", lambda host: path)
    monkeypatch.setattr(remote_transport, "verify_ssh_target", lambda *_: None)
    runner = CliRunner()
    result = runner.invoke(app, ["context", "remote", "transport", "fixture", "--system", "--json"])
    assert result.exit_code == 0 and not json.loads(result.stdout)["apply"]
    result = runner.invoke(app, ["context", "remote", "transport", "fixture", "--json"])
    assert result.exit_code == 2 and set(json.loads(result.stdout)) == {"error"}
    result = runner.invoke(app, ["context", "remote", "transport", "fixture", "--system",
                                  "--interface-index", "4", "--json"])
    assert result.exit_code == 2 and set(json.loads(result.stdout)) == {"error"}
