"""Native acquisition beside the agent, durable journal, approved SSH pull delivery.

No provider authentication or new listener. Acknowledgements live on the receiver;
the sender never prunes history implicitly. Remote commands are fixed modules.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Literal
import uuid

from pydantic import Field, model_validator, ValidationError

from aegis.config.models import StrictModel
from aegis.context.models import NormalizedConversation
from aegis.context.native import NativeSessionAdapter, source_roots
from aegis.context.safety import ContextError, check_fields, checked_executable, checked_path
from aegis.context.startup import read_json, RUN_KEY
from aegis.context.store import SQLiteStore, default_store
from aegis.context.watch import atomic_json, capture_lock, spawn_local
from aegis.context.ssh_transport import InterfaceTransport, verify_ssh_target, proxy_command

MAX_PAGE = 4 * 1024 * 1024
ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

# Only these codes may leave the receiver; SSH stderr and exception values never do.
DELIVERY_FAILURE_CODES = frozenset({
    'ssh_target_unconfirmed', 'ssh_deadline', 'ssh_unavailable', 'ssh_timeout',
    'ssh_refused', 'ssh_network_unreachable', 'ssh_host_key_refused',
    'ssh_authentication_refused', 'ssh_interface_refused', 'ssh_peer_closed',
    'ssh_remote_module_unavailable', 'ssh_failed', 'response_too_large',
    'response_incomplete', 'response_invalid', 'source_validation_or_local_io',
    'transport_retirement_unknown',
})

# Original Popen/thread objects only; never adopt a PID or retry ambiguous effects.
_UNCERTAIN_REQUESTS = []


class DeliveryError(ContextError):
    def __init__(self, code):
        self.code = code if code in DELIVERY_FAILURE_CODES else 'ssh_failed'
        super().__init__('SSH delivery unavailable; remote buffer retained, no provider fallback')


def _ssh_failure_code(sample):
    sample = bytes(sample).lower()
    for code, markers in (
        ('ssh_timeout', (b'connection timed out', b'operation timed out')),
        ('ssh_refused', (b'connection refused',)),
        ('ssh_network_unreachable', (b'network is unreachable', b'no route to host')),
        ('ssh_host_key_refused', (b'host identification has changed', b'host key verification failed')),
        ('ssh_authentication_refused', (b'permission denied (publickey',)),
        ('ssh_interface_refused', (b'explicit ssh interface transport unavailable; no fallback',)),
        ('ssh_remote_module_unavailable', (b'no module named aegis',)),
        ('ssh_peer_closed', (b'connection closed', b'connection reset')),
    ):
        if any(marker in sample for marker in markers):
            return code
    return 'ssh_failed'


def now():
    return datetime.now(timezone.utc).isoformat()


class RelayEvent(StrictModel):
    seq: int = Field(ge=1, strict=True)
    record: NormalizedConversation

    @model_validator(mode="after")
    def native_origin(self):
        if self.record.adapter not in {"codex", "claude-code"} or not self.record.origin:
            raise ValueError("Native origin required")
        return self


class RelayPage(StrictModel):
    schema_version: Literal[1]
    feed_id: str
    head: int = Field(ge=0, strict=True)
    events: list[RelayEvent] = Field(max_length=128)
    capture: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def valid(self):
        uuid.UUID(self.feed_id)
        sequences = [e.seq for e in self.events]
        if sequences != sorted(set(sequences)) or any(s > self.head for s in sequences):
            raise ValueError("Invalid event order")
        check_fields(self.model_dump(mode="json"))
        return self


class RemoteConfig(StrictModel):
    schema_version: Literal[1] = 1
    host: str
    remote_python: str
    remote_store: str
    store: str
    interpreter: str
    interval: float = Field(default=5, ge=1, le=60)
    image_delivery: bool = False
    interface_transport: InterfaceTransport | None = None

    @model_validator(mode="after")
    def safe(self):
        if not ALIAS.fullmatch(self.host):
            raise ValueError("SSH alias required")
        for path in (self.remote_python, self.remote_store):
            p = PurePosixPath(path)
            if not p.is_absolute() or ".." in p.parts or any(c in path for c in "\r\n\0"):
                raise ValueError("Absolute remote paths required")
        if not Path(self.store).is_absolute() or not Path(self.interpreter).is_absolute():
            raise ValueError("Absolute local paths required")
        checked_path(Path(self.store))
        checked_executable(Path(self.interpreter))
        check_fields(self.model_dump())
        return self


def settings_path(host):
    if not ALIAS.fullmatch(host):
        raise ContextError("Use a concrete existing SSH host alias")
    return default_store().parent / ("remote-" + host + ".json")


def load_settings(path):
    try:
        return RemoteConfig.model_validate(read_json(path))
    except ValidationError:
        raise ContextError("Invalid remote delivery settings; values omitted") from None


def paths(path):
    path = checked_path(path)
    return {name: Path(str(path) + suffix) for name, suffix in (
        ("status", ".relay.json"), ("lock", ".relay.lock"), ("stop", ".relay.stop"),
        ("registration", ".registration.json"))}


def status(path):
    p = paths(path)["status"]
    if not p.exists():
        return {"state": "not_started"}
    result = read_json(p)
    if result.get("state") in {"running", "starting", "retrying"}:
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(result["heartbeat"])).total_seconds()
        except (KeyError, TypeError, ValueError):
            raise ContextError("Invalid delivery heartbeat; details omitted") from None
        if age > 90:
            result["state"] = "stale"
    return result


def ssh_command(config, mode="feed"):
    if mode not in {"feed", "image-feed", "image-chunk"}:
        raise ContextError("Unsupported SSH delivery operation")
    remote = shlex.join([config.remote_python, "-m", "aegis.context.remote", mode,
                         "--store", config.remote_store])
    command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1"]
    if config.interface_transport is not None:
        verify_ssh_target(config.host, config.interface_transport)
        command += ["-o", "ProxyCommand=" + proxy_command(config.interface_transport),
                    "-o", "ProxyJump=none", "-o", "ProxyUseFdpass=no", "-o", "AddressFamily=inet",
                    "-o", "Hostname=" + config.interface_transport.target_ipv4,
                    "-o", "Port=" + str(config.interface_transport.target_port),
                    "-o", "CanonicalizeHostname=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                    "-o", "ControlPersist=no", "-o", "ClearAllForwardings=yes",
                    "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
                    "-o", "ForkAfterAuthentication=no"]
    return command + [config.host, remote]


def fetch_page(config, after, *, timeout=25):
    return fetch_config_request(config, "feed", {"after": after}, timeout=timeout)


def fetch_config_request(config, mode, request, *, timeout=25):
    # Effective-target inspection is part of the same operation deadline.
    if not 0 < timeout <= 25:
        raise ContextError("SSH operation timeout must be within 25 seconds")
    started = time.monotonic()
    try:
        command = ssh_command(config) if mode == "feed" else ssh_command(config, mode)
    except ContextError:
        raise DeliveryError('ssh_target_unconfirmed') from None
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise DeliveryError('ssh_deadline')
    return fetch_request(command, request, timeout=remaining)


def fetch_request(command, request, *, timeout=25, deadline=None):
    """Bound time/stdout; retain only fixed failure codes from bounded stderr RAM."""
    if deadline is not None:
        return _fetch_deadline_request(command, request, timeout=timeout, deadline=deadline)
    process = None
    stderr_reader = None
    stderr_sample = bytearray()
    if not 0 < timeout <= 25:
        raise ContextError("SSH operation timeout must be within 25 seconds")
    parts, oversized = [], threading.Event()
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        def read_stderr():
            try:
                while chunk := process.stderr.read(1024):
                    remaining = 8192 - len(stderr_sample)
                    if remaining > 0:
                        stderr_sample.extend(chunk[:remaining])
            except (OSError, ValueError):
                pass
            finally:
                process.stderr.close()
        stderr_reader = threading.Thread(target=read_stderr, daemon=True)
        stderr_reader.start()
        def read():
            total = 0
            while chunk := process.stdout.read(65536):
                total += len(chunk)
                if total > MAX_PAGE:
                    oversized.set()
                    process.kill()
                    break
                parts.append(chunk)
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        process.stdin.write(json.dumps(request).encode("ascii"))
        process.stdin.close()
        process.wait(timeout=timeout)
        reader.join(timeout=2)
        stderr_reader.join(timeout=2)
        if oversized.is_set():
            raise DeliveryError('response_too_large')
        if reader.is_alive() or stderr_reader.is_alive():
            raise DeliveryError('response_incomplete')
        if process.returncode:
            raise DeliveryError(_ssh_failure_code(stderr_sample))
        # Duplicate fields are rejected before model validation.
        from aegis.context.adapters import load_json
        try:
            return load_json(b"".join(parts).decode("utf-8"))
        except (ContextError, UnicodeError, ValueError):
            raise DeliveryError('response_invalid') from None
    except subprocess.TimeoutExpired:
        raise DeliveryError('ssh_deadline') from None
    except OSError:
        raise DeliveryError('ssh_unavailable') from None
    finally:
        if process:
            if process.poll() is None:
                process.kill()
                process.wait()
            if stderr_reader:
                stderr_reader.join(timeout=2)
            stderr_sample.clear()
            for stream in (process.stdin, process.stdout):
                if stream:
                    stream.close()


def _fetch_deadline_request(command, request, *, timeout, deadline):
    """Opt-in single budget for input, response and original direct-child cleanup.

    Defaults above remain unchanged for acquisition. This does not prove remote
    rollback or descendant retirement. Blocking OS process creation/kernel I/O
    has no absolute cancellation SLA; unresolved ownership is retained as UNKNOWN.
    """
    started = time.monotonic()
    if (type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 120 or
        type(deadline) not in (int, float) or not math.isfinite(deadline) or not 0 < deadline-started <= 120):
        raise ContextError('Explicit SSH timeout/deadline must be finite and within 120 seconds')
    deadline = min(deadline, started+timeout)
    try:
        payload = json.dumps(request, ensure_ascii=True).encode('ascii')
    except (ValueError, TypeError, OverflowError):
        raise ContextError('SSH request cannot be serialized; values omitted') from None
    if len(payload) > MAX_PAGE:
        raise ContextError('SSH request exceeds bounded input size')
    reserve = min(2, (deadline-started)*.25)
    io_deadline = deadline-reserve
    owner = {'process': None, 'threads': [], 'parts': [], 'stderr': bytearray(),
             'oversized': threading.Event(), 'io_failed': threading.Event(),
             'discard_stderr': threading.Event(), 'unused_streams': []}
    failure = None
    def consume(stream, stderr=False):
        total = 0
        try:
            while chunk := stream.read(65536):
                if stderr:
                    left = max(0, 8192-len(owner['stderr']))
                    if not owner['discard_stderr'].is_set():
                        owner['stderr'].extend(chunk[:left])
                else:
                    total += len(chunk)
                    if total > MAX_PAGE:
                        owner['oversized'].set()
                        break
                    owner['parts'].append(chunk)
        except (OSError, ValueError):
            owner['io_failed'].set()
        finally:
            stream.close()
    def write(stream):
        try:
            view = memoryview(payload)
            while view:
                count = stream.write(view)
                if not count:
                    raise OSError()
                view = view[count:]
        except (OSError, ValueError):
            owner['io_failed'].set()
        finally:
            stream.close()
    try:
        if time.monotonic() >= io_deadline:
            raise DeliveryError('ssh_deadline')
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   bufsize=0, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        owner['process'] = process
        owner['unused_streams'] = [process.stdin, process.stdout, process.stderr]
        for target, arguments in ((consume,(process.stdout,)),(consume,(process.stderr,True)),(write,(process.stdin,))):
            thread = threading.Thread(target=target, args=arguments, daemon=True)
            thread.start()
            owner['threads'].append(thread)
            owner['unused_streams'].remove(arguments[0])
        while True:
            if owner['oversized'].is_set():
                raise DeliveryError('response_too_large')
            if process.poll() is not None and not any(thread.is_alive() for thread in owner['threads']):
                break
            left = io_deadline-time.monotonic()
            if left <= 0:
                raise DeliveryError('ssh_deadline')
            time.sleep(min(.01, left))
        if process.returncode:
            raise DeliveryError(_ssh_failure_code(owner['stderr']))
        if owner['io_failed'].is_set():
            raise DeliveryError('response_incomplete')
    except DeliveryError as error:
        failure = error
    except (OSError, RuntimeError):
        failure = DeliveryError('ssh_unavailable')
    finally:
        process = owner['process']
        if process is not None:
            for stream in owner['unused_streams']:
                stream.close()
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
                left = deadline-time.monotonic()
                if left > 0:
                    try:
                        process.wait(timeout=left)
                    except (subprocess.TimeoutExpired, OSError):
                        pass
            for thread in owner['threads']:
                thread.join(timeout=max(0, deadline-time.monotonic()))
            if process.poll() is None or any(thread.is_alive() for thread in owner['threads']):
                _UNCERTAIN_REQUESTS.append(owner)
                failure = DeliveryError('transport_retirement_unknown')
                failure.pending_owner = owner
        owner['discard_stderr'].set()
        owner['stderr'].clear()
    if failure is not None:
        raise failure from None
    from aegis.context.adapters import load_json
    try:
        if time.monotonic() >= deadline:
            raise DeliveryError('ssh_deadline')
        result = load_json(b''.join(owner['parts']).decode('utf-8'))
        if time.monotonic() >= deadline:
            raise DeliveryError('ssh_deadline')
        return result
    except DeliveryError:
        raise
    except (ContextError, UnicodeError, ValueError):
        raise DeliveryError('response_invalid') from None


def sync_once(config, *, transport=fetch_page, image_transport=None):
    store = SQLiteStore(Path(config.store))
    key = "ssh-relay:" + config.host + ":" + config.remote_store
    previous = store.capture_states().get(key, {})
    page = transport(config, previous.get("cursor", 0))
    result = store.receive_page(key, page)
    if config.image_delivery:
        from aegis.context.image_delivery import receive_step
        image_state = store.capture_states().get("images:" + key, {})
        def request(mode, payload):
            if image_transport:
                return image_transport(mode, payload)
            return fetch_config_request(config, mode, payload)
        try:
            image_page = request("image-feed", {"after": image_state.get("cursor", 0)})
            result["image_delivery"] = receive_step(store, key, image_page,
                fetch=lambda payload: request("image-chunk", payload))
        except (ContextError, OSError, ValueError):
            # An asset error must not turn successful text acquisition into a
            # failed transaction or erase a durable partial binary download.
            result["image_delivery"] = {"state": "warning",
                "detail": "Image delivery unavailable or invalid; partial bytes retained; text committed"}
    return result


def run_receiver(path, *, instance=None, duration=None):
    config = load_settings(path)
    p = paths(path)
    instance = instance or str(uuid.uuid4())
    result = {"state": "starting", "instance": instance, "pid": os.getpid(), "host": config.host,
              "started_at": now(), "heartbeat": now(), "failures": 0, "events_received": 0,
              "transport": {"mode": "explicit_windows_ipv4_interface" if config.interface_transport else "system_ssh",
                            "interface": config.interface_transport.model_dump() if config.interface_transport else None,
                            "actual_public_outbound": "unknown", "automatic_fallback": False}}
    started, retry = time.monotonic(), config.interval
    with capture_lock(p["lock"]):
        try:
            while duration is None or time.monotonic() - started < duration:
                if p["stop"].exists() and p["stop"].read_text() == instance:
                    break
                result["heartbeat"] = now()
                result.pop('next_attempt_at', None)
                atomic_json(p["status"], result)
                attempt_started = time.monotonic()
                try:
                    received = sync_once(config)
                    result.update(state="running", last_sync=received)
                    result.pop("error", None)
                    result.pop('failure_code', None)
                    result["events_received"] += received["events"]
                    # Leave a writer opportunity for live local captures during
                    # historical backfill; WAL keeps retrieval independent.
                    retry = 1 if (received["backlog_events"] or received.get("image_delivery", {}).get("backlog_events")) else config.interval
                except (ContextError, OSError, ValueError) as error:
                    result.update(state="retrying", failures=result["failures"] + 1,
                                  error="SSH delivery or source validation failed; buffer retained",
                                  failure_code=error.code if isinstance(error, DeliveryError) else 'source_validation_or_local_io')
                    retry = min(60, max(config.interval, retry * 2))
                result['last_attempt_seconds'] = round(time.monotonic() - attempt_started, 3)
                result['retry_seconds'] = retry
                result['next_attempt_at'] = (datetime.now(timezone.utc) + timedelta(seconds=retry)).isoformat()
                result["heartbeat"] = now()
                atomic_json(p["status"], result)
                # Poll the instance stop while backing off; never kill another process.
                deadline = time.monotonic() + retry
                while time.monotonic() < deadline:
                    if p["stop"].exists() and p["stop"].read_text() == instance:
                        return
                    time.sleep(min(0.2, max(0, deadline - time.monotonic())))
        finally:
            result.update(state="stopped", heartbeat=now())
            result.pop('next_attempt_at', None)
            atomic_json(p["status"], result)


def start_receiver(path, *, on_spawn=None):
    config = load_settings(path)
    try:
        with capture_lock(paths(path)["lock"]):
            pass
    except ContextError:
        return status(path) | {"already_running": True}
    instance = str(uuid.uuid4())
    process = spawn_local([config.interpreter, "-m", "aegis.context.remote", "receive", "--settings",
                           str(checked_path(path)), "--instance", instance])
    if on_spawn is not None:
        # The supervisor retains the actual child object before observing its
        # receipt. A startup timeout never licenses another spawn while it lives.
        on_spawn(instance, process)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        observed = status(path)
        if observed.get("instance") == instance and observed.get("state") in {"starting", "running", "retrying"}:
            return observed
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise ContextError("Remote receiver startup not confirmed")


def stop_receiver(path, *, expected_instance=None):
    observed = status(path)
    if expected_instance is not None and observed.get("instance") != expected_instance:
        return {"state": "instance_changed"}
    if observed.get("instance") and observed.get("state") in {"running", "starting", "retrying", "stale"}:
        paths(path)["stop"].write_text(observed["instance"], encoding="utf-8")
        return {"state": "stop_requested", "instance": observed["instance"]}
    return observed


def configure(host, remote_python, remote_store, *, store=None, path=None, apply=False, image_delivery=False):
    path = checked_path(path or settings_path(host))
    exe = Path(sys.executable)
    if os.name == "nt":
        exe = exe.with_name("pythonw.exe")
    config = RemoteConfig(host=host, remote_python=remote_python, remote_store=remote_store,
                          store=str(checked_path(store or default_store())), interpreter=str(exe), image_delivery=image_delivery)
    preview = {"apply": apply, "settings": str(path), "transport": "existing SSH; strict host key; batch mode",
               "host": host, "remote_store": remote_store, "image_delivery": image_delivery,
               "rollback": "aegis context remote stop " + host + " (disable --autostart separately)"}
    if not apply:
        return preview
    if path.exists():
        old = load_settings(path)
        if old != config:
            raise ContextError("Existing remote settings differ; stop and review before replacing them")
    else:
        atomic_json(path, config.model_dump())
    return preview | {"receiver": start_receiver(path)}


def logon(path, *, enable, apply=False):
    """Own HKCU value only, with exact saved command ownership and rollback."""
    if os.name != "nt":
        raise ContextError("Receiver logon integration requires Windows")
    from aegis.context.windows_registry import OwnedRegistry
    config = load_settings(path)
    name = "AegisRouteRemote_" + config.host
    command = subprocess.list2cmdline([config.interpreter, "-m", "aegis.context.remote", "receive",
                                      "--settings", str(checked_path(path))])
    if len(command) > 260:
        raise ContextError("Windows Run command exceeds 260 characters")
    p = paths(path)["registration"]
    owned = read_json(p).get("command") if p.exists() else None
    registry = OwnedRegistry()
    observed = registry.read(RUN_KEY, name)
    if observed is not None and observed != (owned, 1):
        raise ContextError("Foreign logon registration; refusing replacement/removal")
    result = {"apply": apply, "registration": name, "enable": enable,
              "rollback": "aegis context remote autostart " + config.host + " --disable --apply"}
    if apply:
        if enable:
            atomic_json(p, {"command": command})
            registry.write(RUN_KEY, command, name)
        elif observed is not None:
            registry.remove(RUN_KEY, name)
    return result


def agent_paths(store):
    base = checked_path(store)
    return {name: Path(str(base) + suffix) for name, suffix in (
        ("config", ".agent.json"), ("status", ".agent.status.json"), ("lock", ".agent.lock"), ("stop", ".agent.stop"))}


def agent_start(store, alias):
    if not ALIAS.fullmatch(alias):
        raise ContextError("Concrete SSH alias required")
    p = agent_paths(store)
    with capture_lock(p["lock"]):
        if not p["config"].exists():
            machine_id = str(uuid.uuid4())
            atomic_json(p["config"], {"machine_id": machine_id, "machine_name": socket.gethostname(),
                                      "runtime": "ssh", "namespace": "ssh:" + alias + ":" + machine_id,
                                      "sources": {provider: [str(r) for r in source_roots(provider)]
                                                  for provider in ("codex", "claude-code")}})
        SQLiteStore(store, journal=True).ingest([])
    instance = str(uuid.uuid4())
    process = spawn_local([sys.executable, "-m", "aegis.context.remote", "collect", "--store", str(store),
                           "--instance", instance])
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if p["status"].exists():
            observed = read_json(p["status"])
            if observed.get("instance") == instance:
                return observed
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise ContextError("Agent-side capture startup not confirmed")


def run_agent(store, *, instance=None, duration=None):
    if os.name != "nt":
        os.umask(0o077)
    p = agent_paths(store)
    config = read_json(p["config"])
    machine = {key: config[key] for key in ("machine_id", "machine_name", "runtime")}
    adapters = [NativeSessionAdapter(provider, [Path(r) for r in roots], namespace=config["namespace"], machine=machine)
                for provider, roots in config["sources"].items()]
    result = {"state": "starting", "instance": instance or str(uuid.uuid4()), "pid": os.getpid(),
              "machine": machine, "coverage": "native completed text and explicit user file/inline images; tools and other binary outputs excluded",
              "sources": config["sources"], "cycles": 0, "providers": {}, "network_requests": 0}
    if os.name != "nt" and threading.current_thread() is threading.main_thread():
        # systemd termination requests stop at a safe transaction boundary.
        signal.signal(signal.SIGTERM, lambda *_: p["stop"].write_text(result["instance"], encoding="utf-8"))
    started = time.monotonic()
    db = SQLiteStore(store, journal=True)
    with capture_lock(p["lock"]):
        try:
            while duration is None or time.monotonic() - started < duration:
                if p["stop"].exists() and p["stop"].read_text() == result["instance"]:
                    break
                result["heartbeat"] = now()
                atomic_json(p["status"], result)
                for adapter in adapters:
                    def progress(summary):
                        result["providers"][adapter.provider] = summary
                        result["heartbeat"] = now()
                        atomic_json(p["status"], result)
                    summary = adapter.incremental_sync(db, max_files=4, notify=progress)
                    result["providers"][adapter.provider] = summary
                    try:
                        summary["inline_image_backfill"] = adapter.incremental_image_backfill(db, max_files=4)
                    except (ContextError, OSError, ValueError):
                        summary["inline_image_backfill"] = {"state": "warning", "detail": "Image pass failed; text retained"}
                    from aegis.context.artifacts import capture_images
                    try:
                        summary["file_images"] = capture_images(db, source_machine=machine, namespace=config["namespace"])
                    except (ContextError, OSError, ValueError):
                        summary["file_images"] = {"state": "warning", "detail": "Source file image pass failed; text retained"}
                result.update(state="running", heartbeat=now(), cycles=result["cycles"] + 1)
                atomic_json(p["status"], result)
                time.sleep(2)
        except Exception as error:
            result.update(state="error", error_type=type(error).__name__)
            raise ContextError("Agent collector failed; sanitized status retained") from None
        finally:
            if result["state"] != "error":
                result["state"] = "stopped"
            result["heartbeat"] = now()
            atomic_json(p["status"], result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["feed", "image-feed", "image-chunk", "collect", "agent-start", "receive"])
    parser.add_argument("--store", type=Path)
    parser.add_argument("--settings", type=Path)
    parser.add_argument("--alias")
    parser.add_argument("--instance")
    args = parser.parse_args()
    if args.mode in {"feed", "image-feed", "image-chunk", "collect", "agent-start"} and args.store is None:
        parser.error("--store is required for this mode")
    if args.mode == "agent-start" and args.alias is None:
        parser.error("--alias is required for agent-start")
    if args.mode == "receive" and args.settings is None:
        parser.error("--settings is required for receive")
    try:
        if args.mode in {"feed", "image-feed", "image-chunk"}:
            request = sys.stdin.buffer.read(1025)
            from aegis.context.adapters import load_json
            request = load_json(request.decode("ascii"))
            if args.mode != "image-chunk" and set(request) != {"after"}:
                raise ContextError("Invalid relay request")
            source = SQLiteStore(args.store)
            if args.mode == "image-feed":
                from aegis.context.image_delivery import image_page
                page = image_page(source, request["after"])
            elif args.mode == "image-chunk":
                from aegis.context.image_delivery import image_chunk
                page = image_chunk(source, request)
            else:
                page = source.relay_page(request["after"])
                p = agent_paths(args.store)["status"]
                page["capture"] = read_json(p) if p.exists() else {"state": "not_started"}
                capture = page["capture"]
                if capture.get("state") in {"running", "starting"}:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(capture["heartbeat"])).total_seconds()
                    if age > 90:
                        capture["state"] = "stale"
            data = json.dumps(page, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(data) > MAX_PAGE:
                raise ContextError("Remote page exceeded response limit")
            sys.stdout.buffer.write(data)
        elif args.mode == "collect":
            run_agent(args.store, instance=args.instance)
        elif args.mode == "agent-start":
            if os.name != "nt":
                os.umask(0o077)
            print(json.dumps(agent_start(args.store, args.alias)))
        else:
            run_receiver(args.settings, instance=args.instance)
    except (ContextError, OSError, ValueError):
        print("Remote context operation failed; contents and credentials omitted", file=sys.stderr)
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
