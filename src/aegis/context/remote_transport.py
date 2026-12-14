"""Preview/apply/rollback for our receiver settings, never system routing."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

from aegis.context.remote import load_settings, paths
from aegis.context.safety import ContextError, checked_path, publish
from aegis.context.ssh_transport import verify_ssh_target
from aegis.context.startup import read_json
from aegis.context.watch import atomic_json, capture_lock


def digest(content):
    return hashlib.sha256(content).hexdigest()


def _restore_bytes(path, content):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        deadline = time.monotonic() + 1
        while True:
            try:
                os.replace(temporary, path)
                return
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def update_transport(path, transport, *, apply=False):
    path = checked_path(path)
    original = path.read_bytes()
    current = load_settings(path)
    updated = current.model_copy(update={"interface_transport": transport})
    if transport:
        verify_ssh_target(current.host, transport)
    preview = {"apply": apply, "settings": str(path), "host": current.host,
               "before_sha256": digest(original),
               "before": current.interface_transport.model_dump() if current.interface_transport else None,
               "after": transport.model_dump() if transport else None,
               "automatic_fallback": False, "system_network_mutations": 0,
               "approved_adapter_selection": bool(transport and transport.approved_interface_guids),
               "receiver_lifecycle": "Stop this receiver before apply; start it after review",
               "rollback": "Use transport-rollback with the returned owned journal while receiver is stopped"}
    if not apply or current == updated:
        return preview | {"changed": current != updated}
    with capture_lock(paths(path)["lock"]):
        if path.read_bytes() != original:
            raise ContextError("Receiver settings changed during preview; refusing replacement")
        identity = str(uuid.uuid4())
        base = Path(str(path) + ".transport-" + identity)
        backup = Path(str(base) + ".before.json")
        journal = Path(str(base) + ".json")
        content = json.dumps(updated.model_dump(), ensure_ascii=False).encode("utf-8")
        publish(backup, original)
        record = {"schema_version": 1, "id": identity, "settings": str(path),
                  "before_sha256": digest(original), "after_sha256": digest(content),
                  "state": "prepared"}
        publish(journal, json.dumps(record).encode("utf-8"))
        # Both old bytes and intended hash are durable before the replacement.
        atomic_json(path, updated.model_dump())
        record["state"] = "applied"
        atomic_json(journal, record)
    return preview | {"changed": True, "journal": str(journal), "backup": str(backup)}


def rollback_transport(path, journal, *, apply=False):
    path, journal = checked_path(path), checked_path(journal)
    record = read_json(journal)
    try:
        identity = str(uuid.UUID(record["id"]))
        expected = Path(str(path) + ".transport-" + identity + ".json")
        if (record["schema_version"] != 1 or record["settings"] != str(path)
                or journal != expected or record["state"] not in {"prepared", "applied", "rolled_back"}):
            raise ValueError()
        backup = checked_path(Path(str(path) + ".transport-" + identity + ".before.json"))
        original = backup.read_bytes()
        load_settings(backup)
        if digest(original) != record["before_sha256"]:
            raise ValueError()
        current_hash = digest(path.read_bytes())
        if current_hash not in {record["before_sha256"], record["after_sha256"]}:
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise ContextError("Transport rollback ownership/hash validation failed; values omitted") from None
    preview = {"apply": apply, "settings": str(path), "journal": str(journal),
               "system_network_mutations": 0, "changed": False}
    if not apply:
        return preview
    with capture_lock(paths(path)["lock"]):
        if digest(path.read_bytes()) != current_hash:
            raise ContextError("Receiver settings changed; rollback refused")
        if current_hash != record["before_sha256"]:
            # Preserve byte-exact old configuration, not a new serialization.
            _restore_bytes(path, original)
            preview["changed"] = True
        record["state"] = "rolled_back"
        atomic_json(journal, record)
    return preview
