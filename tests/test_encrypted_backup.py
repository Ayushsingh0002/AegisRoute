from pathlib import Path
import secrets
import shutil

import pytest

from aegis.context.backup import make_backup
from aegis.context import encrypted_backup as eb
from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore


def _make_sample_store(tmp_path: Path) -> tuple[Path, Path]:
    store_path = tmp_path / "context.sqlite3"
    store = SQLiteStore(store_path)
    store.ingest([
        NormalizedConversation(
            adapter="codex",
            namespace="local",
            provider="codex",
            source_ref="codex-session:s1",
            conversation=Conversation(
                id="s1",
                title="Encrypted backup check",
                messages=[Message(id="m1", role="user", text="AegisRoute encrypted off-device backup verification phrase")],
            ),
        )
    ])
    bk_dir = tmp_path / "backups"
    res = make_backup(store_path, bk_dir, keep=3)
    return store_path, Path(res["output"])


def test_encrypt_decrypt_and_full_restore_roundtrip(tmp_path):
    _, zip_path = _make_sample_store(tmp_path)
    key = secrets.token_bytes(32)
    enc_path = tmp_path / "backup.zip.aegisenc"

    enc = eb.encrypt_backup_zip(zip_path, enc_path, key, chunk_size=4096)
    assert enc["encrypted"] is True
    assert enc_path.is_file()
    assert b"verification phrase" not in enc_path.read_bytes()

    restored_db = tmp_path / "restored.sqlite3"
    res = eb.restore_encrypted_backup(enc_path, restored_db, key=key)
    assert res["restored"] is True and res["encrypted"] is True
    assert SQLiteStore(restored_db).query("verification phrase")["results"]


def test_wrong_key_tampering_and_truncation_rejected(tmp_path):
    _, zip_path = _make_sample_store(tmp_path)
    key = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)
    enc_path = tmp_path / "backup.zip.aegisenc"
    eb.encrypt_backup_zip(zip_path, enc_path, key, chunk_size=4096)

    with pytest.raises(ContextError, match="key ID mismatch"):
        eb.decrypt_backup_zip(enc_path, tmp_path / "out1.zip", wrong_key)

    raw = bytearray(enc_path.read_bytes())
    raw[-10] ^= 0xFF
    tampered = tmp_path / "tampered.aegisenc"
    tampered.write_bytes(bytes(raw))
    with pytest.raises(ContextError, match="authentication failed"):
        eb.decrypt_backup_zip(tampered, tmp_path / "out2.zip", key)

    truncated = tmp_path / "truncated.aegisenc"
    truncated.write_bytes(enc_path.read_bytes()[:-32])
    with pytest.raises(ContextError):
        eb.decrypt_backup_zip(truncated, tmp_path / "out3.zip", key)


def test_dpapi_key_roundtrip_on_windows(tmp_path):
    key_file = tmp_path / "key.dpapi"
    k1, p1, created1 = eb.load_or_create_key(key_file)
    assert created1 is True and p1 == key_file and len(k1) == 32
    k2, p2, created2 = eb.load_or_create_key(key_file)
    assert created2 is False and k2 == k1
    rec_file = tmp_path / "recovery.key"
    eb.export_recovery_key(rec_file, key_path=key_file)
    assert eb.load_recovery_key(rec_file) == k1


def test_offdevice_gdrive_multipart_upload_and_restore_flow(tmp_path, monkeypatch):
    store_path, zip_path = _make_sample_store(tmp_path)
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path / "data"))
    key_file = tmp_path / "key.dpapi"
    receipt_file = tmp_path / "receipt.json"
    folders: dict[str, dict] = {}
    children: dict[str, list[dict]] = {}
    files: dict[str, Path] = {}
    seq = {"n": 0}

    def next_id(prefix: str) -> str:
        seq["n"] += 1
        return f"{prefix}-{seq['n']}"

    def fake_gdrive(args, timeout=900):
        cmd = args[:2]
        if cmd == ["readonly", "search"]:
            name = args[args.index("--name-exact") + 1]
            matches = [f for f in folders.values() if f["name"] == name and f["parent"] is None]
            return {"files": matches}
        if cmd == ["mutate", "mkdir"]:
            name = args[2]
            parent = args[args.index("--parent") + 1] if "--parent" in args else None
            fid = next_id("folder")
            item = {"id": fid, "name": name, "mimeType": "application/vnd.google-apps.folder", "parent": parent}
            folders[fid] = item
            children.setdefault(fid, [])
            if parent is not None:
                children.setdefault(parent, []).append(item)
            return "Created folder " + name  # mimic real gdrive CLI text output
        if cmd == ["mutate", "upload"]:
            src = Path(args[2])
            parent = args[args.index("--parent") + 1]
            fid = next_id("file")
            stored = tmp_path / f"drive_{fid}_{src.name}"
            shutil.copyfile(src, stored)
            files[fid] = stored
            item = {"id": fid, "name": src.name, "mimeType": "application/octet-stream"}
            children.setdefault(parent, []).append(item)
            return {"id": fid, "name": src.name}
        if cmd == ["readonly", "permissions"]:
            return [{"id": "p1", "type": "user", "role": "owner"}]
        if cmd == ["readonly", "ls"]:
            return list(children.get(args[2], []))
        if cmd == ["readonly", "download"]:
            fid = args[2]
            out = Path(args[args.index("--out") + 1])
            shutil.copyfile(files[fid], out)
            return ""
        raise AssertionError(f"Unexpected gdrive args: {args}")

    receipt = eb.upload_and_verify_offdevice(
        store=store_path,
        source_zip=zip_path,
        part_bytes=1024,
        key_path=key_file,
        receipt_path=receipt_file,
        gdrive_runner=fake_gdrive,
        verify_restore=True,
        query_term="verification phrase",
    )
    assert receipt["uploaded"] is True
    assert receipt["restore_verified"] is True
    assert receipt["private_only_verified"] is True
    assert receipt["part_count"] >= 2
    assert receipt["query_hits"] == 1
    assert receipt_file.is_file()

    # Also test direct multi-part restore helper independently
    standalone_db = tmp_path / "standalone-restored.sqlite3"
    restored = eb.restore_from_gdrive_folder(
        receipt["drive_backup_folder_id"],
        standalone_db,
        key_path=key_file,
        gdrive_runner=fake_gdrive,
    )
    assert restored["part_count"] == receipt["part_count"]
    assert SQLiteStore(standalone_db).query("verification phrase")["results"]


def test_run_gdrive_retries_transient_502(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(eb.time, "sleep", lambda _s: None)
    monkeypatch.setattr("shutil.which", lambda _name: "C:/fake/gdrive.cmd")

    class FakeProc:
        def __init__(self, rc, stdout="", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(*_args, **_kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeProc(1, stderr="googleapi: got HTTP response code 502: Bad Gateway")
        if calls["n"] == 2:
            return FakeProc(1, stderr="googleapi: Error 403: Quota exceeded for quota metric 'Queries' and limit 'Requests per minute'")
        return FakeProc(0, stdout='{"ok": true}')

    monkeypatch.setattr(eb.subprocess, "run", fake_run)
    res = eb._run_gdrive(["readonly", "about", "--json"], retries=4)
    assert res == {"ok": True}
    assert calls["n"] == 3
