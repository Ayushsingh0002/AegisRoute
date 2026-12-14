"""Streaming AES-256-GCM encrypted SQLite backups with optional off-device sync."""
from __future__ import annotations

import base64
import ctypes as C
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import time
import zipfile

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - optional [crypto] extra
    InvalidTag = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]

from aegis.context.backup import local_path, make_backup, read_manifest, restore_backup
from aegis.context.safety import ContextError, publish
from aegis.context.store import SQLiteStore, data_directory, default_store

MAGIC = b"AEGISENC1\n"
FORMAT = "aegis-encrypted-backup-v1"
MULTIPART_FORMAT = "aegis-drive-multipart-v1"
CHUNK_SIZE = 1024 * 1024
DEFAULT_PART_BYTES = 64 * 1024 * 1024
MAX_HEADER_BYTES = 65536
CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _require_crypto():
    if AESGCM is None or InvalidTag is None:
        raise ContextError("Encrypted backups require the optional 'cryptography' package (pip install 'aegis-route[crypto]')")


def default_key_path() -> Path:
    suffix = "backup-key.dpapi" if os.name == "nt" else "backup-key.b64"
    return Path.home() / ".aegisroute-private" / suffix


def default_offdevice_receipt() -> Path:
    return data_directory() / "backups" / "offdevice-latest.json"


def _posix_protect(secret: bytes) -> bytes:
    return base64.urlsafe_b64encode(secret) + b"\n"


def _posix_unprotect(blob: bytes) -> bytes:
    try:
        return base64.urlsafe_b64decode(blob.strip())
    except ValueError:
        raise ContextError("Invalid stored backup key encoding") from None


def dpapi_protect(secret: bytes) -> bytes:
    if os.name != "nt":
        raise ContextError("Windows DPAPI key protection requires Windows")
    from ctypes import wintypes as W

    class _DataBlob(C.Structure):
        _fields_ = [("cbData", W.DWORD), ("pbData", C.POINTER(C.c_ubyte))]

    crypt32 = C.WinDLL("crypt32.dll", use_last_error=True)
    kernel32 = C.WinDLL("kernel32.dll", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [C.POINTER(_DataBlob), C.c_wchar_p, C.c_void_p, C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(_DataBlob)]
    crypt32.CryptProtectData.restype = W.BOOL
    kernel32.LocalFree.argtypes = [C.c_void_p]
    kernel32.LocalFree.restype = C.c_void_p

    buf = (C.c_ubyte * len(secret)).from_buffer_copy(secret)
    in_blob = _DataBlob(len(secret), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptProtectData(C.byref(in_blob), "AegisRoute Backup Key", None, None, None, CRYPTPROTECT_UI_FORBIDDEN, C.byref(out_blob)):
        raise ContextError("DPAPI CryptProtectData failed")
    try:
        return C.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(blob: bytes) -> bytes:
    if os.name != "nt":
        raise ContextError("Windows DPAPI key unprotection requires Windows")
    from ctypes import wintypes as W

    class _DataBlob(C.Structure):
        _fields_ = [("cbData", W.DWORD), ("pbData", C.POINTER(C.c_ubyte))]

    crypt32 = C.WinDLL("crypt32.dll", use_last_error=True)
    kernel32 = C.WinDLL("kernel32.dll", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [C.POINTER(_DataBlob), C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(_DataBlob)]
    crypt32.CryptUnprotectData.restype = W.BOOL
    kernel32.LocalFree.argtypes = [C.c_void_p]
    kernel32.LocalFree.restype = C.c_void_p

    buf = (C.c_ubyte * len(blob)).from_buffer_copy(blob)
    in_blob = _DataBlob(len(blob), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptUnprotectData(C.byref(in_blob), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, C.byref(out_blob)):
        raise ContextError("DPAPI CryptUnprotectData failed")
    try:
        return C.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def key_id_of(key: bytes) -> str:
    if len(key) != 32:
        raise ContextError("AES-256 backup key must be exactly 32 bytes")
    return hashlib.sha256(key).hexdigest()[:16]


def load_or_create_key(key_path: Path | None = None, *, protect=None, unprotect=None) -> tuple[bytes, Path, bool]:
    if protect is None:
        protect = dpapi_protect if os.name == "nt" else _posix_protect
    if unprotect is None:
        unprotect = dpapi_unprotect if os.name == "nt" else _posix_unprotect
    path = local_path(key_path or default_key_path())
    if path.is_file():
        raw = unprotect(path.read_bytes())
        if len(raw) != 32:
            raise ContextError("Stored backup key has invalid length")
        return raw, path, False
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    protected = protect(key)
    publish(path, protected)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return key, path, True


def load_recovery_key(recovery_key_file: Path) -> bytes:
    path = local_path(recovery_key_file)
    text = path.read_text(encoding="utf-8").strip()
    try:
        key = base64.urlsafe_b64decode(text.encode("ascii"))
    except ValueError:
        raise ContextError("Invalid recovery key encoding") from None
    if len(key) != 32:
        raise ContextError("Recovery key must decode to 32 bytes")
    return key


def export_recovery_key(output_path: Path, *, key_path: Path | None = None, protect=None, unprotect=None) -> dict:
    key, kp, _ = load_or_create_key(key_path, protect=protect, unprotect=unprotect)
    out = local_path(output_path)
    publish(out, (base64.urlsafe_b64encode(key).decode("ascii") + "\n").encode("ascii"))
    return {"exported": True, "output": str(out), "key_id": key_id_of(key), "key_store": str(kp)}


def _chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    prefix = base_nonce[:8]
    tail = (int.from_bytes(base_nonce[8:], "big") + index) & 0xFFFFFFFF
    return prefix + struct.pack(">I", tail)


def _chunk_aad(header_digest: bytes, index: int, is_final: bool) -> bytes:
    return header_digest + struct.pack(">IB", index, 1 if is_final else 0)


def encrypt_backup_zip(zip_path: Path, output_path: Path, key: bytes, *, chunk_size: int = CHUNK_SIZE) -> dict:
    """Encrypt a verified plaintext backup ZIP into a streaming AES-256-GCM .aegisenc archive."""
    _require_crypto()
    if len(key) != 32:
        raise ContextError("AES-256 key must be 32 bytes")
    if not 4096 <= chunk_size <= 16 * 1024 * 1024:
        raise ContextError("Invalid chunk size")
    zip_path = local_path(zip_path)
    output_path = local_path(output_path)
    if not zip_path.is_file():
        raise ContextError("Plaintext backup ZIP not found")
    if output_path.exists():
        raise ContextError("Encrypted output already exists; refusing overwrite")

    with zipfile.ZipFile(zip_path) as zf:
        manifest = read_manifest(zf)

    sha_plain = hashlib.sha256()
    plain_bytes = 0
    with zip_path.open("rb") as fh:
        while block := fh.read(1024 * 1024):
            sha_plain.update(block)
            plain_bytes += len(block)

    base_nonce = os.urandom(12)
    header = {
        "format": FORMAT,
        "schema_version": 1,
        "cipher": "AES-256-GCM",
        "chunk_size": chunk_size,
        "key_id": key_id_of(key),
        "base_nonce_b64": base64.b64encode(base_nonce).decode("ascii"),
        "plaintext_sha256": sha_plain.hexdigest(),
        "plaintext_bytes": plain_bytes,
        "source_identity": manifest["source_identity"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "database_counts": manifest["database"]["counts"],
        "database_sha256": manifest["database"]["sha256"],
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    header_digest = hashlib.sha256(header_bytes).digest()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    aead = AESGCM(key)
    sha_cipher = hashlib.sha256()

    with tempfile.NamedTemporaryFile(dir=output_path.parent, prefix=".aegis-enc-", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with zip_path.open("rb") as src, tmp_path.open("wb") as dst:
            preamble = MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
            dst.write(preamble)
            sha_cipher.update(preamble)

            index = 0
            pending = src.read(chunk_size)
            while True:
                nxt = src.read(chunk_size)
                is_final = len(nxt) == 0
                nonce = _chunk_nonce(base_nonce, index)
                aad = _chunk_aad(header_digest, index, is_final)
                ct = aead.encrypt(nonce, pending, aad)
                frame_hdr = struct.pack(">IB", len(ct), 1 if is_final else 0)
                dst.write(frame_hdr)
                dst.write(ct)
                sha_cipher.update(frame_hdr)
                sha_cipher.update(ct)
                index += 1
                if is_final:
                    break
                pending = nxt
            dst.flush()
            os.fsync(dst.fileno())
        os.link(tmp_path, output_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "encrypted": True,
        "output": str(output_path),
        "ciphertext_bytes": output_path.stat().st_size,
        "ciphertext_sha256": sha_cipher.hexdigest(),
        "header": header,
    }


def decrypt_backup_zip(encrypted_path: Path, output_zip: Path, key: bytes) -> dict:
    """Decrypt and authenticate a streaming AES-256-GCM .aegisenc archive into a ZIP."""
    _require_crypto()
    if len(key) != 32:
        raise ContextError("AES-256 key must be 32 bytes")
    encrypted_path = local_path(encrypted_path)
    output_zip = local_path(output_zip)
    if not encrypted_path.is_file():
        raise ContextError("Encrypted backup file not found")
    if output_zip.exists():
        raise ContextError("Decrypted ZIP output exists; refusing overwrite")

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    aead = AESGCM(key)
    with tempfile.NamedTemporaryFile(dir=output_zip.parent, prefix=".aegis-dec-", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with encrypted_path.open("rb") as src, tmp_path.open("wb") as dst:
            magic = src.read(len(MAGIC))
            if magic != MAGIC:
                raise ContextError("Unrecognized encrypted backup magic")
            hlen_raw = src.read(4)
            if len(hlen_raw) != 4:
                raise ContextError("Truncated encrypted backup header length")
            hlen = struct.unpack(">I", hlen_raw)[0]
            if not 0 < hlen <= MAX_HEADER_BYTES:
                raise ContextError("Encrypted backup header exceeds limit")
            header_bytes = src.read(hlen)
            if len(header_bytes) != hlen:
                raise ContextError("Truncated encrypted backup header")
            header = json.loads(header_bytes.decode("utf-8"))
            if header.get("format") != FORMAT or header.get("cipher") != "AES-256-GCM":
                raise ContextError("Unsupported encrypted backup format")
            if header.get("key_id") != key_id_of(key):
                raise ContextError("Backup key ID mismatch; wrong key")
            base_nonce = base64.b64decode(header["base_nonce_b64"])
            if len(base_nonce) != 12:
                raise ContextError("Invalid base nonce length")
            header_digest = hashlib.sha256(header_bytes).digest()

            sha_plain = hashlib.sha256()
            written = 0
            index = 0
            saw_final = False
            while True:
                fhdr = src.read(5)
                if not fhdr:
                    break
                if len(fhdr) != 5 or saw_final:
                    raise ContextError("Truncated or trailing data in encrypted backup")
                ct_len, flag = struct.unpack(">IB", fhdr)
                if flag not in (0, 1) or ct_len < 16 or ct_len > 32 * 1024 * 1024:
                    raise ContextError("Invalid encrypted chunk frame")
                ct = src.read(ct_len)
                if len(ct) != ct_len:
                    raise ContextError("Truncated encrypted chunk payload")
                is_final = flag == 1
                nonce = _chunk_nonce(base_nonce, index)
                aad = _chunk_aad(header_digest, index, is_final)
                try:
                    pt = aead.decrypt(nonce, ct, aad)
                except InvalidTag:
                    raise ContextError("Encrypted backup authentication failed (tampered or wrong key)") from None
                dst.write(pt)
                sha_plain.update(pt)
                written += len(pt)
                index += 1
                if is_final:
                    saw_final = True
            if not saw_final:
                raise ContextError("Encrypted backup truncated before final chunk")
            if written != header.get("plaintext_bytes") or sha_plain.hexdigest() != header.get("plaintext_sha256"):
                raise ContextError("Decrypted backup digest or size mismatch")
            dst.flush()
            os.fsync(dst.fileno())
        os.link(tmp_path, output_zip)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {"decrypted": True, "output": str(output_zip), "header": header}


def restore_encrypted_backup(encrypted_path: Path, destination_sqlite: Path, *, key: bytes | None = None, key_path: Path | None = None, recovery_key_file: Path | None = None, timeout: int = 300) -> dict:
    """Decrypt .aegisenc and run full verified SQLite restore into a brand-new file."""
    destination_sqlite = local_path(destination_sqlite)
    if destination_sqlite.exists():
        raise ContextError("Restore destination exists; live store is never overwritten")
    if key is None:
        if recovery_key_file is not None:
            key = load_recovery_key(recovery_key_file)
        else:
            key, _, _ = load_or_create_key(key_path)
    with tempfile.TemporaryDirectory(prefix=".aegis-enc-restore-", dir=destination_sqlite.parent) as tmp:
        zip_out = Path(tmp) / "decrypted.zip"
        dec = decrypt_backup_zip(encrypted_path, zip_out, key)
        res = restore_backup(zip_out, destination_sqlite, timeout=timeout)
    return {
        "restored": True,
        "encrypted": True,
        "output": str(destination_sqlite),
        "header": dec["header"],
        "manifest": res["manifest"],
        "existing_store_overwritten": False,
    }


_TRANSIENT_GDRIVE_MARKERS = ("502", "503", "504", "429", "bad gateway", "gateway", "timed out", "connection", "eof", "rate limit")
_QUOTA_GDRIVE_MARKERS = ("quota exceeded", "requests per minute", "ratelimitexceeded", "userratelimitexceeded")


def _run_gdrive(args: list[str], *, timeout: int = 900, retries: int = 6) -> dict | list | str:
    import shutil
    exe = shutil.which("gdrive")
    if not exe:
        raise ContextError("gdrive CLI not found on PATH; initialize gdrive skill first")
    last_err = ""
    for attempt in range(retries):
        try:
            proc = subprocess.run(
                [exe, *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired as exc:
            last_err = f"timeout after {exc.timeout}s"
            if attempt + 1 < retries:
                time.sleep(min(60, 2 ** (attempt + 1)))
                continue
            raise ContextError(f"gdrive command timed out ({' '.join(args[:2])}): {last_err}") from exc

        if proc.returncode == 0:
            out = proc.stdout.strip()
            if "--json" in args and out and out[0] in "{[":
                try:
                    return json.loads(out)
                except ValueError:
                    pass
            return out

        stderr = proc.stderr.strip()
        stdout = proc.stdout.strip()
        msg = stderr or stdout or f"exit {proc.returncode}"
        last_err = msg[:300]
        lowered = msg.lower()
        is_quota = any(marker in lowered for marker in _QUOTA_GDRIVE_MARKERS)
        is_transient = is_quota or any(marker in lowered for marker in _TRANSIENT_GDRIVE_MARKERS)
        if attempt + 1 < retries and is_transient:
            delay = 65 if is_quota else min(60, 2 ** (attempt + 1))
            time.sleep(delay)
            continue
        raise ContextError(f"gdrive command failed ({' '.join(args[:2])}): {last_err}")
    raise ContextError(f"gdrive command failed ({' '.join(args[:2])}): {last_err}")


def _extract_items(payload) -> list[dict]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in ("files", "items", "results"):
            if isinstance(payload.get(k), list):
                return payload[k]
    return []


def _find_drive_folder(gdrive_runner, folder_name: str, *, parent_id: str | None = None) -> str | None:
    if parent_id is not None:
        listed = _extract_items(gdrive_runner(["readonly", "ls", parent_id, "--json"]))
    else:
        listed = _extract_items(
            gdrive_runner(["readonly", "search", "--name-exact", folder_name, "--type", "folder", "--json"])
        )
    folders = [
        item for item in listed
        if item.get("name") == folder_name and "folder" in str(item.get("mimeType", "")).lower() and not item.get("trashed")
    ]
    return folders[0]["id"] if folders else None


def _ensure_drive_folder(gdrive_runner, folder_name: str, *, parent_id: str | None = None) -> str:
    folder_id = _find_drive_folder(gdrive_runner, folder_name, parent_id=parent_id)
    if folder_id:
        return folder_id
    cmd = ["mutate", "mkdir", folder_name]
    if parent_id is not None:
        cmd.extend(["--parent", parent_id])
    cmd.append("--json")
    created = gdrive_runner(cmd)
    if isinstance(created, dict) and created.get("id"):
        return created["id"]
    folder_id = _find_drive_folder(gdrive_runner, folder_name, parent_id=parent_id)
    if not folder_id:
        raise ContextError(f"Unable to resolve created Google Drive folder ID for {folder_name}")
    return folder_id


def _assert_private_permissions(gdrive_runner, file_id: str) -> None:
    perms = gdrive_runner(["readonly", "permissions", file_id, "--json"])
    perm_items = perms if isinstance(perms, list) else (perms.get("permissions", []) if isinstance(perms, dict) else [])
    if any(p.get("type") == "anyone" for p in perm_items if isinstance(p, dict)):
        raise ContextError(f"Drive item {file_id} unexpectedly has public 'anyone' permission")


def _upload_file_to_folder(gdrive_runner, src_path: Path, parent_id: str, *, timeout: int = 900) -> str:
    uploaded = gdrive_runner(["mutate", "upload", str(src_path), "--parent", parent_id, "--json"], timeout=timeout)
    file_id = uploaded.get("id") if isinstance(uploaded, dict) else None
    if file_id:
        return file_id
    listed = _extract_items(gdrive_runner(["readonly", "ls", parent_id, "--json"]))
    matches = [
        item for item in listed
        if item.get("name") == src_path.name and not item.get("trashed")
    ]
    if not matches:
        raise ContextError(f"Unable to resolve uploaded file ID for {src_path.name}")
    return matches[0]["id"]


def restore_from_gdrive_folder(
    backup_folder_id: str,
    destination_sqlite: Path,
    *,
    key: bytes | None = None,
    key_path: Path | None = None,
    recovery_key_file: Path | None = None,
    gdrive_runner=_run_gdrive,
    timeout: int = 900,
) -> dict:
    """Download a multi-part encrypted backup from Google Drive, verify every part, and restore to SQLite."""
    listed = _extract_items(gdrive_runner(["readonly", "ls", backup_folder_id, "--json"]))
    by_name = {
        str(item.get("name")): item
        for item in listed
        if item.get("id") and not item.get("trashed")
    }
    manifest_item = by_name.get("manifest.json")
    if not manifest_item:
        raise ContextError(f"manifest.json not found in Google Drive backup folder {backup_folder_id}")

    with tempfile.TemporaryDirectory(prefix="aegis-drive-restore-") as tmp:
        tmp_dir = Path(tmp)
        manifest_path = tmp_dir / "manifest.json"
        gdrive_runner(["readonly", "download", manifest_item["id"], "--out", str(manifest_path)], timeout=timeout)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("format") != MULTIPART_FORMAT:
            raise ContextError(f"Unsupported multi-part backup manifest format: {manifest.get('format')!r}")

        combined_path = tmp_dir / "combined.aegisenc"
        full_sha = hashlib.sha256()
        total_bytes = 0
        with combined_path.open("wb") as out_fh:
            for part in manifest.get("parts", []):
                pname = str(part["name"])
                pid = part.get("file_id") or (by_name.get(pname) or {}).get("id")
                if not pid:
                    raise ContextError(f"Missing Google Drive file ID for backup part {pname}")
                part_path = tmp_dir / pname
                gdrive_runner(["readonly", "download", pid, "--out", str(part_path)], timeout=timeout)
                part_sha = hashlib.sha256()
                part_len = 0
                with part_path.open("rb") as p_fh:
                    while buf := p_fh.read(CHUNK_SIZE):
                        part_sha.update(buf)
                        full_sha.update(buf)
                        out_fh.write(buf)
                        part_len += len(buf)
                if part_len != int(part["bytes"]):
                    raise ContextError(f"Downloaded part {pname} size mismatch: {part_len} != {part['bytes']}")
                if part_sha.hexdigest() != part["sha256"]:
                    raise ContextError(f"Downloaded part {pname} SHA-256 mismatch")
                total_bytes += part_len
                part_path.unlink(missing_ok=True)

        if total_bytes != int(manifest["ciphertext_bytes"]):
            raise ContextError("Downloaded multi-part ciphertext total byte length mismatch")
        if full_sha.hexdigest() != manifest["ciphertext_sha256"]:
            raise ContextError("Downloaded Google Drive ciphertext SHA-256 mismatch")

        restored = restore_encrypted_backup(
            combined_path,
            destination_sqlite,
            key=key,
            key_path=key_path,
            recovery_key_file=recovery_key_file,
            timeout=300,
        )
        restored["drive_backup_folder_id"] = backup_folder_id
        restored["part_count"] = len(manifest.get("parts", []))
        return restored


def upload_and_verify_offdevice(
    *,
    store: Path | None = None,
    source_zip: Path | None = None,
    folder_name: str = "AegisRoute-Backups",
    keep_remote: int = 3,
    part_bytes: int = DEFAULT_PART_BYTES,
    key_path: Path | None = None,
    receipt_path: Path | None = None,
    gdrive_runner=_run_gdrive,
    verify_restore: bool = True,
    query_term: str | None = None,
) -> dict:
    """Encrypt backup ZIP, upload chunked to private Google Drive folder, download back & verify full SQLite restore."""
    if part_bytes <= 0:
        raise ContextError("part_bytes must be positive")
    store_path = store or default_store()
    key, _, created_key = load_or_create_key(key_path)

    if source_zip is None:
        local_dir = data_directory() / "backups" / "full-store"
        res = make_backup(store_path, local_dir, keep=7, timeout=300)
        zip_path = Path(res["output"])
    else:
        zip_path = local_path(source_zip)

    enc_dir = data_directory() / "backups" / "encrypted"
    enc_dir.mkdir(parents=True, exist_ok=True)
    enc_name = zip_path.name + ".aegisenc"
    enc_path = enc_dir / enc_name
    if enc_path.exists():
        enc_name = zip_path.stem + "-" + datetime.now(timezone.utc).strftime("%H%M%S") + ".zip.aegisenc"
        enc_path = enc_dir / enc_name

    enc_info = encrypt_backup_zip(zip_path, enc_path, key)

    folder_id = _ensure_drive_folder(gdrive_runner, folder_name)
    _assert_private_permissions(gdrive_runner, folder_id)

    remote_folder_name = enc_name
    if _find_drive_folder(gdrive_runner, remote_folder_name, parent_id=folder_id):
        remote_folder_name = zip_path.stem + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".zip.aegisenc"
    backup_folder_id = _ensure_drive_folder(gdrive_runner, remote_folder_name, parent_id=folder_id)
    _assert_private_permissions(gdrive_runner, backup_folder_id)

    uploaded_parts: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="aegis-drive-parts-") as part_tmp:
        part_tmp_dir = Path(part_tmp)
        with enc_path.open("rb") as src_fh:
            part_index = 0
            while True:
                remaining = part_bytes
                part_name = f"part-{part_index:03d}.bin"
                part_path = part_tmp_dir / part_name
                part_sha = hashlib.sha256()
                written = 0
                with part_path.open("wb") as part_fh:
                    while remaining > 0:
                        buf = src_fh.read(min(CHUNK_SIZE, remaining))
                        if not buf:
                            break
                        part_fh.write(buf)
                        part_sha.update(buf)
                        written += len(buf)
                        remaining -= len(buf)
                if written == 0:
                    part_path.unlink(missing_ok=True)
                    break
                part_file_id = _upload_file_to_folder(gdrive_runner, part_path, backup_folder_id, timeout=900)
                uploaded_parts.append({
                    "part_index": part_index,
                    "name": part_name,
                    "bytes": written,
                    "sha256": part_sha.hexdigest(),
                    "file_id": part_file_id,
                })
                part_path.unlink(missing_ok=True)
                if gdrive_runner is _run_gdrive:
                    time.sleep(3)
                part_index += 1

        manifest_payload = {
            "schema_version": 1,
            "format": MULTIPART_FORMAT,
            "remote_name": remote_folder_name,
            "ciphertext_bytes": enc_info["ciphertext_bytes"],
            "ciphertext_sha256": enc_info["ciphertext_sha256"],
            "part_bytes": part_bytes,
            "parts": uploaded_parts,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        manifest_path = part_tmp_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")
        manifest_file_id = _upload_file_to_folder(gdrive_runner, manifest_path, backup_folder_id, timeout=300)

    _assert_private_permissions(gdrive_runner, manifest_file_id)

    listed = _extract_items(gdrive_runner(["readonly", "ls", folder_id, "--json"]))
    remote_enc = sorted(
        [item for item in listed if str(item.get("name", "")).endswith(".zip.aegisenc") and not item.get("trashed")],
        key=lambda x: str(x.get("name", "")),
        reverse=True,
    )
    pruned = 0
    for old in remote_enc[keep_remote:]:
        if old.get("id") and old["id"] != backup_folder_id:
            gdrive_runner(["mutate", "trash", old["id"]])
            pruned += 1

    restore_verified = False
    restored_counts = None
    query_hits = None
    if verify_restore:
        with tempfile.TemporaryDirectory(prefix="aegis-drive-verify-") as tmp:
            restored_db = Path(tmp) / "restored-context.sqlite3"
            restored = restore_from_gdrive_folder(
                backup_folder_id,
                restored_db,
                key=key,
                gdrive_runner=gdrive_runner,
                timeout=900,
            )
            restored_counts = restored["manifest"]["database"]["counts"]
            if restored_counts != enc_info["header"]["database_counts"]:
                raise ContextError("Restored SQLite table counts mismatch")
            if query_term:
                qres = SQLiteStore(restored_db).query(query_term, limit=3)
                query_hits = len(qres.get("results", []))
            restore_verified = True

    enc_path.unlink(missing_ok=True)

    receipt = {
        "schema_version": 2,
        "format": FORMAT,
        "multipart_format": MULTIPART_FORMAT,
        "encrypted": True,
        "cipher": "AES-256-GCM",
        "key_id": key_id_of(key),
        "key_created": created_key,
        "uploaded": True,
        "destination": f"gdrive:{folder_name}",
        "drive_folder_id": folder_id,
        "drive_backup_folder_id": backup_folder_id,
        "drive_file_id": manifest_file_id,
        "remote_name": remote_folder_name,
        "part_count": len(uploaded_parts),
        "part_bytes": part_bytes,
        "private_only_verified": True,
        "pruned_remote": pruned,
        "ciphertext_bytes": enc_info["ciphertext_bytes"],
        "ciphertext_sha256": enc_info["ciphertext_sha256"],
        "plaintext_bytes": enc_info["header"]["plaintext_bytes"],
        "plaintext_sha256": enc_info["header"]["plaintext_sha256"],
        "database_counts": enc_info["header"]["database_counts"],
        "restore_verified": restore_verified,
        "restored_counts": restored_counts,
        "query_hits": query_hits,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    rpath = local_path(receipt_path or default_offdevice_receipt())
    rpath.parent.mkdir(parents=True, exist_ok=True)
    rpath.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return receipt
