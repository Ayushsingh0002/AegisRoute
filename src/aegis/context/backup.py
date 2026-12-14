"""Complete local SQLite backups; no provider/client data acquisition or network."""
from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
import uuid
import zipfile

from aegis.context.safety import ContextError, checked_path
from aegis.context.store import SQLiteStore
from aegis.context.watch import capture_lock

FORMAT = "aegis-full-sqlite-v1"
MAX_BYTES = 4 * 1024**3
MAX_LARGE_BYTES = 64 * 1024**3
AUTOMATIC_TIMEOUT_SECONDS = 300
TABLES = {"conversations", "chunks", "chunks_data", "chunks_idx", "chunks_content", "chunks_docsize",
          "chunks_config", "capture_sources", "browser_versions", "browser_deliveries", "relay_events",
          "relay_meta", "sqlite_sequence", "image_artifacts", "image_sources", "image_catalog",
          "image_cursors", "image_events", "image_downloads", "file_artifacts", "file_chunks", "file_sources",
          "science_observations", "file_chunk_objects", "file_chunk_refs",
          "science_file_transfers", "science_file_transfer_chunks", "aegis_chunk_row_index_v1"}


class _BackupInterrupted(ContextError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__('Backup cancelled or deadline exceeded; prior backups retained')


def safe_operation(function):
    @wraps(function)
    def run(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except ContextError:
            raise
        except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, zipfile.BadZipFile, RuntimeError, RecursionError):
            raise ContextError("Full backup operation failed; source/archive values omitted") from None
    return run


def local_path(path):
    absolute = Path(os.path.abspath(path))
    if str(absolute).startswith(("\\\\", "//")):
        raise ContextError("Full backups require a local filesystem; network paths refused")
    if os.name == "nt":
        import ctypes
        function = ctypes.windll.kernel32.GetDriveTypeW
        function.argtypes = [ctypes.c_wchar_p]
        function.restype = ctypes.c_uint
        drive_type = function(str(absolute.anchor))
        if drive_type not in {2, 3, 6}:  # removable/fixed/RAM, never mapped remote drives
            raise ContextError("Full backups require a known local drive")
    # Inspect parents from the filesystem root before children. exists()/stat()
    # on a child would first follow a junction to a remote share.
    for part in [*reversed(absolute.parents), absolute]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ContextError("Full backup reparse paths refused before target access")
    return absolute


def digest(path, guard=lambda: None):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        while data := stream.read(1024**2):
            guard()
            result.update(data)
    return result.hexdigest()


def inventory(db):
    if db is None:
        raise ContextError("Backup requires an initialized AegisRoute store")
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise ContextError("Backup requires an initialized AegisRoute store")
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"conversations", "chunks"}.issubset(tables) or not tables.issubset(TABLES):
        raise ContextError("Backup refused an unsupported database table inventory")
    return {name: db.execute('SELECT COUNT(*) FROM "' + name + '"').fetchone()[0]
            for name in sorted(tables - {name for name in tables if name.startswith("chunks_")})}


@safe_operation
def make_backup(store, directory, *, keep=7, cancel=None, timeout=60, large=False):
    store, directory = local_path(store), local_path(directory)
    maximum = MAX_LARGE_BYTES if large else MAX_BYTES
    if not 1 <= keep <= 32 or not 1 <= timeout <= (7200 if large else 300):
        raise ContextError("Backup limits invalid")
    if not store.is_file():
        raise ContextError("No local context store to back up")
    if directory == store or directory.is_relative_to(store):
        raise ContextError("Backup directory conflicts with the store")
    directory.mkdir(parents=True, exist_ok=True)
    source_id = hashlib.sha256(str(store).encode()).hexdigest()
    prefix = "store-" + source_id[:20] + "-"
    deadline = time.monotonic() + timeout
    def guard(*args):
        if cancel is not None and cancel.is_set():
            raise _BackupInterrupted('cancelled')
        if time.monotonic() > deadline:
            raise _BackupInterrupted('deadline')
    with capture_lock(directory / (prefix + "backup.lock")):
        # SQLite backup, not copying an active WAL main file. All temporary files
        # are newly created under this checked directory, never source paths.
        with tempfile.TemporaryDirectory(prefix=".aegis-backup-", dir=directory) as temporary:
            working = checked_path(Path(temporary))
            if not working.is_relative_to(directory):
                raise ContextError("Backup temporary directory escaped its target")
            image = working / "context.sqlite3"
            with SQLiteStore(store).connection() as source:
                counts = inventory(source)
                estimated = source.execute("PRAGMA page_count").fetchone()[0] * source.execute("PRAGMA page_size").fetchone()[0]
                if estimated > maximum or shutil.disk_usage(directory).free < estimated * 2 + 64 * 1024**2:
                    raise ContextError("Insufficient space or database exceeds backup size limit")
                target = sqlite3.connect(image)
                try:
                    source.backup(target, pages=512, progress=guard, sleep=.01)
                    target.execute("PRAGMA journal_mode=DELETE")
                    target.set_progress_handler(lambda: (guard() or 0), 10_000)
                    if target.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                        raise ContextError("Backup database integrity verification failed")
                    if inventory(target) != counts:
                        raise ContextError("Backup snapshot inventory mismatch")
                finally:
                    target.close()
            manifest = {"format": FORMAT, "schema_version": 1, "encrypted": False,
                        "created_at": datetime.now(timezone.utc).isoformat(), "source_identity": source_id,
                        "database": {"bytes": image.stat().st_size, "sha256": digest(image, guard), "counts": counts}}
            staged = working / "backup.zip"
            # Large scientific archives may already be compressed. Opt-in large
            # backups stream stored ZIP64 entries, avoiding repeated CPU-heavy
            # recompression; ordinary automatic backups retain compression.
            with zipfile.ZipFile(staged, "w", compression=zipfile.ZIP_STORED if large else zipfile.ZIP_DEFLATED,
                                 compresslevel=None if large else 1) as archive:
                archive.writestr("manifest.json", json.dumps(manifest))
                with image.open("rb") as source, archive.open("context.sqlite3", "w", force_zip64=True) as output:
                    while data := source.read(1024**2):
                        guard()
                        output.write(data)
            # CRC/hash/integrity were checked for the image. Check the ZIP stream
            # too before publication; malformed output is never a successful backup.
            with zipfile.ZipFile(staged) as archive:
                checksum = hashlib.sha256()
                with archive.open("context.sqlite3") as stream:
                    while data := stream.read(1024**2):
                        guard()
                        checksum.update(data)
                if checksum.hexdigest() != manifest["database"]["sha256"]:
                    raise ContextError("Backup archive verification failed")
            destination = checked_path(directory / (prefix + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8] + ".zip"))
            with staged.open("r+b") as stream:
                os.fsync(stream.fileno())
            os.link(staged, destination)  # Exclusive publication; no overwrite.
        # Retention applies only to valid generated archives for this exact source.
        managed, untouched = [], 0
        retention = {'state': 'complete', 'reason': None}
        for path in directory.glob(prefix + "*.zip"):
            try:
                guard()
                with zipfile.ZipFile(checked_path(path)) as archive:
                    meta = read_manifest(archive, maximum=maximum)
                    if meta["source_identity"] != source_id:
                        raise ContextError("Different source")
                    checksum = hashlib.sha256()
                    with archive.open("context.sqlite3") as stream:
                        while data := stream.read(1024**2):
                            guard()
                            checksum.update(data)
                    if checksum.hexdigest() != meta["database"]["sha256"]:
                        raise ContextError("Modified managed archive; retained")
                managed.append(path)
            except _BackupInterrupted as error:
                # The new ZIP is already verified/published. An incomplete
                # scan says nothing about the remaining archives' integrity.
                retention = {'state': 'incomplete', 'reason': error.reason}
                break
            except (ContextError, OSError, ValueError, zipfile.BadZipFile):
                untouched += 1
        managed.sort(key=lambda path: (path == destination, path.name), reverse=True)
        removed = 0
        for old in managed[keep:] if retention['state'] == 'complete' else ():
            try:
                guard()
            except _BackupInterrupted as error:
                retention = {'state': 'incomplete', 'reason': error.reason}
                break
            target = checked_path(old)
            if target.parent != directory or target == destination:
                raise ContextError("Backup retention target refused")
            target.unlink()
            removed += 1
        return {"output": str(destination), "bytes": destination.stat().st_size, "manifest": manifest,
                "retained": len(managed) - removed, "pruned_owned_archives": removed,
                "unrecognized_archives_untouched": untouched, "retention": retention,
                "source_modified": False}


def read_manifest(archive, *, maximum=MAX_BYTES):
    entries = archive.infolist()
    if (len(entries) != 2 or {entry.filename for entry in entries} != {"manifest.json", "context.sqlite3"}
            or any(entry.flag_bits & 1 for entry in entries)
            or archive.getinfo("manifest.json").file_size > 65536
            or not 0 < archive.getinfo("context.sqlite3").file_size <= maximum):
        raise ContextError("Invalid full backup entries/size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ContextError("Duplicate backup manifest key")
            result[key] = value
        return result
    meta = json.loads(archive.read("manifest.json"), object_pairs_hook=unique)
    if not isinstance(meta, dict) or not isinstance(meta.get("database"), dict):
        raise ContextError("Invalid full backup manifest")
    database = meta["database"]
    if (set(meta) != {"format", "schema_version", "encrypted", "created_at", "source_identity", "database"}
            or set(database) != {"bytes", "sha256", "counts"}
            or meta.get("format") != FORMAT or type(meta.get("schema_version")) is not int or meta["schema_version"] != 1
            or meta.get("encrypted") is not False
            or not re.fullmatch("[0-9a-f]{64}", str(meta.get("source_identity", "")))
            or not re.fullmatch("[0-9a-f]{64}", str(database.get("sha256", "")))
            or type(database.get("bytes")) is not int or database["bytes"] != archive.getinfo("context.sqlite3").file_size
            or not isinstance(database.get("counts"), dict) or not set(database["counts"]).issubset(TABLES)
            or any(type(count) is not int or count < 0 for count in database["counts"].values())):
        raise ContextError("Invalid full backup manifest")
    if not isinstance(meta["created_at"], str) or datetime.fromisoformat(meta["created_at"]).tzinfo is None:
        raise ContextError("Invalid full backup timestamp")
    return meta


@safe_operation
def restore_backup(archive_path, destination, *, timeout=60, large=False):
    archive_path, destination = local_path(archive_path), local_path(destination)
    maximum = MAX_LARGE_BYTES if large else MAX_BYTES
    if not 1 <= timeout <= (7200 if large else 300):
        raise ContextError('Backup restore limits invalid')
    if not archive_path.is_file() or archive_path.stat().st_size > maximum + 1024**2:
        raise ContextError("Full backup archive size/type refused")
    if destination.exists():
        raise ContextError("Restore destination exists; a live archive is never overwritten")
    destination.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    def guard():
        if time.monotonic() > deadline:
            raise ContextError("Backup restore deadline exceeded")
    with tempfile.TemporaryDirectory(prefix=".aegis-restore-", dir=destination.parent) as temporary:
        working = checked_path(Path(temporary))
        if not working.is_relative_to(destination.parent):
            raise ContextError("Restore temporary directory escaped its target")
        image = working / "context.sqlite3"
        with zipfile.ZipFile(archive_path) as archive:
            manifest = read_manifest(archive, maximum=maximum)
            if shutil.disk_usage(destination.parent).free < manifest['database']['bytes'] + 64*1024**2:
                raise ContextError('Insufficient space for full restore')
            checksum = hashlib.sha256()
            with archive.open("context.sqlite3") as source, image.open("xb") as output:
                while data := source.read(1024**2):
                    guard()
                    checksum.update(data)
                    output.write(data)
                output.flush()
                os.fsync(output.fileno())
            if checksum.hexdigest() != manifest["database"].get("sha256"):
                raise ContextError("Full backup hash mismatch")
        with SQLiteStore(image).connection() as db:
            counts = inventory(db)
            db.set_progress_handler(lambda: (guard() or 0), 10_000)
            if [row[0] for row in db.execute("PRAGMA integrity_check")] != ["ok"]:
                raise ContextError("Full backup integrity check failed")
            if counts != manifest["database"]["counts"]:
                raise ContextError("Full backup inventory mismatch")
        os.link(image, destination)
    return {"restored": True, "output": str(destination), "manifest": manifest, "existing_store_overwritten": False}


def _schedule_identity(store):
    return hashlib.sha256(str(local_path(store)).encode()).hexdigest()


def _archive_fingerprint(path):
    info = local_path(path).stat()
    if not stat.S_ISREG(info.st_mode):
        raise ContextError('Backup schedule requires a regular archive')
    return dict(device=info.st_dev, inode=info.st_ino, bytes=info.st_size, modified_ns=info.st_mtime_ns)


def _schedule_manifest(path):
    # Bound ZipFile's central-directory reads before entry validation as well.
    class Budget:
        def __init__(self, stream):
            self.stream, self.used = stream, 0
        def read(self, size=-1):
            if size < 0:
                size = os.fstat(self.stream.fileno()).st_size-self.stream.tell()
            if size < 0 or size > 1024**2-self.used:
                raise ContextError('Backup schedule metadata read budget exceeded')
            data = self.stream.read(size)
            self.used += len(data)
            return data
        def seek(self,*args):return self.stream.seek(*args)
        def tell(self):return self.stream.tell()
        def seekable(self):return self.stream.seekable()
    with local_path(path).open('rb') as stream:
        with zipfile.ZipFile(Budget(stream)) as zipped:
            return read_manifest(zipped)


def _remember_completed_backup(store, directory, result):
    """Only called after make_backup completed full verification, never by CLI.

    One exclusive small receipt per owned archive; no existing receipt or backup
    is overwritten. Receipt accumulation is bounded on read, never prunes data.
    """
    directory = local_path(directory)
    archive = local_path(Path(result['output']))
    identity = _schedule_identity(store)
    manifest = result['manifest']
    if archive.parent != directory or manifest['source_identity'] != identity:
        raise ContextError('Backup schedule source differs')
    if re.fullmatch(r'store-' + identity[:20] + r'-\d{8}T\d{12}Z-[0-9a-f]{8}\.zip', archive.name) is None:
        raise ContextError('Backup schedule archive name differs')
    before = _archive_fingerprint(archive)
    if _schedule_manifest(archive) != manifest:
        raise ContextError('Backup schedule manifest differs')
    if _archive_fingerprint(archive) != before:
        raise ContextError('Backup changed while retaining its schedule')
    record = dict(schema_version=1, source_identity=identity,
                  directory_identity=_schedule_identity(directory),archive=archive.name,
                  fingerprint=before, snapshot_at=manifest['created_at'],
                  manifest_sha256=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest())
    receipt = local_path(directory / (archive.name + '.schedule.json'))
    # A partially written sidecar is conservative on the next startup. It does
    # not damage the already-published verified ZIP or any previous receipt.
    with receipt.open('xb') as stream:
        stream.write(json.dumps(record,sort_keys=True).encode())
        stream.flush()
        os.fsync(stream.fileno())


def _retained_backup_schedule(store, directory, every, *, wall=None, monotonic=None):
    """Metadata-only observation of a PRIOR full verification, not a new one."""
    wall = wall or datetime.now(timezone.utc)
    monotonic = time.monotonic() if monotonic is None else monotonic
    try:
        directory = local_path(directory)
        identity = _schedule_identity(store)
        pattern = re.compile(r'store-' + identity[:20] + r'-\d{8}T\d{12}Z-[0-9a-f]{8}\.zip\.schedule\.json')
        names = []
        with os.scandir(directory) as entries:
            for count, entry in enumerate(entries):
                if count >= 16384:
                    return None
                if pattern.fullmatch(entry.name):
                    names.append(entry.name)
        if not names:
            return None
        receipt = local_path(directory / max(names))
        def unique(pairs):
            value = {}
            for key,item in pairs:
                if key in value:
                    raise ValueError('Duplicate schedule key')
                value[key] = item
            return value
        with receipt.open('rb') as stream:
            raw = stream.read(4097)
        if len(raw)>4096:
            return None
        value = json.loads(raw,object_pairs_hook=unique)
        if (not isinstance(value,dict) or set(value)!={'schema_version','source_identity','directory_identity','archive','fingerprint','snapshot_at','manifest_sha256'}
                or type(value['schema_version']) is not int or value['schema_version']!=1
                or value['source_identity']!=identity or value['directory_identity']!=_schedule_identity(directory)
                or value['archive']+'.schedule.json'!=receipt.name):
            return None
        fingerprint = value['fingerprint']
        if (not isinstance(fingerprint,dict) or set(fingerprint)!={'device','inode','bytes','modified_ns'}
                or any(type(v) is not int or v<0 for v in fingerprint.values())):
            return None
        archive = local_path(directory / value['archive'])
        if archive.parent!=directory or _archive_fingerprint(archive)!=value['fingerprint']:
            return None
        stamp = datetime.fromisoformat(value['snapshot_at'].replace('Z','+00:00'))
        if stamp.tzinfo is None:
            return None
        age = (wall-stamp).total_seconds()
        if not 0<=age<every:
            return None
        manifest = _schedule_manifest(archive)
        if (manifest['source_identity']!=identity or manifest['created_at']!=value['snapshot_at']
                or hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=value['manifest_sha256']
                or _archive_fingerprint(archive)!=value['fingerprint']):
            return None
        return dict(next_due=monotonic+every-age, snapshot_at=value['snapshot_at'],
                    integrity_observation='prior_full_verification_current_metadata_only')
    except Exception:
        # Auxiliary cached scheduling must never abort capture startup, including
        # unsupported ZIP compression and platform seek/parser exceptions.
        return None


class BackupManager:
    """A bounded local backup thread; capture supervisor keeps serving its workers."""
    def __init__(self, store, directory, *, every=21600, keep=7):
        self.store, self.directory, self.every, self.keep = store, directory, every, keep
        self.cancel = threading.Event()
        self.thread = None
        self.next_due = 0
        self.status = {"state": "scheduled", "encrypted": False}
        retained = _retained_backup_schedule(store,directory,every)
        if retained is not None:
            self.next_due = retained['next_due']
            self.status.update(last_success=retained['snapshot_at'],restart_schedule='retained',
                               integrity_observation=retained['integrity_observation'])

    def tick(self):
        if (self.thread is None or not self.thread.is_alive()) and time.monotonic() >= self.next_due:
            self.status = {**self.status, "state": "running"}
            self.next_due = time.monotonic() + self.every
            def run():
                try:
                    # Automatic runs include the snapshot and verification of
                    # retained copies; use the existing bounded five-minute API
                    # limit as the archive grows. Cancellation remains active.
                    result = make_backup(self.store, self.directory, keep=self.keep, cancel=self.cancel,
                                         timeout=AUTOMATIC_TIMEOUT_SECONDS)
                    self.status = {"state": "ok", "last_success": result["manifest"]["created_at"],
                                   "output": result["output"], "bytes": result["bytes"], "retained": result["retained"], "encrypted": False}
                    self.status['retention'] = result.get('retention', {'state':'complete', 'reason':None})
                    if self.status['retention']['state'] != 'complete':
                        self.status.update(state='warning', detail='Backup created; retention incomplete; remaining copies retained')
                    elif result["unrecognized_archives_untouched"]:
                        self.status.update(state="warning", detail="Backup created; unrecognized archives retained outside rotation")
                    try:
                        _remember_completed_backup(self.store,self.directory,result)
                        self.status['restart_schedule'] = 'retained'
                    except Exception:
                        # The ZIP succeeded. A scheduling failure must neither
                        # invalidate/delete it nor authorize a second immediate run.
                        self.status['restart_schedule'] = 'not_retained'
                        if self.status['state']=='ok':
                            self.status.update(state='warning',detail='Backup complete; restart schedule not retained')
                except Exception:
                    self.status = {**self.status, "state": "warning", "detail": "Full backup failed; prior copies retained; source values omitted"}
                    self.next_due = time.monotonic() + min(300, self.every)
            self.thread = threading.Thread(target=run, name="aegis-full-backup", daemon=True)
            self.thread.start()
        return dict(self.status)

    def close(self):
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                self.status = {**self.status, "state": "cancel_pending"}
