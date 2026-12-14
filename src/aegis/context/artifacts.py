"""Archive explicitly attached native images, never arbitrary paths or URLs in text."""
from datetime import datetime, timezone
import hashlib
import base64
import binascii
import json
import os
from pathlib import Path
import re
import socket
import time

from aegis.context.backup import local_path
from aegis.context.safety import ContextError, check_text, publish

MAX_IMAGE = 8 * 1024**2
EXTENSIONS = {"image/png": {".png"}, "image/jpeg": {".jpg", ".jpeg"},
              "image/gif": {".gif"}, "image/webp": {".webp"}}
PREFIX = "attachment-reference:"


def now():
    return datetime.now(timezone.utc).isoformat()


def schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS image_artifacts (sha256 TEXT PRIMARY KEY, mime TEXT NOT NULL, content BLOB NOT NULL, captured_at TEXT NOT NULL)")
    db.execute("""CREATE TABLE IF NOT EXISTS image_sources (
        conversation_id TEXT NOT NULL, message_id TEXT NOT NULL, reference TEXT NOT NULL,
        state TEXT NOT NULL, sha256 TEXT REFERENCES image_artifacts(sha256), detail TEXT, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt REAL NOT NULL DEFAULT 0, PRIMARY KEY(conversation_id,message_id,reference))""")
    db.execute("CREATE TABLE IF NOT EXISTS image_catalog (host TEXT PRIMARY KEY, completed_at TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS image_cursors (source TEXT PRIMARY KEY, state TEXT NOT NULL)")


def local_origin(record):
    return (record.adapter in {"codex", "claude-code"} and record.origin
            and record.origin.runtime == "local" and record.origin.machine_id == "local:" + socket.gethostname())


def index_record(db, record, *, source_side=False):
    remote_source = source_side and record.adapter in {"codex", "claude-code"} and record.origin and record.origin.runtime == "ssh"
    if not local_origin(record) and not remote_source:
        return
    references = [(record.local_id, m.id, ref) for m in record.conversation.messages if m.role == "user"
                  for ref in m.artifact_refs if ref.startswith(PREFIX)]
    if references:
        schema(db)
        db.executemany("INSERT OR IGNORE INTO image_sources(conversation_id,message_id,reference,state) VALUES (?,?,?,'pending')", references)


class ImageRefused(ContextError):
    pass


def validate_bytes(data, *, expected_mime=None):
    if not 0 < len(data) <= MAX_IMAGE:
        raise ImageRefused("Attached image exceeds the supported size")
    mime = None
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data[12:16] == b"IHDR" and data.endswith(b"IEND\xaeB`\x82"):
        mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9"):
        mime = "image/jpeg"
    elif data[:6] in {b"GIF87a", b"GIF89a"} and data.endswith(b";"):
        mime = "image/gif"
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP" and int.from_bytes(data[4:8], "little") + 8 == len(data):
        mime = "image/webp"
    if not mime or expected_mime is not None and mime != expected_mime:
        raise ImageRefused("Attached image signature/type mismatch")
    try:
        check_text(data.decode("utf-8", errors="ignore"))
    except ContextError:
        raise ImageRefused("Recognizable authentication material in attached image bytes; not archived") from None
    return mime


def inline_parts(content):
    """Only explicitly supplied native image blocks; never follow a URL."""
    result = []
    if not isinstance(content, list):
        return result
    for index, block in enumerate(content):
        if not isinstance(block, dict) or block.get("type") not in {"image", "input_image"}:
            continue
        if isinstance(block.get("path"), str):
            continue
        try:
            source = block.get("source", {})
            if block["type"] == "image" and isinstance(source, dict) and source.get("type") == "base64":
                mime, encoded = source.get("media_type"), source.get("data")
            else:
                url = block.get("image_url")
                match = re.fullmatch(r"data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/=]*)", url) if isinstance(url, str) else None
                if not match:
                    raise ImageRefused("Unsupported inline image; external URLs are never fetched")
                mime, encoded = match.groups()
            if mime not in EXTENSIONS or not isinstance(encoded, str) or len(encoded) > (MAX_IMAGE + 2) // 3 * 4:
                raise ImageRefused("Unsupported inline image size/type")
            data = base64.b64decode(encoded, validate=True)
            validate_bytes(data, expected_mime=mime)
            reference = "inline-image:" + hashlib.sha256(data).hexdigest()
            result.append({"reference": reference, "mime": mime, "content": data, "detail": None})
        except (ImageRefused, binascii.Error, ValueError):
            result.append({"reference": "inline-image-refused:" + str(index), "mime": None, "content": None,
                           "detail": "Unsupported, invalid or sensitive inline image; no URL request"})
    return result


def index_inline_refs(db, record):
    if record.adapter not in {"codex", "claude-code"} or not record.origin:
        return
    rows = [(record.local_id, m.id, r) for m in record.conversation.messages if m.role == "user"
            for r in m.artifact_refs if re.fullmatch(r"inline-image:[0-9a-f]{64}", r)
            or record.origin.runtime == "ssh" and r.startswith(PREFIX)]
    refused = [(record.local_id, m.id, r) for m in record.conversation.messages if m.role == "user"
               for r in m.artifact_refs if re.fullmatch(r"inline-image-refused:[0-9]+", r)]
    if rows or refused:
        schema(db)
        db.executemany("INSERT OR IGNORE INTO image_sources(conversation_id,message_id,reference,state) VALUES (?,?,?,'remote_pending')", rows)
        db.executemany("INSERT OR IGNORE INTO image_sources(conversation_id,message_id,reference,state,detail) VALUES (?,?,?,'refused','Unsupported, invalid or sensitive inline image; no URL request')", refused)


def journal_image(db, identity, digest, mime, size, captured):
    db.execute("""CREATE TABLE IF NOT EXISTS image_events (seq INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation_id TEXT, message_id TEXT, reference TEXT, sha256 TEXT, mime TEXT, bytes INTEGER, captured_at TEXT)""")
    db.execute("INSERT INTO image_events(conversation_id,message_id,reference,sha256,mime,bytes,captured_at) VALUES (?,?,?,?,?,?,?)",
               (*identity, digest, mime, size, captured))


def save_inline(db, record, payloads, *, journal=False):
    if not record or not payloads:
        return
    schema(db)
    for message_id, part in payloads:
        reference, data = part["reference"], part["content"]
        old = db.execute("SELECT state FROM image_sources WHERE conversation_id=? AND message_id=? AND reference=?",
                         (record.local_id, message_id, reference)).fetchone()
        if old and old[0] in {"ready", "refused"}:
            continue
        digest = hashlib.sha256(data).hexdigest() if data is not None else None
        captured = now()
        if data is not None:
            db.execute("INSERT OR IGNORE INTO image_artifacts VALUES (?,?,?,?)", (digest, part["mime"], data, captured))
        db.execute("INSERT OR REPLACE INTO image_sources(conversation_id,message_id,reference,state,sha256,detail) VALUES (?,?,?,?,?,?)",
                   (record.local_id, message_id, reference, "ready" if data is not None else "refused", digest, part["detail"]))
        if journal and data is not None:
            journal_image(db, (record.local_id, message_id, reference), digest, part["mime"], len(data), captured)


def read_image(reference):
    # Check grammar/extension/name before stat/open. No URLs, relative paths,
    # remote paths, reparse ancestors or auth/browser state directories.
    path = Path(reference.removeprefix(PREFIX))
    if not reference.startswith(PREFIX) or not path.is_absolute() or path.suffix.lower() not in set.union(*EXTENSIONS.values()):
        raise ImageRefused("Unsupported attached image path/type")
    forbidden = {"cookies", "login data", "web data", "indexeddb", "local storage", "session storage",
                 "auth.json", "credentials", "credentials.json", ".credentials.json", ".claude.json"}
    if any(part.lower() in forbidden or part.lower().startswith(".env") for part in path.parts):
        raise ImageRefused("Authentication/browser state path refused")
    if any(":" in part for part in path.parts[1:]):
        raise ImageRefused("Alternate data stream image path refused")
    try:
        path = local_path(path)
    except ContextError:
        raise ImageRefused("Remote or reparse image path refused") from None
    before = path.stat()
    if not path.is_file() or not 0 < before.st_size <= MAX_IMAGE:
        raise ImageRefused("Attached image is not a regular file within 8 MiB")
    with path.open("rb") as stream:
        data = stream.read(MAX_IMAGE + 1)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_dev, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_dev, after.st_ino):
        raise ContextError("Attached image changed while reading; retry required")
    if len(data) != after.st_size or len(data) > MAX_IMAGE:
        raise ContextError("Attached image changed while reading; retry required")
    mime = validate_bytes(data)
    if path.suffix.lower() not in EXTENSIONS[mime]:
        raise ImageRefused("Attached image signature/extension mismatch")
    return mime, data


def capture_images(store, *, max_files=16, seconds=2, source_machine=None, namespace=None):
    """Bounded current-host reads. Receivers cannot resolve source-side paths."""
    if not store.path.exists():
        return {"captured": 0, "retry": 0, "refused": 0, "network_requests": 0}
    host = "local:" + socket.gethostname()
    runtime = "local"
    if source_machine is not None:
        if not store.journal or source_machine.get("runtime") != "ssh" or not namespace:
            raise ContextError("Source-side file capture requires its own journal and configured SSH origin")
        host, runtime = source_machine["machine_id"], "ssh"
    catalog = host if runtime == "local" else json.dumps([runtime, host, namespace])
    with store.connection(write=True) as db:
        schema(db)
        if not db.execute("SELECT 1 FROM image_catalog WHERE host=?", (catalog,)).fetchone():
            # One backfill from normalized messages; no replay of raw transcripts.
            rows = db.execute("""SELECT c.id, json_extract(m.value,'$.id'), r.value
                FROM conversations c, json_each(c.data,'$.conversation.messages') m,
                json_each(m.value,'$.artifact_refs') r
                WHERE json_extract(c.data,'$.adapter') IN ('codex','claude-code')
                AND json_extract(c.data,'$.origin.runtime')=?
                AND json_extract(c.data,'$.origin.machine_id')=?
                AND (? IS NULL OR json_extract(c.data,'$.namespace')=?)
                AND json_extract(m.value,'$.role')='user' AND r.value LIKE 'attachment-reference:%'""", (runtime, host, namespace, namespace)).fetchall()
            db.executemany("INSERT OR IGNORE INTO image_sources(conversation_id,message_id,reference,state) VALUES (?,?,?,'pending')", [tuple(r) for r in rows])
            db.execute("INSERT INTO image_catalog VALUES (?,?)", (catalog, now()))
        pending = db.execute("""SELECT s.conversation_id,s.message_id,s.reference,s.attempts FROM image_sources s
            JOIN conversations c ON c.id=s.conversation_id
            WHERE s.state IN ('pending','retry') AND s.next_attempt<=?
            AND json_extract(c.data,'$.adapter') IN ('codex','claude-code')
            AND json_extract(c.data,'$.origin.runtime')=? AND json_extract(c.data,'$.origin.machine_id')=?
            AND (? IS NULL OR json_extract(c.data,'$.namespace')=?)
            ORDER BY s.next_attempt,s.conversation_id,s.message_id,s.reference LIMIT ?""",
            (time.time(), runtime, host, namespace, namespace, max_files)).fetchall()
    result = {"captured": 0, "retry": 0, "refused": 0, "network_requests": 0}
    deadline = time.monotonic() + seconds
    for row in pending:
        if time.monotonic() >= deadline:
            break
        identity = tuple(row[:3])
        digest, detail, state, data, mime = None, None, "ready", None, None
        try:
            mime, data = read_image(row[2])
            digest = hashlib.sha256(data).hexdigest()
        except ImageRefused as error:
            state, detail = "refused", str(error)
        except (OSError, ContextError):
            state, detail = "retry", "Attached image unavailable or changed; source values omitted"
        with store.connection(write=True) as db:
            current = db.execute("SELECT state,attempts FROM image_sources WHERE conversation_id=? AND message_id=? AND reference=?", identity).fetchone()
            if current is None or current[0] not in {"pending", "retry"} or current[1] != row[3]:
                continue  # Another local worker committed first; retain that observation.
            if data is not None:
                captured = now()
                db.execute("INSERT OR IGNORE INTO image_artifacts VALUES (?,?,?,?)", (digest, mime, data, captured))
                if runtime == "ssh":
                    journal_image(db, identity, digest, mime, len(data), captured)
            db.execute("UPDATE image_sources SET state=?,sha256=?,detail=?,attempts=attempts+1,next_attempt=? WHERE conversation_id=? AND message_id=? AND reference=?",
                       (state, digest, detail, time.time() + min(3600, 60 * 2**min(row[3], 6)), *identity))
        result[{"ready": "captured", "retry": "retry", "refused": "refused"}[state]] += 1
    return result


def available(db):
    return db is not None and db.execute("SELECT 1 FROM sqlite_master WHERE name='image_sources'").fetchone() is not None


def message_images(db, conversation_id, message_ids):
    if not available(db) or not message_ids:
        return []
    import json
    rows = db.execute("""SELECT s.message_id,s.state,s.sha256,s.detail,s.reference AS source_reference,
        a.mime,a.captured_at,length(a.content) AS bytes
        FROM image_sources s LEFT JOIN image_artifacts a ON a.sha256=s.sha256
        WHERE s.conversation_id=? AND s.message_id IN (SELECT value FROM json_each(?))
        ORDER BY s.message_id,s.reference LIMIT 20""", (conversation_id, json.dumps(message_ids))).fetchall()
    return [dict(row) for row in rows]


def status(store):
    with store.connection() as db:
        if not available(db):
            return {"images": 0, "bytes": 0, "states": {}, "encrypted": False}
        totals = db.execute("SELECT count(*),coalesce(sum(length(content)),0) FROM image_artifacts").fetchone()
        states = dict(db.execute("SELECT state,count(*) FROM image_sources GROUP BY state").fetchall())
        return {"images": totals[0], "bytes": totals[1], "states": states, "encrypted": False,
                "coverage": "source-linked native user images and recovered Science artifact/cell previews; provider-specific coverage is reported by acquisition/recovery; no consumer browser/cloud binaries"}


def export_image(store, digest, output):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ContextError("Expected an archived image SHA256")
    with store.connection() as db:
        if not available(db):
            raise ContextError("No archived images")
        row = db.execute("SELECT mime,content FROM image_artifacts WHERE sha256=? AND length(content)<=?", (digest, MAX_IMAGE)).fetchone()
    if row is None:
        raise ContextError("Archived image not found")
    mime, data = row
    if hashlib.sha256(data).hexdigest() != digest:
        raise ContextError("Archived image integrity mismatch; export refused")
    output = local_path(output)
    if mime not in EXTENSIONS or output.suffix.lower() not in EXTENSIONS[mime]:
        raise ContextError("Export extension must match archived image format")
    publish(output, data)
    return {"output": str(output), "sha256": digest, "mime": mime, "bytes": len(data), "provider_requests": 0}


def _probe_remote_missing(host: str, remote_store: str, references: list[str]) -> dict[str, dict]:
    """Read-only SSH check confirming whether pending remote attachment files are absent on sender."""
    import shlex
    import subprocess
    code = (
        "import json,os,sqlite3,sys;"
        "store=sys.argv[1];refs=json.loads(sys.stdin.read());"
        "con=sqlite3.connect(f'file:{store}?mode=ro',uri=True);"
        "out={r:{'remote_states':[x[0] for x in con.execute('SELECT state FROM image_sources WHERE reference=?',(r,)).fetchall()],"
        "'file_exists':os.path.exists(r.removeprefix('attachment-reference:')) if r.startswith('attachment-reference:') else False} for r in refs};"
        "print(json.dumps(out))"
    )
    remote_cmd = shlex.join(["python3", "-c", code, remote_store])
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, remote_cmd],
        input=json.dumps(references),
        capture_output=True,
        text=True,
        timeout=20,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ContextError(f"Remote attachment check failed for host {host}")
    return json.loads(proc.stdout)


def reconcile_remote_pending(store, *, host: str | None = None, apply: bool = False, probe_remote=None) -> dict:
    """Resolve stale remote_pending rows whose remote SSH source file no longer exists."""
    from aegis.context.remote import load_settings, settings_path, status as remote_status
    with store.connection() as db:
        if not available(db):
            return {"applied": False, "pending_total": 0, "reconciled": 0, "remaining_remote_pending": 0}
        rows = db.execute(
            """SELECT s.conversation_id, s.message_id, s.reference
               FROM image_sources s
               JOIN conversations c ON c.id = s.conversation_id
               WHERE s.state = 'remote_pending' AND json_extract(c.data, '$.origin.runtime') = 'ssh'"""
        ).fetchall()
    pending = [(r[0], r[1], r[2]) for r in rows]
    if not pending:
        return {"applied": False, "pending_total": 0, "reconciled": 0, "remaining_remote_pending": 0}

    hosts: list[tuple[str, str]] = []
    if host is not None:
        local_cfg = store.path.parent / f"remote-{host}.json"
        cfg_path = local_cfg if local_cfg.is_file() else settings_path(host)
        cfg = load_settings(cfg_path)
        st = remote_status(cfg_path)
        last = st.get("last_sync") or {}
        img = last.get("image_delivery") or {}
        if last.get("backlog_events", 1) != 0 or img.get("backlog_events", 1) != 0:
            raise ContextError("Remote relay has unacknowledged backlog; reconcile refused")
        hosts.append((cfg.host, cfg.remote_store))
    else:
        for p in sorted(store.path.parent.glob("remote-*.json")):
            if p.name.endswith((".relay.json", ".registration.json")) or ".transport-" in p.name:
                continue
            cfg = load_settings(p)
            st = remote_status(p)
            last = st.get("last_sync") or {}
            img = last.get("image_delivery") or {}
            if last.get("backlog_events", 1) != 0 or img.get("backlog_events", 1) != 0:
                raise ContextError(f"Remote relay {cfg.host} has unacknowledged backlog; reconcile refused")
            hosts.append((cfg.host, cfg.remote_store))
    if not hosts:
        raise ContextError("No configured SSH remote source found to reconcile remote_pending rows")

    probe = probe_remote or _probe_remote_missing
    refs = sorted({ref for _, _, ref in pending})
    confirmed_absent_refs: set[str] = set()
    for rhost, rstore in hosts:
        report = probe(rhost, rstore, refs)
        for ref in refs:
            info = report.get(ref) or {}
            states = info.get("remote_states") or []
            if info.get("file_exists") is False and "ready" not in states:
                confirmed_absent_refs.add(ref)

    eligible = [row for row in pending if row[2] in confirmed_absent_refs]
    if not apply:
        return {
            "applied": False,
            "pending_total": len(pending),
            "eligible_to_refuse": len(eligible),
            "reconciled": 0,
            "remaining_remote_pending": len(pending),
        }

    reconciled = 0
    with store.connection(write=True) as db:
        for cid, mid, ref in eligible:
            cur = db.execute(
                "UPDATE image_sources SET state='refused', detail=? WHERE conversation_id=? AND message_id=? AND reference=? AND state='remote_pending'",
                ("Remote source file absent after relay catch-up; no retry possible", cid, mid, ref),
            )
            reconciled += cur.rowcount
        remaining = db.execute("SELECT count(*) FROM image_sources WHERE state='remote_pending'").fetchone()[0]
    return {
        "applied": True,
        "pending_total": len(pending),
        "eligible_to_refuse": len(eligible),
        "reconciled": reconciled,
        "remaining_remote_pending": remaining,
    }
