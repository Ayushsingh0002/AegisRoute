"""Source-linked opaque files in bounded SQLite chunks; never execute/unpack them."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from aegis.context.backup import local_path
from aegis.context.safety import ContextError, check_text
from aegis.context.file_safety import SECRET_MARKERS, scan_secret_block

CHUNK = 1024**2
MAX_FILE = 32 * 1024**3
MAX_TOTAL = 64 * 1024**3


def schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS file_artifacts (sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL)")
    db.execute("""CREATE TABLE IF NOT EXISTS file_chunks (sha256 TEXT REFERENCES file_artifacts(sha256),
        idx INTEGER NOT NULL, checksum TEXT NOT NULL, content BLOB NOT NULL, PRIMARY KEY(sha256,idx))""")
    db.execute("""CREATE TABLE IF NOT EXISTS file_sources (reference TEXT NOT NULL, conversation_id TEXT,
        frame_id TEXT NOT NULL, filename TEXT NOT NULL, mime TEXT NOT NULL, sha256 TEXT,
        bytes INTEGER NOT NULL, state TEXT NOT NULL, source TEXT NOT NULL, message_ids TEXT NOT NULL,
        PRIMARY KEY(reference,frame_id))""")


def archive_file(db, entry):
    """A refused sensitive file has metadata only. A damaged file aborts recovery."""
    checksum, size = entry['sha256'], entry['bytes']
    if not re.fullmatch('[0-9a-f]{64}', checksum) or type(size) is not int or not 0 <= size <= MAX_FILE:
        raise ContextError('Invalid file checksum/size')
    path = local_path(entry['path'])
    before = path.stat()
    if not path.is_file() or before.st_size != size:
        raise ContextError('Preserved file size/type mismatch')
    present = db.execute('SELECT bytes FROM file_artifacts WHERE sha256=?', (checksum,)).fetchone()
    if present and present[0] != size:
        raise ContextError('Archived file identity mismatch')
    digest, offset, sensitive, tail = hashlib.sha256(), 0, False, b''
    with path.open('rb') as stream:
        index = 0
        while block := stream.read(CHUNK):
            digest.update(block)
            offset += len(block)
            # Recognizable secrets spanning chunk boundaries are also refused.
            # Opaque compressed archives are not unpacked or claimed secret-free.
            if not sensitive:
                try:
                    scan_secret_block(tail + block)
                except ContextError:
                    sensitive = True
            tail = block[-4096:]
            index += 1
    after = local_path(path).stat()
    if (before.st_size, before.st_mtime_ns, before.st_dev, before.st_ino) != (
            after.st_size, after.st_mtime_ns, after.st_dev, after.st_ino):
        raise ContextError('Preserved file changed during recovery')
    if offset != size or digest.hexdigest() != checksum:
        raise ContextError('Preserved file checksum mismatch')
    # Scan BEFORE any binary insertion: rolling back a partially written secret
    # file could leave its earlier chunks in SQLite free pages/WAL. A second
    # bounded read verifies both native checksum and stable file identity again.
    if not sensitive and not present:
        path = local_path(path)
        db.execute('INSERT INTO file_artifacts VALUES (?,?)', (checksum, size))
        digest, offset = hashlib.sha256(), 0
        with path.open('rb') as stream:
            index = 0
            while block := stream.read(CHUNK):
                digest.update(block); offset += len(block)
                db.execute('INSERT INTO file_chunks VALUES (?,?,?,?)',
                           (checksum, index, hashlib.sha256(block).hexdigest(), block))
                index += 1
        final = local_path(path).stat()
        if ((final.st_size, final.st_mtime_ns, final.st_dev, final.st_ino) !=
                (before.st_size, before.st_mtime_ns, before.st_dev, before.st_ino)
                or offset != size or digest.hexdigest() != checksum):
            raise ContextError('Preserved file changed between safety scan and archival')
    state = 'refused_sensitive' if sensitive else 'ready'
    db.execute('INSERT INTO file_sources VALUES (?,?,?,?,?,?,?,?,?,?)',
        (entry['reference'], entry['conversation_id'], entry['frame_id'], entry['filename'], entry['mime'],
         checksum if not sensitive else None, size, state, entry['source'], json.dumps(entry['message_ids'])))
    return state


def available(db):
    return db is not None and db.execute("SELECT 1 FROM sqlite_master WHERE name='file_sources'").fetchone() is not None


def pool_schema(db):
    """Payloads stored once; completion promotes only small immutable references."""
    schema(db)
    db.execute('''CREATE TABLE IF NOT EXISTS file_chunk_objects(
        sha256 TEXT PRIMARY KEY,content BLOB NOT NULL CHECK(length(content)<=1048576))''')
    db.execute('''CREATE TABLE IF NOT EXISTS file_chunk_refs(
        sha256 TEXT REFERENCES file_artifacts(sha256),idx INTEGER NOT NULL,
        checksum TEXT REFERENCES file_chunk_objects(sha256),PRIMARY KEY(sha256,idx))''')


def iter_file_chunks(db, checksum):
    legacy = db.execute('SELECT 1 FROM file_chunks WHERE sha256=? LIMIT 1',(checksum,)).fetchone()
    if legacy:
        yield from db.execute('SELECT idx,checksum,content FROM file_chunks WHERE sha256=? ORDER BY idx',(checksum,))
    elif db.execute("SELECT 1 FROM sqlite_master WHERE name='file_chunk_refs'").fetchone():
        yield from db.execute('''SELECT r.idx,r.checksum,o.content FROM file_chunk_refs r
            JOIN file_chunk_objects o ON o.sha256=r.checksum WHERE r.sha256=? ORDER BY r.idx''',(checksum,))


def list_files(store, *, search='', conversation=None, limit=50):
    if not 1 <= limit <= 1000 or len(search) > 2000:
        raise ContextError('File search limits invalid')
    check_text(search)
    with store.connection() as db:
        if not available(db):
            return {'files': [], 'truncated': False, 'provider_requests': 0}
        rows = db.execute("""SELECT * FROM file_sources WHERE instr(lower(filename),lower(?))>0
            AND (? IS NULL OR conversation_id=? OR frame_id=?) ORDER BY filename,reference LIMIT ?""",
            (search, conversation, conversation, conversation, limit+1)).fetchall()
        return {'files': [dict(row) | {'message_ids': json.loads(row['message_ids'])} for row in rows[:limit]],
                'truncated': len(rows)>limit, 'provider_requests': 0,
                'coverage': 'native artifact version metadata; file contents are not text-indexed or executed'}


def conversation_files(db, conversation, message_ids):
    if not available(db):
        return {'files': [], 'truncated': False}
    rows = db.execute("""SELECT * FROM file_sources WHERE conversation_id=?
        AND (message_ids='[]' OR EXISTS (SELECT 1 FROM json_each(file_sources.message_ids) m
            WHERE m.value IN (SELECT value FROM json_each(?)))) ORDER BY filename,reference LIMIT 21""",
        (conversation, json.dumps(message_ids))).fetchall()
    return {'files': [dict(row) | {'message_ids': json.loads(row['message_ids'])} for row in rows[:20]],
            'truncated': len(rows)>20}


def status(store):
    with store.connection() as db:
        if not available(db):
            return {'files': 0, 'bytes': 0, 'states': {}, 'encrypted': False}
        count, size = db.execute('SELECT count(*),coalesce(sum(bytes),0) FROM file_artifacts').fetchone()
        return {'files': count, 'bytes': size, 'states': dict(db.execute(
            'SELECT state,count(*) FROM file_sources GROUP BY state')), 'encrypted': False,
            'opaque_archives_secret_free': 'not_established', 'contents_text_indexed': False}


def export_file(store, checksum, output):
    if not re.fullmatch('[0-9a-f]{64}', checksum):
        raise ContextError('Expected an archived file SHA256')
    output = local_path(output)
    if output.exists():
        raise ContextError('File export refuses existing destinations')
    with store.connection() as db:
        if not available(db):
            raise ContextError('No archived files')
        row = db.execute('SELECT bytes FROM file_artifacts WHERE sha256=?', (checksum,)).fetchone()
        if row is None or not 0 <= row[0] <= MAX_FILE:
            raise ContextError('Archived file not found or exceeds size limit')
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.aegis-file-', delete=False) as stream:
                temporary = Path(stream.name)
                digest, size, index = hashlib.sha256(), 0, 0
                for part in iter_file_chunks(db, checksum):
                    data = part[2]
                    if part[0] != index or not 0 < len(data) <= CHUNK or hashlib.sha256(data).hexdigest() != part[1]:
                        raise ContextError('Archived file chunk integrity mismatch')
                    digest.update(data); size += len(data); index += 1
                    if size > row[0]:
                        raise ContextError('Archived file length mismatch')
                    stream.write(data)
                if size != row[0] or digest.hexdigest() != checksum:
                    raise ContextError('Archived file integrity mismatch')
                stream.flush(); os.fsync(stream.fileno())
            os.link(temporary, output)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return {'output': str(output), 'sha256': checksum, 'bytes': size, 'provider_requests': 0,
            'executed_or_unpacked': False}
