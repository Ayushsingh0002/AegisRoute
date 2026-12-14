"""Optional, transaction-bound FTS row lookup. Never initializes itself.

Normalized conversations and FTS remain authoritative. This disposable index
only avoids scanning every unrelated chunk on each capture update. A caller
must explicitly initialize it in an owned write transaction before activation.
Legacy writers may ignore it; a digest mismatch forces the original deletion.
"""
import hashlib
import json
import re

from .safety import ContextError

TABLE = 'aegis_chunk_row_index_v1'
MAX_ROWS = 65536
MAX_BYTES = 1024 * 1024
BATCH = 128
SCHEMA = f'''CREATE TABLE IF NOT EXISTS {TABLE} (
    conversation_id TEXT PRIMARY KEY NOT NULL,
    digest TEXT NOT NULL,
    row_ids TEXT NOT NULL,
    row_ids_sha256 TEXT NOT NULL)'''


def available(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (TABLE,)).fetchone():
        return False
    columns = [(r[1], r[2].upper(), r[3], r[5]) for r in db.execute(f'PRAGMA table_info({TABLE})')]
    if columns != [('conversation_id', 'TEXT', 1, 1), ('digest', 'TEXT', 1, 0),
                   ('row_ids', 'TEXT', 1, 0), ('row_ids_sha256', 'TEXT', 1, 0)]:
        raise ContextError('Unsupported optional chunk index; values omitted')
    return True


def initialize(db):
    """Explicit maintenance only; no scan, backfill or independent commit."""
    if not db.in_transaction:
        raise ContextError('Chunk index preparation requires an owned transaction')
    from .backup import TABLES
    if TABLE not in TABLES:
        raise ContextError('Optional chunk index requires compatible full backup support')
    db.execute(SCHEMA)
    if not available(db):
        raise ContextError('Optional chunk index preparation failed')


def prior_count(raw, digest, conversation_id):
    """Derive completeness from authoritative prior data, never cached metadata."""
    from .models import NormalizedConversation
    try:
        record = NormalizedConversation.model_validate_json(raw)
        if record.digest != digest or record.local_id != conversation_id:
            return None
        count = 0
        for item in (*record.conversation.messages, *record.conversation.items):
            count += (len(item.text) + 3999) // 4000
            if count > MAX_ROWS:
                return None
        return count
    except (ValueError, TypeError, RecursionError):
        return None


def _row_ids(db, conversation_id, previous_digest, expected_rows=None):
    if type(expected_rows) is not int or not 1 <= expected_rows <= MAX_ROWS:
        return None
    if not isinstance(previous_digest, str) or not re.fullmatch('[0-9a-f]{64}', previous_digest):
        return None
    row = db.execute(f'''SELECT row_ids,row_ids_sha256 FROM {TABLE}
        WHERE conversation_id=? AND digest=? AND length(CAST(row_ids AS BLOB))<=?''',
        (conversation_id, previous_digest, MAX_BYTES)).fetchone()
    if row is None:
        return None
    raw, expected = row
    if not isinstance(raw, str) or not isinstance(expected, str):
        return None
    encoded = raw.encode('utf-8')
    if len(encoded) > MAX_BYTES or hashlib.sha256(encoded).hexdigest() != expected:
        return None
    try:
        rows = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if (not isinstance(rows, list) or len(rows) != expected_rows
            or any(type(v) is not int or not 0 < v < 2**63 for v in rows)
            or len(set(rows)) != len(rows)):
        return None
    # A legacy writer can delete/reuse rowids. Validate every cached owner
    # before deleting anything; stale or mismatched entries use the old query.
    for start in range(0, len(rows), BATCH):
        batch = rows[start:start + BATCH]
        placeholders = ','.join('?' for _ in batch)
        actual = list(db.execute(f'SELECT rowid,conversation_id FROM chunks WHERE rowid IN ({placeholders})', batch))
        if len(actual) != len(batch) or any(r[1] != conversation_id for r in actual):
            return None
    return rows


def remove(db, conversation_id, previous_digest, expected_rows=None):
    rows = _row_ids(db, conversation_id, previous_digest, expected_rows)
    if rows is None:
        db.execute('DELETE FROM chunks WHERE conversation_id=?', (conversation_id,))
        return False
    for start in range(0, len(rows), BATCH):
        batch = rows[start:start + BATCH]
        db.execute('DELETE FROM chunks WHERE rowid IN (' + ','.join('?' for _ in batch) + ')', batch)
    return True


def remember(db, conversation_id, digest, rows):
    if not 1 <= len(rows) <= MAX_ROWS:
        db.execute(f'DELETE FROM {TABLE} WHERE conversation_id=?', (conversation_id,))
        return
    raw = json.dumps(rows, separators=(',', ':'))
    if len(raw.encode('utf-8')) > MAX_BYTES:
        db.execute(f'DELETE FROM {TABLE} WHERE conversation_id=?', (conversation_id,))
        return
    db.execute(f'INSERT OR REPLACE INTO {TABLE} VALUES (?,?,?,?)',
               (conversation_id, digest, raw, hashlib.sha256(raw.encode('utf-8')).hexdigest()))
