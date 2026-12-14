"""Resumable source-linked native image delivery over the approved SSH transport.

The text journal stays independently acknowledged. No request accepts a path or
URL: only an image hash already published by the source's native collector.
"""
import base64
import binascii
from datetime import datetime
import hashlib
import json
from typing import Literal
import uuid

from pydantic import Field, model_validator, ValidationError

from aegis.config.models import StrictModel
from aegis.context.artifacts import MAX_IMAGE, PREFIX, schema, validate_bytes, now
from aegis.context.safety import ContextError, check_text

CHUNK = 1024**2


class ImageEvent(StrictModel):
    seq: int = Field(ge=1, strict=True)
    conversation_id: str
    message_id: str = Field(min_length=1, max_length=200)
    reference: str = Field(max_length=1024)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    mime: Literal["image/png", "image/jpeg", "image/gif", "image/webp"]
    bytes: int = Field(ge=1, le=MAX_IMAGE, strict=True)
    captured_at: datetime

    @model_validator(mode="after")
    def valid(self):
        uuid.UUID(self.conversation_id)
        if not (self.reference == "inline-image:" + self.sha256 or self.reference.startswith(PREFIX)) or self.captured_at.tzinfo is None:
            raise ValueError("Invalid image provenance")
        return self


class ImagePage(StrictModel):
    schema_version: Literal[1]
    feed_id: str
    head: int = Field(ge=0, strict=True)
    events: list[ImageEvent] = Field(max_length=16)

    @model_validator(mode="after")
    def valid(self):
        uuid.UUID(self.feed_id)
        seq = [e.seq for e in self.events]
        if seq != sorted(set(seq)) or any(s > self.head for s in seq):
            raise ValueError("Invalid image event order")
        return self


class ChunkRequest(StrictModel):
    feed_id: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    offset: int = Field(ge=0, lt=MAX_IMAGE, strict=True)


class ImageChunk(ChunkRequest):
    data: str = Field(max_length=(CHUNK + 2) // 3 * 4)


def feed_id(db):
    if db is None or not db.execute("SELECT 1 FROM sqlite_master WHERE name='relay_meta'").fetchone():
        raise ContextError("Remote buffer has not been initialized")
    return db.execute("SELECT feed_id FROM relay_meta WHERE id=1").fetchone()[0]


def image_page(store, after):
    if type(after) is not int or after < 0:
        raise ContextError("Invalid image cursor")
    with store.connection() as db:
        identity = feed_id(db)
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE name='image_events'").fetchone()
        head = db.execute("SELECT coalesce(max(seq),0) FROM image_events").fetchone()[0] if exists else 0
        if after > head:
            raise ContextError("Remote image journal regressed")
        events = [dict(r) for r in db.execute("SELECT * FROM image_events WHERE seq>? ORDER BY seq LIMIT 16", (after,))] if exists else []
        return {"schema_version": 1, "feed_id": identity, "head": head, "events": events}


def image_chunk(store, raw):
    try:
        request = ChunkRequest.model_validate(raw)
    except ValidationError:
        raise ContextError("Invalid image request; values omitted") from None
    with store.connection() as db:
        if feed_id(db) != request.feed_id:
            raise ContextError("Remote image feed identity changed")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='image_events'").fetchone():
            raise ContextError("Remote image journal absent")
        # A hash is readable only after a real native message published it.
        row = db.execute("""SELECT substr(content,?,?),length(content) FROM image_artifacts
            WHERE sha256=? AND sha256 IN (SELECT sha256 FROM image_events)""",
            (request.offset + 1, CHUNK, request.sha256)).fetchone()
        if row is None or not request.offset < row[1] <= MAX_IMAGE:
            raise ContextError("Archived source image or offset unavailable")
        return request.model_dump() | {"data": base64.b64encode(row[0]).decode("ascii")}


def receive_step(store, source, raw_page, *, fetch):
    """At most one bounded chunk per pass; partial BLOBs and acknowledgements persist.

    A network operation occurs outside the write transaction. Recheck the cursor
    and stage under the write lock so competing one-shot receivers cannot regress
    or double-append a chunk. Final bytes/link/ack are one SQLite transaction.
    """
    try:
        page = ImagePage.model_validate(raw_page)
    except (ValidationError, ValueError):
        raise ContextError("Invalid remote image page; values omitted") from None
    key = "images:" + source
    with store.connection(write=True) as db:
        schema(db)
        db.execute("CREATE TABLE IF NOT EXISTS image_downloads (source_key TEXT PRIMARY KEY, event TEXT NOT NULL, content BLOB NOT NULL)")
        primary = db.execute("SELECT state FROM capture_sources WHERE source_key=?", (source,)).fetchone()
        if primary is None or json.loads(primary[0]).get("feed_id") != page.feed_id:
            raise ContextError("Image feed differs from acknowledged text source")
        row = db.execute("SELECT state FROM capture_sources WHERE source_key=?", (key,)).fetchone()
        previous = json.loads(row[0]) if row else {}
        cursor = previous.get("cursor", 0)
        if previous.get("feed_id") not in (None, page.feed_id) or page.head < cursor:
            raise ContextError("Image journal identity changed or regressed")
        remaining = [e for e in page.events if e.seq > cursor]
        if page.head > cursor and (not remaining or [e.seq for e in remaining] != list(range(cursor + 1, cursor + 1 + len(remaining)))):
            raise ContextError("Image journal gap; acknowledgement refused")
        state = {"feed_id": page.feed_id, "cursor": cursor, "head": page.head,
                 "backlog_events": page.head - cursor, "state": "running"}
        if "last_success" in previous:
            # Only a fully validated asset commit advances this timestamp. Idle
            # polls and partial downloads must retain the last durable success.
            state["last_success"] = previous["last_success"]
        if not remaining:
            for name in ("bytes_received", "bytes_expected", "image_ready"):
                if name in previous:
                    state[name] = previous[name]
            db.execute("INSERT OR REPLACE INTO capture_sources VALUES (?,?)", (key, json.dumps(state)))
            return state
        event = remaining[0]
        # Pinned text acquisition is the only authority for a source reference.
        link = db.execute("""SELECT s.state FROM image_sources s JOIN conversations c ON c.id=s.conversation_id
            WHERE s.conversation_id=? AND s.message_id=? AND s.reference=?
            AND json_extract(c.data,'$.adapter') IN ('codex','claude-code')
            AND json_extract(c.data,'$.origin.runtime')='ssh'""",
            (event.conversation_id, event.message_id, event.reference)).fetchone()
        if link is None and event.reference.startswith(PREFIX):
            # Upgrade of an already acknowledged file reference. Consult the
            # existing native user message, without resolving the source path.
            mention = db.execute("""SELECT 1 FROM conversations c,json_each(c.data,'$.conversation.messages') m,
                json_each(m.value,'$.artifact_refs') r WHERE c.id=? AND json_extract(m.value,'$.id')=?
                AND r.value=? AND json_extract(m.value,'$.role')='user'
                AND json_extract(c.data,'$.adapter') IN ('codex','claude-code')
                AND json_extract(c.data,'$.origin.runtime')='ssh'""",
                (event.conversation_id, event.message_id, event.reference)).fetchone()
            if mention:
                db.execute("INSERT OR IGNORE INTO image_sources(conversation_id,message_id,reference,state) VALUES (?,?,?,'remote_pending')",
                           (event.conversation_id, event.message_id, event.reference))
                link = mention
        if link is None:
            return state | {"state": "waiting_for_text"}
        staged = db.execute("SELECT event,content FROM image_downloads WHERE source_key=?", (key,)).fetchone()
        metadata = event.model_dump_json()
        if staged and staged[0] != metadata:
            raise ContextError("Image transfer metadata changed; partial retained")
        content = staged[1] if staged else b""
        staged_offset = len(content)
        cached = db.execute("SELECT mime,content FROM image_artifacts WHERE sha256=?", (event.sha256,)).fetchone()
        if cached:
            content = cached[1]
        offset = len(content)
    if not cached:
        try:
            chunk = ImageChunk.model_validate(fetch({"feed_id": page.feed_id, "sha256": event.sha256, "offset": offset}))
            if (chunk.feed_id, chunk.sha256, chunk.offset) != (page.feed_id, event.sha256, offset):
                raise ValueError("Chunk identity mismatch")
            data = base64.b64decode(chunk.data, validate=True)
            if len(data) != min(CHUNK, event.bytes - offset):
                raise ValueError("Chunk length mismatch")
            content += data
        except (ValidationError, ValueError, binascii.Error):
            raise ContextError("Invalid image chunk; acknowledgement refused; values omitted") from None
    complete = len(content) == event.bytes
    if len(content) > event.bytes:
        raise ContextError("Image length mismatch; acknowledgement refused")
    # Reject recognizable text credentials before persisting a partial as well
    # as at final validation; the source performs the same check before publish.
    check_text(content.decode("utf-8", errors="ignore"))
    if complete:
        if hashlib.sha256(content).hexdigest() != event.sha256:
            raise ContextError("Image hash mismatch; acknowledgement refused")
        validate_bytes(content, expected_mime=event.mime)
        if cached and cached[0] != event.mime:
            raise ContextError("Cached image type mismatch")
    with store.connection(write=True) as db:
        current = db.execute("SELECT state FROM capture_sources WHERE source_key=?", (key,)).fetchone()
        current_cursor = json.loads(current[0]).get("cursor", 0) if current else 0
        current_stage = db.execute("SELECT event,length(content) FROM image_downloads WHERE source_key=?", (key,)).fetchone()
        if current_cursor != cursor or (current_stage is not None and tuple(current_stage) != (metadata, staged_offset)):
            return state | {"state": "concurrent_progress"}
        if complete:
            db.execute("INSERT OR IGNORE INTO image_artifacts VALUES (?,?,?,?)",
                       (event.sha256, event.mime, content, event.captured_at.isoformat()))
            db.execute("UPDATE image_sources SET state='ready',sha256=?,detail=NULL WHERE conversation_id=? AND message_id=? AND reference=?",
                       (event.sha256, event.conversation_id, event.message_id, event.reference))
            db.execute("DELETE FROM image_downloads WHERE source_key=?", (key,))
            state.update(cursor=event.seq, backlog_events=page.head - event.seq, last_success=now())
        else:
            db.execute("INSERT OR REPLACE INTO image_downloads VALUES (?,?,?)", (key, metadata, content))
        state.update(bytes_received=len(content), bytes_expected=event.bytes, image_ready=complete)
        db.execute("INSERT OR REPLACE INTO capture_sources VALUES (?,?)", (key, json.dumps(state)))
    return state
