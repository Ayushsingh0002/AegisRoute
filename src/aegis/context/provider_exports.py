"""Official downloaded conversation exports; no login, browser cache or service access.

Provider JSON shapes are observations, not published stable schemas. Unknown shapes
fail explicitly. Only conversations.json is opened in a ZIP; nothing is extracted.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import time
import zipfile
import zlib

from pydantic import ValidationError

from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.safety import ContextError, MAX_TEXT, checked_path, redact_text

MAX_ARCHIVE = 2 * 1024**3
MAX_JSON = 512 * 1024**2
MAX_CONVERSATION = 16 * 1024**2
DOWNLOAD_NAME = re.compile(r"^(?:data-[0-9a-f-]{36}.*|[0-9a-f]{32,64}[-_].*|chatgpt.*|claude.*)\.zip$", re.I)
PARSER_REVISION = 1


class ExportRejected(ContextError):
    """Deterministic input rejection; unchanged bytes need no repeated parsing."""


class ExportChanged(ContextError):
    """The download changed while reading; never retain a rejection for it."""


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ContextError("Duplicate JSON key in provider export")
        result[key] = value
    return result


def objects(stream):
    """Stream a top-level JSON array with bounded per-conversation buffering."""
    decoder = json.JSONDecoder(object_pairs_hook=_pairs)
    buffer, total, eof = "", 0, False

    def fill():
        nonlocal buffer, total, eof
        chunk = stream.read(65536)
        total += len(chunk.encode("utf-8"))
        if total > MAX_JSON:
            raise ContextError("Provider conversation JSON exceeds 512 MiB")
        eof = not chunk
        buffer += chunk

    def whitespace():
        nonlocal buffer
        while True:
            buffer = buffer.lstrip()
            if buffer or eof:
                return
            fill()

    whitespace()
    if not buffer.startswith("["):
        raise ContextError("Provider export requires a conversation array")
    buffer = buffer[1:]
    first = True
    while True:
        whitespace()
        if buffer.startswith("]"):
            buffer = buffer[1:]
            break
        if not first:
            if not buffer.startswith(","):
                raise ContextError("Invalid provider conversation array")
            buffer = buffer[1:]
            whitespace()
            if buffer.startswith("]"):
                raise ContextError("Trailing comma in provider conversation array")
        while True:
            try:
                value, end = decoder.raw_decode(buffer)
                break
            except json.JSONDecodeError:
                if eof:
                    raise ContextError("Incomplete or invalid provider conversation JSON") from None
                fill()
                if len(buffer.encode("utf-8")) > MAX_CONVERSATION:
                    raise ContextError("One exported conversation exceeds 16 MiB")
        if len(buffer[:end].encode("utf-8")) > MAX_CONVERSATION or not isinstance(value, dict):
            raise ContextError("Invalid or oversized exported conversation")
        buffer = buffer[end:]
        yield value
        first = False
    whitespace()
    if buffer:
        raise ContextError("Trailing data in provider conversation JSON")


@contextmanager
def conversation_stream(path):
    path = checked_path(path)
    if not path.is_file() or path.stat().st_size > MAX_ARCHIVE:
        raise ContextError("Expected a provider export file within 2 GiB")
    if path.suffix.lower() == ".json":
        if path.stat().st_size > MAX_JSON:
            raise ContextError("Provider conversation JSON exceeds 512 MiB")
        with path.open(encoding="utf-8-sig") as stream:
            yield stream
        return
    if path.suffix.lower() != ".zip":
        raise ContextError("Provider export expects ZIP or conversations JSON")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > 100_000 or len({i.filename for i in entries}) != len(entries):
            raise ContextError("Duplicate or excessive provider export ZIP entries")
        for entry in entries:
            name = PurePosixPath(entry.filename)
            if (name.is_absolute() or ".." in name.parts or "\\" in entry.filename or ":" in entry.filename
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ContextError("Unsafe provider export ZIP entry; nothing extracted")
        selected = [i for i in entries if i.filename == "conversations.json"]
        if not selected:
            raise ContextError("Export has no conversations.json; account metadata is not conversation history")
        entry = selected[0]
        if entry.file_size > MAX_JSON or entry.flag_bits & 1:
            raise ContextError("Oversized or encrypted provider conversation JSON")
        with archive.open(entry) as binary, io.TextIOWrapper(binary, encoding="utf-8-sig") as stream:
            yield stream


def identity(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 200:
        raise ContextError("Exported conversation/message identity missing or invalid")
    return value


def timestamp(value):
    if value is None:
        return None
    try:
        if type(value) in {float, int}:
            return datetime.fromtimestamp(value, timezone.utc)
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError, OSError):
        pass
    raise ContextError("Invalid provider export timestamp")


def clean(value, limit=MAX_TEXT):
    if not isinstance(value, str) or len(value) > limit:
        raise ContextError("Invalid or oversized provider export text")
    return redact_text(value)[0]


def references(item, counts):
    result = []
    attachments = item.get("attachments", [])
    if isinstance(attachments, list):
        for attachment in attachments:
            name = attachment.get("file_name", attachment.get("name")) if isinstance(attachment, dict) else None
            if isinstance(name, str) and name and len(name) <= 900:
                result.append("export-attachment:" + clean(name, 900))
                counts["attachment_references"] += 1
            else:
                counts["unsupported_blocks"] += 1
    return result[:100]


def claude_messages(raw, counts):
    if not isinstance(raw, list):
        raise ContextError("Claude export chat_messages must be an array")
    messages = []
    for item in raw:
        if not isinstance(item, dict):
            raise ContextError("Invalid Claude exported message")
        role = {"human": "user", "assistant": "assistant"}.get(item.get("sender"))
        if role is None:
            counts["unsupported_messages"] += 1
            continue
        content = item.get("content")
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                    parts.append(block["text"])
                else:
                    counts["unsupported_blocks"] += 1
            text = "\n".join(parts)
        elif isinstance(item.get("text"), str):
            text = item["text"]
        else:
            raise ContextError("Unsupported Claude exported text shape")
        if not text.strip():
            counts["nontext_messages"] += 1
            continue
        sanitized, redacted = redact_text(text)
        messages.append(Message(id=identity(item.get("uuid")), role=role, text=sanitized,
                                timestamp=timestamp(item.get("created_at")), redacted=redacted,
                                artifact_refs=references(item, counts),
                                source_event_ref="export-message:" + identity(item.get("uuid"))))
    return messages


def normalize(raw, provider, namespace, source, counts):
    title = clean(raw.get("name" if provider == "claude" else "title") or "Untitled", 1000)
    cid = identity(raw.get("uuid" if provider == "claude" else "id"))
    created = timestamp(raw.get("created_at" if provider == "claude" else "create_time"))
    updated = timestamp(raw.get("updated_at" if provider == "claude" else "update_time"))
    if provider == "claude":
        variants = [(cid, title, claude_messages(raw.get("chat_messages"), counts))]
    else:
        mapping = raw.get("mapping")
        if not isinstance(mapping, dict) or any(not isinstance(n, dict) for n in mapping.values()):
            raise ContextError("Unsupported ChatGPT exported mapping")
        for key, item in mapping.items():
            identity(key)
            parent = item.get("parent")
            if parent is not None and (not isinstance(parent, str) or parent not in mapping):
                raise ContextError("Broken ChatGPT export branch")
        current = raw.get("current_node")
        if not mapping:
            variants = []
        else:
            if current not in mapping:
                raise ContextError("ChatGPT export lacks an identifiable current branch")
            # Validate every component, including disconnected cycles that have no leaf.
            validated = set()
            for key in mapping:
                visiting = set()
                node = key
                while node is not None and node not in validated:
                    if node in visiting:
                        raise ContextError("Broken or cyclic ChatGPT export branch")
                    visiting.add(node)
                    node = mapping[node].get("parent")
                validated.update(visiting)
            parents = {n.get("parent") for n in mapping.values()}
            leaves = [key for key in mapping if key not in parents and key != current]
            variants = []
            for leaf in [current, *leaves]:
                chain, seen = [], set()
                node = leaf
                while node is not None:
                    if node in seen or node not in mapping:
                        raise ContextError("Broken or cyclic ChatGPT export branch")
                    seen.add(node)
                    item = mapping[node]
                    message = item.get("message")
                    if message is not None:
                        if not isinstance(message, dict):
                            raise ContextError("Invalid ChatGPT exported message")
                        author, content = message.get("author", {}), message.get("content", {})
                        role = author.get("role") if isinstance(author, dict) else None
                        if (role in {"user", "assistant"} and message.get("recipient", "all") in {None, "all"}
                                and isinstance(content, dict) and content.get("content_type") in {"text", "multimodal_text"}
                                and not message.get("metadata", {}).get("is_visually_hidden_from_conversation", False)):
                            parts = content.get("parts")
                            if not isinstance(parts, list):
                                raise ContextError("Invalid ChatGPT exported text parts")
                            text = "\n".join(p for p in parts if isinstance(p, str))
                            counts["unsupported_blocks"] += sum(not isinstance(p, str) for p in parts)
                            if text.strip():
                                sanitized, redacted = redact_text(text)
                                chain.append(Message(id=identity(message.get("id")), role=role, text=sanitized,
                                                     timestamp=timestamp(message.get("create_time")), redacted=redacted,
                                                     artifact_refs=references(message.get("metadata", {}), counts),
                                                     source_event_ref="export-node:" + identity(node)))
                            else:
                                counts["nontext_messages"] += 1
                        else:
                            counts["unsupported_messages"] += 1
                    node = item.get("parent")
                branch_id = cid if leaf == current else cid + ":branch:" + identity(leaf)
                branch_title = title if leaf == current else title[:970] + " [alternative branch]"
                variants.append((branch_id, branch_title, list(reversed(chain))))
                if leaf != current:
                    counts["alternative_branches"] += 1
    for branch_id, branch_title, messages in variants:
        if not messages:
            counts["empty_conversations"] += 1
            continue
        yield NormalizedConversation(adapter="provider-export", namespace=namespace, provider=provider,
                                     source_ref=source, conversation=Conversation(id=branch_id, title=branch_title,
                                     created_at=created, updated_at=updated, messages=messages))


def ingest_export(path, store, *, provider="auto", namespace="account-export"):
    """Validate/spool cleaned text, then commit complete acquisition plus checkpoint."""
    if provider not in {"auto", "claude", "chatgpt"}:
        raise ContextError("Export providers: auto, claude, chatgpt")
    path = checked_path(path)
    before = path.stat()
    counts = dict.fromkeys(("messages", "conversations", "unsupported_messages", "unsupported_blocks",
                           "nontext_messages", "empty_conversations", "alternative_branches", "redacted_messages",
                           "attachment_references"), 0)
    detected = None
    digest = hashlib.sha256()
    identities = set()
    source_ids = set()
    normalized_bytes = 0
    validated = False
    try:
        # Raw input and account/profile metadata never enter a temporary file.
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as spool:
            with conversation_stream(path) as stream:
                for raw in objects(stream):
                    shape = "claude" if "uuid" in raw and "chat_messages" in raw else "chatgpt" if "id" in raw and "mapping" in raw else None
                    if shape is None or (detected and detected != shape) or (provider != "auto" and provider != shape):
                        raise ContextError("Unknown, mixed or mismatched provider export schema")
                    detected = shape
                    cid = identity(raw.get("uuid" if shape == "claude" else "id"))
                    if cid in source_ids:
                        raise ContextError("Duplicate conversation identity in provider export")
                    source_ids.add(cid)
                    provenance = "official-export:" + clean(path.name, 900) + "!/conversations.json"
                    for record in normalize(raw, shape, namespace, provenance, counts):
                        if record.local_id in identities:
                            raise ContextError("Duplicate conversation identity in provider export")
                        identities.add(record.local_id)
                        line = record.model_dump_json() + "\n"
                        normalized_bytes += len(line.encode("utf-8"))
                        if normalized_bytes > MAX_JSON:
                            raise ContextError("Normalized export exceeds 512 MiB; no checkpoint advanced")
                        digest.update(line.encode("utf-8"))
                        spool.write(line)
                        counts["conversations"] += 1
                        counts["messages"] += len(record.conversation.messages)
                        counts["redacted_messages"] += sum(m.redacted for m in record.conversation.messages)
            after = path.stat()
            if (before.st_size, before.st_mtime_ns, before.st_ino, before.st_dev) != (after.st_size, after.st_mtime_ns, after.st_ino, after.st_dev):
                raise ExportChanged("Export changed while reading; checkpoint not advanced")
            if not counts["messages"]:
                raise ContextError("Export contains no supported conversation text; no successful acquisition recorded")
            spool.seek(0)
            state = {"size": after.st_size, "mtime_ns": after.st_mtime_ns, "provider": detected,
                     "file_identity": [after.st_dev, after.st_ino], "parser_revision": PARSER_REVISION,
                     "sha256": digest.hexdigest(), "completed_at": datetime.now(timezone.utc).isoformat(), **counts}
            records = (NormalizedConversation.model_validate_json(line) for line in spool)
            validated = True
            result = store.export_commit("provider-export:" + namespace + ":" + str(path), state, records)
            return {"provider": detected, "coverage": "exported_visible_text_and_branches", "network_requests": 0,
                    "checkpoint": state, **result}
    except ContextError as error:
        if not validated and not isinstance(error, ExportChanged):
            raise ExportRejected(str(error)) from None
        raise
    except (UnicodeError, zipfile.BadZipFile, zlib.error, RecursionError, ValidationError,
            TypeError, AttributeError, KeyError, OverflowError):
        if not validated:
            raise ExportRejected("Unsupported or invalid provider export; source values omitted") from None
        raise ContextError("Cannot acquire provider export; source values omitted and checkpoint unchanged") from None
    except (OSError, RuntimeError):
        raise ContextError("Cannot acquire provider export; source values omitted and checkpoint unchanged") from None


class ExportDirectoryAdapter:
    """Automatic backfill once a user-requested official export finishes downloading."""
    provider = "exports"
    project = None

    def __init__(self, roots=None, *, namespace="account-export"):
        self.roots = [checked_path(p) for p in (roots if roots is not None else [Path.home() / "Downloads"])]
        self.namespace = namespace
        self._observed = {}
        self._retry_after = {}
        self._failures = {}

    def discover(self):
        found = []
        for root in self.roots:
            try:
                with os.scandir(root) as entries:
                    for entry in entries:
                        if not DOWNLOAD_NAME.fullmatch(entry.name):
                            continue
                        try:
                            if entry.is_file(follow_symlinks=False):
                                found.append(Path(entry.path))
                        except OSError:
                            continue
            except OSError:
                continue
        return sorted(found)

    def incremental_sync(self, store, *, max_files=100, notify=None):
        result = dict.fromkeys(("messages", "redacted_messages", "created", "updated", "errors", "oversize_records",
                               "invalid_records", "pending_files", "rejected_files", "unchanged"), 0)
        result["source_errors"] = []
        discovered = self.discover()
        if not discovered:
            return result
        states = store.capture_states()
        processed = 0
        for path in discovered:
            fingerprint = None
            rejection_key = None
            try:
                path = checked_path(path)
                info = path.stat()
                signature = (info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino)
                fingerprint = {"size": info.st_size, "mtime_ns": info.st_mtime_ns,
                               "file_identity": [info.st_dev, info.st_ino], "parser_revision": PARSER_REVISION}
                key = "provider-export:" + self.namespace + ":" + str(path)
                rejection_key = "provider-export-rejected:" + self.namespace + ":" + str(path)
                old = states.get(key, {})
                if all(old.get(k) == value for k, value in fingerprint.items()):
                    continue
                rejected = states.get(rejection_key, {})
                if rejected.get("state") == "rejected" and all(rejected.get(k) == value for k, value in fingerprint.items()):
                    result["rejected_files"] += 1
                    if len(result["source_errors"]) < 8:
                        result["source_errors"].append({"file": clean(path.name, 1000),
                            "reason": rejected["reason"], "state": "rejected_until_source_or_parser_changes"})
                    continue
                result["pending_files"] += 1
                if self._observed.get(path) != signature:
                    self._observed[path] = signature
                    self._retry_after.pop(path, None)
                    self._failures.pop(path, None)
                    continue
                if path in self._failures and len(result["source_errors"]) < 8:
                    result["source_errors"].append(self._failures[path])
                if processed >= max_files or time.monotonic() < self._retry_after.get(path, 0):
                    continue
                # Never parse a download still changing. Resume always observes anew.
                processed += 1
                received = ingest_export(path, store, namespace=self.namespace)
                self._failures.pop(path, None)
                result["pending_files"] -= 1
                for key in ("created", "updated", "unchanged"):
                    result[key] += received[key]
                for key in ("messages", "redacted_messages"):
                    result[key] += received[key + "_committed"]
            except ExportRejected as error:
                # Separate rejection observation, never a successful import cursor.
                # A moving/replaced download and transient read/store failures retry.
                try:
                    after = path.stat()
                    if fingerprint and signature == (after.st_size, after.st_mtime_ns, after.st_dev, after.st_ino):
                        store.capture_commit(rejection_key, {**fingerprint, "state": "rejected",
                            "reason": str(error), "observed_at": datetime.now(timezone.utc).isoformat()}, None)
                        result["pending_files"] -= 1
                        result["rejected_files"] += 1
                except (ContextError, OSError):
                    self._retry_after[path] = time.monotonic() + 60
                    self._failures[path] = {"file": clean(path.name, 1000),
                        "reason": "Cannot retain export rejection observation; retry scheduled"}
                result["errors"] += 1
                result["invalid_records"] += 1
                if len(result["source_errors"]) < 8:
                    result["source_errors"].append({"file": clean(path.name, 1000), "reason": str(error)})
            except (ContextError, OSError) as error:
                result["errors"] += 1
                result["invalid_records"] += 1
                self._retry_after[path] = time.monotonic() + 60
                failure = {"file": clean(path.name, 1000),
                           "reason": str(error) if isinstance(error, ContextError) else "Cannot read exported history"}
                self._failures[path] = failure
                if failure not in result["source_errors"] and len(result["source_errors"]) < 8:
                    result["source_errors"].append(failure)
            if notify:
                notify(result)
        return result
