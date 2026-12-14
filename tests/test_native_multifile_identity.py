"""Source identities and legacy compatibility on synthetic JSONL/new SQLite only."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess

import pytest

from aegis.context import artifacts, native
from aegis.context.models import SemanticItem
from aegis.context.native import NativeSessionAdapter
from aegis.context.store import SQLiteStore


MACHINE = dict(machine_id='synthetic', machine_name='synthetic', runtime='local')
PNG = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jC7sAAAAASUVORK5CYII=')


@pytest.fixture(autouse=True)
def synthetic_io_only(tmp_path, monkeypatch):
    connect = sqlite3.connect
    allowed = tmp_path.as_uri() + '/'
    def fixture_sql(database, *args, **kwargs):
        assert str(database).startswith(allowed), 'nonfixture SQLite refused'
        return connect(database, *args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail('network/process lifecycle outside source-only fixture')
    monkeypatch.setattr(sqlite3, 'connect', fixture_sql)
    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)


def line(record):
    return json.dumps(record, separators=(',', ':')).encode() + b'\n'


def message(text, identity=None, *, transport='desktop_legacy', image=False):
    content = [dict(type='input_text', text=text)]
    if image:
        content.append(dict(type='input_image', image_url='data:image/png;base64,' + base64.b64encode(PNG).decode()))
    if transport == 'desktop_legacy':
        payload = dict(type='user_message', message=content if image else text)
        if identity is not None:
            payload['id'] = identity
        return dict(type='event_msg', payload=payload)
    if transport == 'desktop_item':
        item = dict(type='UserMessage', content=content)
        if identity is not None:
            item['id'] = identity
        return dict(type='event_msg', payload=dict(type='item_completed', item=item))
    payload = dict(type='message', role='user', content=content)
    if identity is not None:
        payload['id'] = identity
    return dict(type='response_item', payload=payload)


def source(tmp_path, name='a', *, sid='synthetic-session', transport='desktop_legacy', text='VISIBLE_A', identity=None, image=False):
    root = tmp_path / 'sessions'
    root.mkdir(exist_ok=True)
    path = root / ('rollout-' + name + '.jsonl')
    header = line(dict(type='session_meta', payload=dict(id=sid, cwd=str(tmp_path / 'workspace'),
                  originator='codex_cli_rs' if transport == 'cli' else 'Codex Desktop')))
    path.write_bytes(header + line(message(text, identity, transport=transport, image=image)))
    return path, len(header)


def adapter(path, *, project=None):
    return NativeSessionAdapter('codex', [path], project=project, machine=MACHINE)


def source_key(agent, path):
    return json.dumps([agent.provider, agent.namespace, agent.project, str(path)])


def rows(store):
    return [m for r in store.export()['records'] for m in r['conversation']['messages']]


def append(path, record):
    with path.open('ab') as stream:
        stream.write(line(record))


def seed_legacy(agent, store, path, *, image_only=False):
    """Faithfully retain the old byte IDs, cursors and image associations."""
    images = []
    state, delta, _ = agent._read(path, {}, image_payloads=images, images_only=image_only)
    state.pop('message_identity')
    state.pop('identity_anchor', None)
    mapping = {}
    for item in delta.conversation.messages:
        offset = item.source_event_ref.rsplit(':', 1)[1]
        mapping[item.id] = 'byte-' + offset
        item.id, item.source_event_ref = mapping[item.id], 'byte:' + offset
    images = [(mapping[identity], part) for identity, part in images]
    key = source_key(agent, path)
    if image_only:
        with store.connection(write=True) as db:
            artifacts.schema(db)
            store._merge_capture(db, delta)
            artifacts.save_inline(db, delta, images, journal=False)
            state['image_revision'] = 2
            db.execute('INSERT INTO image_cursors VALUES (?,?)', (key, json.dumps(state)))
    else:
        store.capture_commit(key, state, delta, image_payloads=images)
    return state, delta


@pytest.mark.parametrize('transport', ['desktop_legacy', 'desktop_item', 'cli'])
def test_same_session_idless_equal_offsets_in_two_sources_survive(tmp_path, transport):
    first, offset = source(tmp_path, 'a', transport=transport, text='VISIBLE_A')
    second, other = source(tmp_path, 'b', transport=transport, text='VISIBLE_B')
    assert offset == other
    agent = adapter(first.parent)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    result = agent.incremental_sync(store)
    assert result['messages'] == 2 and result['errors'] == 0
    captured = rows(store)
    assert {m['text'] for m in captured} == {'VISIBLE_A', 'VISIBLE_B'}
    assert len({m['id'] for m in captured}) == len({m['source_event_ref'] for m in captured}) == 2
    assert all(m['id'].startswith('source-') and m['source_event_ref'].startswith('source:') for m in captured)
    assert all(state['offset'] == state['size'] and state['parser_revision'] == 2 for state in store.capture_states().values())
    assert adapter(first.parent).incremental_sync(store)['processed'] == 0


def test_real_native_ids_still_update_across_files_and_same_offset_sessions_stay_separate(tmp_path):
    first, _ = source(tmp_path, 'a', identity='native-id', text='VISIBLE_A')
    second, _ = source(tmp_path, 'b', identity='native-id', text='VISIBLE_B')
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    assert adapter(first.parent).incremental_sync(store)['messages'] == 2
    assert [m['id'] for m in rows(store)] == ['native-id']
    append(second, message('updated native value', 'native-id'))
    adapter(first.parent).incremental_sync(store)
    assert len(rows(store)) == 1 and rows(store)[0]['text'] == 'updated native value'
    source(tmp_path, 'c', sid='synthetic-other', text='other session')
    adapter(first.parent).incremental_sync(store)
    assert store.status()['conversations'] == store.status()['messages'] == 2


def test_append_restart_keeps_source_token_not_mtime_size_or_project_selector(tmp_path):
    path, _ = source(tmp_path)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    plain = adapter(path)
    plain.incremental_sync(store)
    old_id = rows(store)[0]['id']
    original = store.capture_states()[source_key(plain, path)]['message_identity']
    selected = adapter(path, project=tmp_path / 'workspace')
    selected.incremental_sync(store)
    assert len(rows(store)) == 1 and rows(store)[0]['id'] == old_id
    append(path, message('after restart'))
    assert adapter(path).incremental_sync(store)['messages'] == 1
    assert len(rows(store)) == 2
    assert store.capture_states()[source_key(plain, path)]['message_identity'] == original
    selected.incremental_sync(store)
    assert len(rows(store)) == 2
    assert all(state['message_identity'] == original for state in store.capture_states().values())


def test_legacy_primary_cutover_shared_with_project_alias_and_image_replay(tmp_path):
    path, offset = source(tmp_path, image=True, text='legacy image')
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    plain = adapter(path)
    legacy, _ = seed_legacy(plain, store, path)
    old_id = 'byte-' + str(offset)
    record = store.export()['records'][0]
    from aegis.context.models import NormalizedConversation
    retained = NormalizedConversation.model_validate(record)
    retained.conversation.items = [SemanticItem(id='decision', kind='decision', text='synthetic decision', message_ids=[old_id])]
    store.ingest([retained])
    selected = adapter(path, project=tmp_path / 'workspace')
    assert selected.incremental_sync(store)['errors'] == 0
    assert len(rows(store)) == 1 and rows(store)[0]['id'] == old_id
    append(path, message('new after cutover', image=True))
    assert adapter(path).incremental_sync(store)['errors'] == 0
    captured = rows(store)
    assert len(captured) == 2 and any(m['id'] == old_id for m in captured)
    assert sum(m['id'].startswith('source-') for m in captured) == 1
    selected.incremental_sync(store)
    assert len(rows(store)) == 2
    assert all(s['message_identity']['cutover'] == legacy['offset'] for s in store.capture_states().values())
    assert store.export()['records'][0]['conversation']['items'][0]['message_ids'] == [old_id]
    with store.connection() as db:
        assert {r[0] for r in db.execute('SELECT message_id FROM image_sources')} == {m['id'] for m in captured}
    before = store.capture_states()
    assert adapter(path).incremental_image_backfill(store)['errors'] == 0
    assert store.capture_states() == before and len(rows(store)) == 2
    path.unlink()
    assert artifacts.export_image(store, hashlib.sha256(PNG).hexdigest(), tmp_path / 'retained.png')['bytes'] == len(PNG)


@pytest.mark.parametrize('excluded', ['out_of_scope_files', 'unknown_scope_files'])
def test_excluded_eof_watermark_is_not_a_legacy_acquired_cutover(tmp_path, excluded):
    path, _ = source(tmp_path)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    selected = adapter(path, project=tmp_path / 'wrong-project')
    state, _, _ = selected._read(path, {})
    state.update(scope_excluded=excluded)
    store.capture_commit(source_key(selected, path), state, None)
    plain = adapter(path)
    assert plain.incremental_sync(store)['errors'] == 0
    assert rows(store)[0]['id'].startswith('source-')
    assert store.capture_states()[source_key(plain, path)]['message_identity']['cutover'] == 0


def test_legacy_multifile_image_enrichment_is_refused_without_changing_owned_data(tmp_path):
    first, _ = source(tmp_path, 'a', text='VISIBLE_A', image=True)
    second, _ = source(tmp_path, 'b', text='VISIBLE_B', image=True)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    seed_legacy(adapter(first), store, first)
    seed_legacy(adapter(second), store, second)
    before, data = store.capture_states(), store.export()
    result = adapter(first.parent).incremental_image_backfill(store)
    assert result['failure_types'] == {'LegacyImageIdentityError': 2} and result['errors'] == 2
    assert store.capture_states() == before and store.export() == data
    with store.connection() as db:
        assert db.execute('SELECT count(*) FROM image_cursors').fetchone()[0] == 0
    assert artifacts.export_image(store, hashlib.sha256(PNG).hexdigest(), tmp_path / 'kept.png')['bytes'] == len(PNG)


def test_legacy_image_only_cursor_does_not_make_primary_virgin(tmp_path):
    path, _ = source(tmp_path, image=True)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    agent = adapter(path)
    seed_legacy(agent, store, path, image_only=True)
    before = store.export()
    assert store.capture_states() == {}
    result = agent.incremental_sync(store)
    assert result['failure_types'] == {'LegacyImageIdentityError': 1}
    assert store.capture_states() == {} and store.export() == before


def test_new_image_only_context_is_reused_by_first_primary_pass(tmp_path):
    path, _ = source(tmp_path, image=True)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    assert adapter(path).incremental_image_backfill(store)['errors'] == 0
    assert store.capture_states() == {}
    before = rows(store)
    assert before[0]['id'].startswith('source-')
    assert adapter(path).incremental_sync(store)['errors'] == 0
    assert rows(store) == before


@pytest.mark.parametrize('legacy', [True, False])
@pytest.mark.parametrize('replace_file', [True, False])
def test_idless_rewrite_or_replacement_refuses_and_does_not_commit_cursor(tmp_path, legacy, replace_file):
    path, _ = source(tmp_path, text='OLD_WORD')
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    agent = adapter(path)
    if legacy:
        seed_legacy(agent, store, path)
    else:
        agent.incremental_sync(store)
    before, data = store.capture_states(), store.export()
    replacement = path.read_bytes().replace(b'OLD_WORD', b'NEW_WORD')
    if replace_file:
        candidate = tmp_path / 'replacement.jsonl'
        candidate.write_bytes(replacement)
        os.replace(candidate, path)
    else:
        path.write_bytes(replacement)
        stamp = path.stat().st_mtime_ns + 1_000_000
        os.utime(path, ns=(stamp, stamp))
    result = adapter(path).incremental_sync(store)
    assert result['failure_types'] == {'MessageIdentityError': 1}
    assert result['invalid_records'] == 0
    assert store.capture_states() == before and store.export() == data


def test_native_only_rewrite_retains_update_and_next_idless_append_is_qualified(tmp_path):
    path, _ = source(tmp_path, identity='native-id', text='OLD_WORD')
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    adapter(path).incremental_sync(store)
    path.write_bytes(path.read_bytes().replace(b'OLD_WORD', b'NEW_WORD'))
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    assert adapter(path).incremental_sync(store)['errors'] == 0
    assert rows(store)[0]['id'] == 'native-id' and rows(store)[0]['text'] == 'NEW_WORD'
    append(path, message('new idless append'))
    assert adapter(path).incremental_sync(store)['errors'] == 0
    assert len(rows(store)) == 2 and rows(store)[1]['id'].startswith('source-')


def test_conflicting_project_alias_cutover_is_not_silently_adopted(tmp_path):
    path, _ = source(tmp_path)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    plain = adapter(path)
    plain.incremental_sync(store)
    state = copy.deepcopy(store.capture_states()[source_key(plain, path)])
    state['message_identity']['cutover'] += 1
    selected = adapter(path, project=tmp_path / 'workspace')
    store.capture_commit(source_key(selected, path), state, None)
    append(path, message('after conflicting metadata'))
    before = store.capture_states()
    assert adapter(path).incremental_sync(store)['failure_types'] == {'MessageIdentityError': 1}
    assert store.capture_states() == before and len(rows(store)) == 1


def test_stat_to_open_replacement_is_refused_before_extraction(tmp_path, monkeypatch):
    path, _ = source(tmp_path, 'a')
    replacement, _ = source(tmp_path, 'b', text='VISIBLE_B')
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    original = Path.open
    def replaced(candidate, *args, **kwargs):
        return original(replacement if candidate == path and args and args[0] == 'rb' else candidate, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', replaced)
    monkeypatch.setattr(native, 'text_blocks', lambda *a, **kw: pytest.fail('unbound source content selected'))
    result = adapter(path).incremental_sync(store)
    assert result['failure_types'] == {'MessageIdentityError': 1}
    assert store.capture_states() == {} and store.status()['messages'] == 0


@pytest.mark.parametrize('image_pass', [False, True])
def test_exclusion_reentry_cannot_erase_acquired_generation(tmp_path, image_pass):
    path, _ = source(tmp_path, text='VISIBLE_A', image=image_pass)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    selected = adapter(path, project=tmp_path / 'workspace')
    if image_pass:
        selected.incremental_image_backfill(store)
        before = selected._image_states(store)
    else:
        selected.incremental_sync(store)
        before = store.capture_states()
    original = path.read_bytes()
    assert b'workspace' in original
    foreign = original.replace(b'workspace', b'elsewhere')
    assert len(foreign) == len(original)
    path.write_bytes(foreign)
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    if image_pass:
        assert selected.incremental_image_backfill(store)['errors'] == 0
        excluded = selected._image_states(store)
    else:
        assert selected.incremental_sync(store)['errors'] == 0
        excluded = store.capture_states()
    assert next(iter(excluded.values()))['identity_anchor']['message_identity'] == next(iter(before.values()))['message_identity']
    reentry = original.replace(b'VISIBLE_A', b'VISIBLE_B')
    path.write_bytes(reentry)
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    if image_pass:
        result = selected.incremental_image_backfill(store)
        assert selected._image_states(store) == excluded
    else:
        result = selected.incremental_sync(store)
        assert store.capture_states() == excluded
    assert result['failure_types'] == {'MessageIdentityError': 1}
    assert [m['text'] for m in rows(store)] == ['VISIBLE_A']


def test_rewrite_refusal_range_survives_a_committed_native_only_prefix(tmp_path, monkeypatch):
    path, _ = source(tmp_path, identity='native-a', text='OLD_WORD')
    append(path, message('old tail', 'native-b'))
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    adapter(path).incremental_sync(store)
    header = path.read_bytes().splitlines(keepends=True)[0]
    prefix = line(message('NEW_WORD', 'native-a'))
    path.write_bytes(header + prefix + line(message('new tail')))
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    monkeypatch.setattr(native, 'MAX_LINE', 1024)
    monkeypatch.setattr(native, 'PASS_BYTES', 1024 + len(header) + len(prefix) - 1)
    first = adapter(path).incremental_sync(store)
    assert first['errors'] == 0 and first['messages'] == 1
    before = store.capture_states()
    assert next(iter(before.values()))['offset'] < path.stat().st_size
    second = adapter(path).incremental_sync(store)
    assert second['failure_types'] == {'MessageIdentityError': 1}
    assert store.capture_states() == before


def test_retired_legacy_image_range_does_not_block_new_generation_append(tmp_path):
    path, _ = source(tmp_path, image=True, text='old image ' + 'x' * 1500)
    store = SQLiteStore(tmp_path / 'new.sqlite3')
    seed_legacy(adapter(path), store, path, image_only=True)
    old_size = path.stat().st_size
    header = path.read_bytes().splitlines(keepends=True)[0]
    path.write_bytes(header + line(message('new native generation', 'native-new')))
    stamp = path.stat().st_mtime_ns + 1_000_000
    os.utime(path, ns=(stamp, stamp))
    assert adapter(path).incremental_sync(store)['errors'] == 0
    context = next(iter(store.capture_states().values()))['message_identity']
    assert context['legacy_images_before'] == 0
    assert context['reject_before'] == path.stat().st_size
    append(path, message('legitimate new idless image', image=True))
    assert path.stat().st_size < old_size
    assert adapter(path).incremental_sync(store)['errors'] == 0
    assert sum(m['id'].startswith('source-') for m in rows(store)) == 1
