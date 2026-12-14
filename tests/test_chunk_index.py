"""Real SQLite/FTS controls for opt-in row deletion and legacy writers."""
import hashlib
import json
import sqlite3

import pytest

from aegis.context import chunk_index as index
from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore


def record(identity, text='synthetic searchable words', *, messages=1):
    return NormalizedConversation(adapter='generic', namespace='fixture', provider='fixture', source_ref='fixture',
        conversation=Conversation(id=identity, title='Synthetic fixture',
            messages=[Message(id=str(i), role='user', text=text) for i in range(messages)]))


def enable(store):
    with store.connection(write=True) as db:
        index.initialize(db)


def chunks(store):
    with store.connection() as db:
        return [tuple(r) for r in db.execute('SELECT rowid,* FROM chunks ORDER BY rowid')]


def test_default_store_does_not_initialize_optional_schema(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');store.ingest([record('one')])
    with store.connection() as db:
        assert not index.available(db)
        assert db.execute("SELECT count(*) FROM sqlite_master WHERE name=?",(index.TABLE,)).fetchone()[0]==0


def test_initialize_is_explicit_transactional_and_does_not_backfill(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');store.ingest([record('one')])
    before=chunks(store)
    with store.connection(write=True) as db:
        index.initialize(db);index.initialize(db)
        assert not db.execute(f'SELECT * FROM {index.TABLE}').fetchall()
    assert chunks(store)==before
    db=sqlite3.connect(':memory:')
    with pytest.raises(ContextError):index.initialize(db)
    assert not db.execute("SELECT 1 FROM sqlite_master").fetchall();db.close()


def test_first_update_adopts_only_changed_conversation_then_uses_rowids(tmp_path,monkeypatch):
    store=SQLiteStore(tmp_path/'context.sqlite3');a,b=record('one'),record('other')
    store.ingest([a,b]);enable(store)
    a.conversation.messages[0].text='first replacement';store.ingest([a])
    before=[r for r in chunks(store) if r[1]==b.local_id]
    calls=[];original=index.remove
    def remove(*args):
        fast=original(*args);calls.append(fast);return fast
    monkeypatch.setattr(index,'remove',remove)
    a.conversation.messages[0].text='second replacement';store.ingest([a])
    assert calls==[True]
    assert [r for r in chunks(store) if r[1]==b.local_id]==before
    assert len([r for r in chunks(store) if r[1]==a.local_id])==1
    assert store.query('replacement')['results']


@pytest.mark.parametrize('fault',['digest','malformed','checksum','duplicate','negative','boolean','empty','foreign','missing','oversize'])
def test_bad_or_stale_cache_falls_back_without_deleting_other_conversations(tmp_path,fault):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a,b=record('one'),record('other');store.ingest([a,b]);before=chunks(store)
    own=[r[0] for r in before if r[1]==a.local_id];foreign=[r[0] for r in before if r[1]==b.local_id]
    with store.connection(write=True) as db:
        raw=json.dumps(own);digest=a.digest
        if fault=='digest':digest='0'*64
        elif fault=='malformed':raw='['
        elif fault=='duplicate':raw=json.dumps(own+own)
        elif fault=='negative':raw='[-1]'
        elif fault=='boolean':raw='[true]'
        elif fault=='empty':raw='[]'
        elif fault=='foreign':raw=json.dumps(foreign)
        elif fault=='missing':raw='[9223372036854775807]'
        elif fault=='oversize':raw=' '*(index.MAX_BYTES+1)
        checksum='0'*64 if fault=='checksum' else hashlib.sha256(raw.encode()).hexdigest()
        db.execute(f'UPDATE {index.TABLE} SET digest=?,row_ids=?,row_ids_sha256=? WHERE conversation_id=?',(digest,raw,checksum,a.local_id))
        assert index._row_ids(db,a.local_id,a.digest,1) is None
    a.conversation.messages[0].text='changed';store.ingest([a])
    after=chunks(store)
    assert [r for r in after if r[1]==b.local_id]==[r for r in before if r[1]==b.local_id]
    assert len([r for r in after if r[1]==a.local_id])==1


def test_legacy_writer_updates_invalidate_cache_and_roundtrip_without_duplicates(tmp_path,monkeypatch):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a=record('one');store.ingest([a])
    with monkeypatch.context() as patch:
        patch.setattr(index,'available',lambda db:False)
        a.conversation.messages[0].text='legacy changed';store.ingest([a])
    a.conversation.messages[0].text='new writer again';store.ingest([a])
    assert len(chunks(store))==1
    with store.connection() as db:
        assert index._row_ids(db,a.local_id,a.digest,1)
    assert not store.query('legacy')['results']


def test_failed_capture_rolls_back_conversation_chunks_index_and_cursor(tmp_path,monkeypatch):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a=record('one');store.capture_commit('fixture',{'offset':1},a)
    before=chunks(store)
    with store.connection() as db:
        cache=tuple(db.execute(f'SELECT * FROM {index.TABLE}').fetchone())
    def fail(*args):raise ContextError('Synthetic failure')
    monkeypatch.setattr(index,'remember',fail)
    a.conversation.messages[0].text='must roll back'
    with pytest.raises(ContextError):store.capture_commit('fixture',{'offset':2},a)
    assert chunks(store)==before and store.capture_states()['fixture']=={'offset':1}
    with store.connection() as db:assert tuple(db.execute(f'SELECT * FROM {index.TABLE}').fetchone())==cache
    assert not store.query('rollback')['results']


def test_unsupported_optional_schema_refuses_before_ingest(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');store.ingest([record('one')]);before=chunks(store)
    with store.connection(write=True) as db:db.execute(f'CREATE TABLE {index.TABLE}(different TEXT)')
    with pytest.raises(ContextError):store.ingest([record('two')])
    assert chunks(store)==before and store.status()['conversations']==1


def test_index_row_limit_falls_back_and_does_not_leave_truncated_map(tmp_path,monkeypatch):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    monkeypatch.setattr(index,'MAX_ROWS',2)
    a=record('one',messages=3);store.ingest([a])
    with store.connection() as db:assert not db.execute(f'SELECT * FROM {index.TABLE}').fetchall()
    a.conversation.messages[0].text='update';store.ingest([a])
    assert len(chunks(store))==3


def test_fast_delete_work_does_not_scale_with_unrelated_fts_rows(tmp_path):
    steps=[]
    for unrelated in (100,1000):
        store=SQLiteStore(tmp_path/f'{unrelated}.sqlite3');enable(store)
        a=record('one');store.ingest([a])
        with store.connection(write=True) as db:
            db.executemany('INSERT INTO chunks VALUES (?,?,?,?,?,?,?,?)',[(f'other-{i}','m','user','fixture','synthetic text','','','fixture') for i in range(unrelated)])
            counter=[0]
            def progress():counter[0]+=1;return 0
            db.set_progress_handler(progress,1)
            assert index.remove(db,a.local_id,a.digest,1)
            db.set_progress_handler(None,0)
            steps.append(counter[0])
            assert db.execute('SELECT count(*) FROM chunks').fetchone()[0]==unrelated
    assert steps[1] < steps[0]*2


def test_sqlite_backup_retains_optional_index_and_offline_search(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a=record('one');store.ingest([a]);restored=tmp_path/'restored.sqlite3'
    with store.connection() as db:
        with sqlite3.connect(restored) as destination:db.backup(destination)
    recovered=SQLiteStore(restored)
    with recovered.connection() as db:assert index._row_ids(db,a.local_id,a.digest,1)
    assert recovered.query('searchable')['results']
    a.conversation.messages[0].text='after restore';recovered.ingest([a])
    assert len(chunks(recovered))==1 and recovered.query('restore')['results']


def test_more_than_one_parameter_batch_preserves_foreign_rows(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a,b=record('one',messages=index.BATCH+2),record('other')
    store.ingest([a,b]);before=[r for r in chunks(store) if r[1]==b.local_id]
    a.conversation.messages[0].text='changed';store.ingest([a])
    assert len([r for r in chunks(store) if r[1]==a.local_id])==index.BATCH+2
    assert [r for r in chunks(store) if r[1]==b.local_id]==before


def test_unchanged_record_does_not_backfill_or_rewrite_fts(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');a=record('one');store.ingest([a]);enable(store)
    before=chunks(store)
    assert store.ingest([a])==dict(created=0,updated=0,unchanged=1)
    assert chunks(store)==before
    with store.connection() as db:assert not db.execute(f'SELECT * FROM {index.TABLE}').fetchall()


def test_native_image_cursor_and_full_backup_restore_without_originals(tmp_path,monkeypatch):
    import base64
    from pathlib import Path
    import socket
    from aegis.context.native import NativeSessionAdapter
    from aegis.context import artifacts
    from aegis.context.backup import make_backup,restore_backup
    from aegis.context.transfer import handoff
    def no_network(*args,**kwargs):raise AssertionError('Fixture network refused')
    monkeypatch.setattr(socket,'socket',no_network);monkeypatch.setattr(socket,'getaddrinfo',no_network)
    png=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jC7sAAAAASUVORK5CYII=')
    image=tmp_path/'owned.png';image.write_bytes(png)
    source=tmp_path/'rollout-fixture.jsonl'
    records=[dict(type='session_meta',payload=dict(id='owned-session',cwd=str(tmp_path),originator='Codex Desktop')),
        dict(type='event_msg',payload=dict(type='item_completed',item=dict(id='m1',type='UserMessage',content=[dict(type='text',text='Searchable screenshot fixture'),dict(type='local_image',path=str(image))])))]
    source.write_text(''.join(json.dumps(r)+'\n' for r in records),encoding='utf-8')
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    adapter=NativeSessionAdapter('codex',[source])
    assert adapter.incremental_sync(store)['errors']==0
    with source.open('a',encoding='utf-8') as output:
        output.write(json.dumps(dict(type='event_msg',payload=dict(type='item_completed',item=dict(id='m2',type='AgentMessage',content=[dict(type='text',text='Retained screenshot answer')]))))+'\n')
    assert adapter.incremental_sync(store)['messages']==1
    cursors=store.capture_states()
    assert adapter.incremental_sync(store)['messages']==0 and store.capture_states()==cursors
    with store.connection() as db:assert db.execute(f'SELECT count(*) FROM {index.TABLE}').fetchone()[0]==1
    digest=hashlib.sha256(png).hexdigest();source.unlink();image.unlink()
    archive=make_backup(store.path,tmp_path/'backups');restored=tmp_path/'restored.sqlite3'
    restore_backup(Path(archive['output']),restored);recovered=SQLiteStore(restored)
    assert recovered.capture_states()==cursors and recovered.query('screenshot')['results']
    assert digest in handoff(recovered,'codex',task='screenshot')
    artifacts.export_image(recovered,digest,tmp_path/'recovered.png')
    assert (tmp_path/'recovered.png').read_bytes()==png
    with recovered.connection() as db:
        marker=db.execute(f'SELECT digest,conversation_id FROM {index.TABLE}').fetchone()
        assert index._row_ids(db,marker[1],marker[0],2)


def test_valid_subset_with_recomputed_checksum_cannot_leave_stale_search_rows(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a=record('one','obsolete needle',messages=2);store.ingest([a])
    with store.connection(write=True) as db:
        row=db.execute(f'SELECT row_ids FROM {index.TABLE}').fetchone()
        raw=json.dumps(json.loads(row[0])[:1])
        db.execute(f'UPDATE {index.TABLE} SET row_ids=?,row_ids_sha256=?',(raw,hashlib.sha256(raw.encode()).hexdigest()))
    a.conversation.messages[0].text='new words';a.conversation.messages[1].text='new words'
    store.ingest([a])
    assert len(chunks(store))==2 and not store.query('obsolete')['results']


@pytest.mark.parametrize('foreign',[False,True])
def test_legacy_a_b_a_cycle_cannot_reuse_stale_partial_index(tmp_path,monkeypatch,foreign):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    original=record('one','original text',messages=2)
    records=[original,record('other')] if foreign else [original]
    store.ingest(records)
    with monkeypatch.context() as patch:
        patch.setattr(index,'available',lambda db:False)
        store.ingest([record('one','intermediate text')])
        store.ingest([original.model_copy(deep=True)])
    original.conversation.messages[0].text='final text';original.conversation.messages[1].text='final text'
    store.ingest([original])
    assert len(chunks(store))==2+int(foreign)
    assert not store.query('intermediate')['results'] and not store.query('original')['results']


def test_prior_count_uses_exact_python_chunking_for_unicode_nul_and_items():
    from aegis.context.models import SemanticItem
    a=record('one','\0'+'界'*8000)
    a.conversation.items=[SemanticItem(id='decision',kind='decision',text='😀'*4001,message_ids=['0'])]
    assert index.prior_count(a.model_dump_json(),a.digest,a.local_id)==5
    assert index.prior_count(a.model_dump_json(),'0'*64,a.local_id) is None
    assert index.prior_count(a.model_dump_json(),a.digest,'different') is None
    assert index.prior_count('{',a.digest,a.local_id) is None


def test_explicit_preparation_refuses_incompatible_controller_backup(tmp_path,monkeypatch):
    from aegis.context import backup
    store=SQLiteStore(tmp_path/'context.sqlite3');store.ingest([record('one')])
    monkeypatch.setattr(backup,'TABLES',backup.TABLES-{index.TABLE})
    with pytest.raises(ContextError),store.connection(write=True) as db:index.initialize(db)
    with store.connection() as db:assert not index.available(db)


def test_actual_ingest_work_avoids_archive_wide_fts_scan(tmp_path):
    steps=[]
    for unrelated in (100,1000):
        store=SQLiteStore(tmp_path/f'actual-{unrelated}.sqlite3');enable(store)
        a=record('one');store.ingest([a])
        with store.connection(write=True) as db:
            db.executemany('INSERT INTO chunks VALUES (?,?,?,?,?,?,?,?)',[(f'other-{i}','m','user','fixture','synthetic text','','','fixture') for i in range(unrelated)])
            counter=[0]
            def progress():counter[0]+=1;return 0
            a.conversation.messages[0].text='actual updated words'
            db.set_progress_handler(progress,1)
            assert store._ingest(db,[a])['updated']==1
            db.set_progress_handler(None,0)
            assert db.execute('SELECT count(*) FROM chunks').fetchone()[0]==unrelated+1
            steps.append(counter[0])
    assert steps[1] < steps[0]*2


def test_byte_limit_is_applied_before_multibyte_cache_enters_python(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3');enable(store)
    a=record('one');store.ingest([a])
    raw='"'+'界'*(index.MAX_BYTES//3+1)+'"'
    assert len(raw)<index.MAX_BYTES<len(raw.encode())
    with store.connection(write=True) as db:
        db.execute(f'UPDATE {index.TABLE} SET row_ids=?,row_ids_sha256=?',(raw,hashlib.sha256(raw.encode()).hexdigest()))
        def bounded_text(value):
            if len(value)>index.MAX_BYTES:raise AssertionError('Cache payload fetched before byte limit')
            return value.decode('utf-8')
        db.text_factory=bounded_text
        assert index._row_ids(db,a.local_id,a.digest,1) is None
