"""Synthetic selection/privacy checks. Never open the installed conversation store."""
import json
from pathlib import Path
import pytest
from aegis.context import native
from aegis.context.native import NativeSessionAdapter
from aegis.context.store import SQLiteStore
from aegis.context.safety import ContextError

def line(value):return json.dumps(value).encode()+b'\n'
def meta(project,identity='scope-session'):
    return {'type':'session_meta','payload':{'id':identity,'cwd':str(project),'originator':'codex_cli_rs'}}
def message(text,identity='m1'):
    return {'type':'response_item','payload':{'type':'message','role':'user','id':identity,'content':text}}

def source(tmp_path,project):
    path=tmp_path/'rollout-scoped.jsonl';path.write_bytes(line(meta(project))+line(message('synthetic other project canary')))
    return path

def test_foreign_project_never_calls_text_or_image_extractor(tmp_path,monkeypatch):
    path=source(tmp_path,tmp_path/'Other')
    adapter=NativeSessionAdapter('codex',[path],project=tmp_path/'Allowed')
    monkeypatch.setattr(native,'text_blocks',lambda *a,**k:pytest.fail('foreign content reached extraction'))
    images=[];state,delta,_=adapter._read(path,{},image_payloads=images)
    assert delta is None and images==[]
    assert not state['info'] # no excluded project paths/title/identity stored in cursor

def test_codex_foreign_body_not_read_after_header(tmp_path,monkeypatch):
    path=source(tmp_path,tmp_path/'Other');end=len(line(meta(tmp_path/'Other')))
    original=Path.open
    class HeaderOnly:
        def __init__(self,stream):self.stream=stream
        def __enter__(self):return self
        def __exit__(self,*args):self.stream.close()
        def seek(self,*args):return self.stream.seek(*args)
        def tell(self):return self.stream.tell()
        def readline(self,*args):
            assert self.stream.tell()<end,'foreign transcript body was read'
            return self.stream.readline(*args)
    def open_path(candidate,*args,**kwargs):
        stream=original(candidate,*args,**kwargs)
        return HeaderOnly(stream) if candidate==path else stream
    monkeypatch.setattr(Path,'open',open_path)
    adapter=NativeSessionAdapter('codex',[path],project=tmp_path/'Allowed')
    state,delta,details=adapter._read(path,{})
    assert delta is None and state['offset']==path.stat().st_size
    assert details['out_of_scope_files']==1

def test_selected_project_keeps_incremental_messages_and_cursor_across_restart(tmp_path):
    project=tmp_path/'Allowed';path=source(tmp_path,project);store=SQLiteStore(tmp_path/'store.sqlite3')
    adapter=NativeSessionAdapter('codex',[path],project=project)
    assert adapter.incremental_sync(store)['messages']==1
    first=next(iter(store.capture_states().values()))['offset']
    with path.open('ab') as out:out.write(line(message('synthetic selected addition','m2')))
    adapter=NativeSessionAdapter('codex',[path],project=project)
    assert adapter.incremental_sync(store)['messages']==1
    assert next(iter(store.capture_states().values()))['offset']>first
    assert store.status()['messages']==2
    assert adapter.incremental_sync(store)['processed']==0

def test_fresh_header_blocks_larger_foreign_rewrite_despite_cached_allowed_cwd(tmp_path,monkeypatch):
    project=tmp_path/'Allowed';path=source(tmp_path,project);store=SQLiteStore(tmp_path/'store.sqlite3')
    adapter=NativeSessionAdapter('codex',[path],project=project);adapter.incremental_sync(store)
    path.write_bytes(line(meta(tmp_path/'Other'))+line(message('synthetic foreign content '+'x'*2048)))
    monkeypatch.setattr(native,'text_blocks',lambda *a,**k:pytest.fail('cached cwd authorized foreign body'))
    result=adapter.incremental_sync(store)
    assert result['messages']==0 and result['errors']==0 and result['out_of_scope_files']==1
    assert store.status()['messages']==1 # already acquired raw context retained
    assert next(iter(store.capture_states().values()))['info']=={}

def test_excluded_watermark_does_not_lose_later_newly_selected_source(tmp_path):
    project=tmp_path/'Allowed';path=source(tmp_path,tmp_path/'Other');adapter=NativeSessionAdapter('codex',[path],project=project)
    previous,delta,_=adapter._read(path,{})
    assert delta is None and previous['scope_excluded']=='out_of_scope_files'
    path.write_bytes(line(meta(project))+line(message('synthetic newly selected body')))
    state,delta,_=adapter._read(path,previous)
    assert delta is not None and delta.conversation.messages[0].text=='synthetic newly selected body'
    assert 'scope_excluded' not in state

@pytest.mark.parametrize('header',[{}, {'type':'session_meta','payload':{'id':'s'}},meta(''),meta('relative')])
def test_unknown_or_relative_scope_does_not_extract_and_scrubs_cursor(tmp_path,monkeypatch,header):
    path=tmp_path/'rollout-unknown.jsonl';path.write_bytes(line(header)+line(message('synthetic unknown source')))
    monkeypatch.setattr(native,'text_blocks',lambda *a,**k:pytest.fail('unknown source reached extraction'))
    state,delta,details=NativeSessionAdapter('codex',[path],project=tmp_path)._read(path,{})
    assert delta is None and state['info']=={} and details['unknown_scope_files']==1

def test_incomplete_header_recovers_without_consuming_message_before_admission(tmp_path):
    path=tmp_path/'rollout-partial.jsonl';project=tmp_path/'Allowed';encoded=line(meta(project))
    path.write_bytes(encoded[:20]);adapter=NativeSessionAdapter('codex',[path],project=project)
    previous,delta,_=adapter._read(path,{})
    assert delta is None
    with path.open('ab') as out:out.write(encoded[20:]+line(message('synthetic after complete header')))
    state,delta,_=adapter._read(path,previous)
    assert delta.conversation.messages[0].text=='synthetic after complete header'
    assert state['offset']==path.stat().st_size

def test_matching_repeated_metadata_allowed_but_changed_binding_not_committed(tmp_path):
    project=tmp_path/'Allowed';path=source(tmp_path,project);adapter=NativeSessionAdapter('codex',[path],project=project)
    with path.open('ab') as out:out.write(line(meta(project))+line(message('synthetic second allowed','m2')))
    state,delta,_=adapter._read(path,{})
    assert len(delta.conversation.messages)==2
    with path.open('ab') as out:out.write(line(meta(tmp_path/'Other'))+line(message('synthetic foreign','m3')))
    with pytest.raises(ContextError,match='changed; no cursor committed'):adapter._read(path,{})

def test_changed_header_during_read_refuses_cursor_and_delta(tmp_path,monkeypatch):
    project=tmp_path/'Allowed';path=source(tmp_path,project);original=Path.open;changed=[]
    class RacingReader:
        def __init__(self,stream):self.stream=stream
        def __enter__(self):return self
        def __exit__(self,*args):self.stream.close()
        def fileno(self):return self.stream.fileno()
        def tell(self):return self.stream.tell()
        def seek(self,*args):return self.stream.seek(*args)
        def readline(self,*args):
            raw=self.stream.readline(*args)
            if b'response_item' in raw and not changed:
                changed.append(True)
                with original(path,'wb') as out:out.write(line(meta(tmp_path/'Other'))+line(message('synthetic rewritten body')))
            return raw
    def open_path(candidate,*args,**kwargs):
        stream=original(candidate,*args,**kwargs)
        return RacingReader(stream) if candidate==path else stream
    monkeypatch.setattr(Path,'open',open_path)
    with pytest.raises(ContextError,match='header changed'):
        NativeSessionAdapter('codex',[path],project=project)._read(path,{})

@pytest.mark.parametrize('provider',['claude-code','claude-desktop'])
def test_claude_scope_precedes_text_and_inline_processing(tmp_path,monkeypatch,provider):
    path=tmp_path/'session.jsonl'
    path.write_bytes(line(dict(type='user',sessionId='s',cwd=str(tmp_path/'Other'),uuid='m',message={'content':'synthetic foreign text'})))
    monkeypatch.setattr(native,'text_blocks',lambda *a,**k:pytest.fail('foreign Claude text reached processing'))
    state,delta,_=NativeSessionAdapter(provider,[path],project=tmp_path/'Allowed')._read(path,{})
    assert delta is None and state['info']=={}

def test_image_backfill_does_not_process_foreign_text_or_change_primary_cursor(tmp_path,monkeypatch):
    project=tmp_path/'Allowed';path=source(tmp_path,tmp_path/'Other');store=SQLiteStore(tmp_path/'store.sqlite3')
    adapter=NativeSessionAdapter('codex',[path],project=project)
    monkeypatch.setattr(native,'text_blocks',lambda *a,**k:pytest.fail('foreign image pass reached content'))
    assert adapter.incremental_image_backfill(store)['errors']==0
    assert store.capture_states()=={} and store.status()['messages']==0

def test_binding_change_keeps_existing_primary_and_image_cursors_atomic(tmp_path):
    project=tmp_path/'Allowed';path=source(tmp_path,project);store=SQLiteStore(tmp_path/'store.sqlite3')
    adapter=NativeSessionAdapter('codex',[path],project=project);adapter.incremental_sync(store)
    primary=store.capture_states()
    with store.connection() as db:images=list(db.execute('SELECT * FROM image_cursors'))
    with path.open('ab') as out:out.write(line(meta(tmp_path/'Other'))+line(message('synthetic unapproved tail','m2')))
    result=adapter.incremental_sync(store)
    assert result['errors']==1 and result['messages']==0
    assert store.capture_states()==primary and store.status()['messages']==1
    with store.connection() as db:assert list(db.execute('SELECT * FROM image_cursors'))==images

def test_legacy_selected_cursor_revalidated_without_rewind_or_text_replay(tmp_path):
    project=tmp_path/'Allowed';path=source(tmp_path,project);adapter=NativeSessionAdapter('codex',[path],project=project)
    state,_,_=adapter._read(path,{})
    state.pop('project_scope_revision');state.pop('scope_header_sha256')
    resumed,delta,details=adapter._read(path,state)
    assert delta is None and resumed['offset']==state['offset'] and details['rewritten_sources']==0

@pytest.mark.parametrize('provider',['claude-code','claude-desktop'])
@pytest.mark.parametrize('changed',['project','session'])
def test_claude_binding_change_after_selected_message_never_discards_it_silently(tmp_path,provider,changed):
    project=tmp_path/'Allowed';root=tmp_path/'wrappers'
    path=root/'account/session/bucket/.claude/projects/mixed-session.jsonl';path.parent.mkdir(parents=True)
    one={'type':'user','sessionId':'selected','cwd':str(project),'uuid':'one','message':{'role':'user','content':'synthetic selected'}}
    two=dict(one,uuid='two',message={'role':'user','content':'must not extract changed binding'})
    two.update(cwd=str(tmp_path/'Other')) if changed=='project' else two.update(sessionId='different')
    path.write_bytes(line(one)+line(two));store=SQLiteStore(tmp_path/'store.sqlite3')
    result=NativeSessionAdapter(provider,[root],project=project).incremental_sync(store)
    assert result['discovered']==1 and result['errors']==1 and result['messages']==0
    assert store.capture_states()=={} and store.status()['messages']==0

@pytest.mark.parametrize('provider',['codex','claude-code','claude-desktop'])
def test_absolute_guest_workspace_keeps_legacy_project_selection(tmp_path,provider):
    project=Path('/synthetic/guest/workspace');root=tmp_path/'wrappers'
    path=root/'account/session/bucket/.claude/projects/rollout-guest.jsonl';path.parent.mkdir(parents=True)
    if provider=='codex':path.write_bytes(line(meta(project.as_posix()))+line(message('synthetic guest workspace')))
    else:path.write_bytes(line({'type':'user','sessionId':'guest','cwd':project.as_posix(),'uuid':'m','message':{'content':'synthetic guest workspace'}}))
    store=SQLiteStore(tmp_path/'store.sqlite3')
    result=NativeSessionAdapter(provider,[root],project=project).incremental_sync(store)
    assert result['discovered']==1 and result['messages']==1 and result['errors']==0
