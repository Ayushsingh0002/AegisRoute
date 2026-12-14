"""Cache key syntax, never authorization/cutover state; synthetic metadata only."""
import copy
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.context.native import MessageIdentityError, NativeSessionAdapter, _PeerStates


def agent(tmp_path):
    return NativeSessionAdapter('codex',[tmp_path],project=tmp_path/'selected',
                                machine={'machine_id':'synthetic','machine_name':'synthetic','runtime':'synthetic'})


def state(offset=10):
    return {'info':{'id':'synthetic-session'},'offset':offset,'size':100,
            'mtime':1,'file_identity':[1,2]}


def key(path, *, project='SYNTHETIC_OTHER_PROJECT', namespace='local'):
    return json.dumps(['codex',namespace,project,str(path)])


def stat():
    return SimpleNamespace(st_dev=1,st_ino=2,st_size=100,st_mtime_ns=1)


def test_committed_cutover_replacements_are_visible_after_cache_warmup(tmp_path):
    adapter=agent(tmp_path);path=tmp_path/'rollout-synthetic.jsonl';source=key(path)
    states=_PeerStates({source:state()})
    assert adapter._source_context(path,stat(),states,{})['cutover']==10
    states[source]=state(25)
    assert adapter._source_context(path,stat(),states,{})['cutover']==25
    states[source]['offset']=-1
    with pytest.raises(MessageIdentityError,match='Invalid primary identity'):
        adapter._source_context(path,stat(),states,{})


def test_cross_project_anchor_still_vetoes_unproven_alias_after_cache_warmup(tmp_path):
    adapter=agent(tmp_path);path=tmp_path/'new.jsonl'
    anchor=state(60)
    raw={key(tmp_path/'old.jsonl'): {'scope_excluded':True,'identity_anchor':anchor}}
    expected=adapter._source_context(path,stat(),copy.deepcopy(raw),{})
    states=_PeerStates(raw)
    assert adapter._source_context(path,stat(),states,{})==expected
    assert expected['generation']==1 and expected['reject_before']==100
    anchor['offset']=-1
    with pytest.raises(MessageIdentityError,match='Invalid primary identity'):
        adapter._source_context(path,stat(),states,{})


def test_cross_project_invalid_anchor_is_not_filtered_by_selected_workspace(tmp_path):
    adapter=agent(tmp_path)
    raw={key(tmp_path/'other.jsonl'): {'scope_excluded':True,'identity_anchor':{'info':{}}}}
    for view in (raw,_PeerStates(raw)):
        with pytest.raises(MessageIdentityError,match='Invalid historical session'):
            list(adapter._primary_peers(view))


def test_new_and_removed_peer_keys_are_visible_within_same_pass(tmp_path):
    adapter=agent(tmp_path);first=key(tmp_path/'first.jsonl');second=key(tmp_path/'second.jsonl')
    states=_PeerStates({first:state()})
    assert len(list(adapter._primary_peers(states)))==1
    states[second]=state(30)
    assert {s['offset'] for _,s in adapter._primary_peers(states)}=={10,30}
    del states[first]
    assert [s['offset'] for _,s in adapter._primary_peers(states)]==[30]


def test_relative_legacy_source_names_follow_current_directory(tmp_path,monkeypatch):
    adapter=agent(tmp_path);a=tmp_path/'a';b=tmp_path/'b';a.mkdir();b.mkdir()
    states=_PeerStates({key('rollout-relative.jsonl'):state()})
    monkeypatch.chdir(a);first=list(adapter._primary_peers(states))[0][0]
    monkeypatch.chdir(b);second=list(adapter._primary_peers(states))[0][0]
    assert first==os.path.normcase(str(a/'rollout-relative.jsonl'))
    assert second==os.path.normcase(str(b/'rollout-relative.jsonl'))


def test_malformed_and_other_namespace_keys_retain_original_ignore_semantics(tmp_path):
    adapter=agent(tmp_path);good=key(tmp_path/'good.jsonl')
    raw={good:state(),'not json':state(-1),'{}':state(-1),
         key(tmp_path/'other.jsonl',namespace='other'):state(-1)}
    assert list(adapter._primary_peers(_PeerStates(raw)))==list(adapter._primary_peers(raw))
