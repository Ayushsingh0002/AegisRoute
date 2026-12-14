import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shlex
import signal
import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from aegis.context import remote, remote_code as audit
from aegis.context.safety import ContextError


@pytest.fixture
def settings(tmp_path):
    p=tmp_path/'remote.json'
    cfg=remote.RemoteConfig(host='remote-box',remote_python='/owned/env/bin/python',
        remote_store='/owned/journal.sqlite3',store=str(tmp_path/'local.sqlite3'),
        interpreter=sys.executable)
    p.write_text(cfg.model_dump_json(),encoding='utf-8')
    return p,cfg


def observed():
    return dict(schema_version=1,modules={k:dict(state='observed_on_disk',sha256=audit.REVIEWED_NATIVE,
        bytes=100) for k in audit.MODULES},agent=dict(state='running',pid=12,cycles=9,
        configured_roots={'codex':1,'claude-code':1}),journal_opened=False,
        conversation_bodies_read=False,loaded_code_attested=False)


def test_default_preview_reads_no_journal_and_never_starts_ssh(settings,monkeypatch):
    p,_=settings
    def refuse(*a,**kw):raise AssertionError('No SSH in preview')
    monkeypatch.setattr(remote,'ssh_command',refuse);monkeypatch.setattr(remote,'fetch_request',refuse)
    row=audit.inspect('remote-box',settings=p)
    assert row['state']=='PREVIEW' and not row['remote_contacted']
    assert not row['journal_opened'] and not row['context_protection_complete']
    assert row['settings_sha256']==hashlib.sha256(p.read_bytes()).hexdigest()


def test_exact_transport_preserved_and_only_fixed_remote_program_replaced(settings,monkeypatch):
    _,cfg=settings;base=['ssh','-T','-o','ProxyCommand=approved','remote-box','old-fixed-feed']
    monkeypatch.setattr(remote,'ssh_command',lambda c:base.copy())
    cmd=audit.command(cfg,'/approved/aegis')
    assert cmd[:len(base)-2]==base[:-2] and cmd[-2]=='remote-box'
    assert shlex.split(cmd[-1])==[cfg.remote_python,'-I','-S','-B','-c',audit.READER,cfg.remote_store,'/approved/aegis']
    assert 'UpdateHostKeys=no' in cmd and 'PermitLocalCommand=no' in cmd
    assert 'ProxyJump=none' not in cmd


@pytest.mark.parametrize('native,label',[(audit.REVIEWED_NATIVE,'reviewed_source_on_disk'),
    (audit.LEGACY_NATIVE,'legacy_source_on_disk'),('a'*64,'unrecognized_source_on_disk')])
def test_probe_uses_one_deadline_and_never_promotes_disk_hash_to_loaded_or_complete(settings,monkeypatch,native,label):
    p,_=settings;calls=[]
    monkeypatch.setattr(audit,'command',lambda c,r:['fixed'])
    def fetch(command,request,**kw):
        calls.append(kw);assert command==['fixed'] and request=={}
        row=observed();row['modules']['native']['sha256']=native;return row
    monkeypatch.setattr(remote,'fetch_request',fetch)
    result=audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert len(calls)==1 and 0<calls[0]['timeout']<=25 and calls[0]['deadline']>0
    assert result['native_implementation']==label and not result['loaded_code_attested']
    assert not result['context_protection_complete'] and result['capture_lifecycle_actions']==0


@pytest.mark.parametrize('change',[lambda r:r.update(private_token='PRIVATE_VALUE'),
    lambda r:r['modules']['native'].update(extra='PRIVATE_VALUE'),
    lambda r:r['agent'].update(state=['PRIVATE_VALUE']),
    lambda r:r['agent'].update(pid=True),lambda r:r.update(loaded_code_attested=True)])
def test_foreign_or_invalid_metadata_is_refused_without_private_values(change):
    row=observed();change(row)
    with pytest.raises(ContextError) as e:audit.validate(row)
    assert 'PRIVATE_VALUE' not in str(e.value)


def test_settings_drift_refuses_attribution_without_retry(settings,monkeypatch):
    p,_=settings;calls=[];monkeypatch.setattr(audit,'command',lambda c,r:['fixed'])
    def fetch(*a,**kw):calls.append(1);p.write_bytes(p.read_bytes()+b' ');return observed()
    monkeypatch.setattr(remote,'fetch_request',fetch)
    with pytest.raises(ContextError,match='changed'):audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert calls==[1]


def test_host_mismatch_refuses_before_command(settings,monkeypatch):
    p,_=settings;monkeypatch.setattr(audit,'command',lambda c,r:pytest.fail('command called'))
    with pytest.raises(ContextError,match='host differs'):audit.inspect('other',settings=p,probe=True,code_root='/approved/aegis')


def test_closed_transport_failure_no_automatic_retry(settings,monkeypatch):
    p,_=settings;calls=[];monkeypatch.setattr(audit,'command',lambda c,r:['fixed'])
    def fetch(*a,**kw):calls.append(1);raise remote.DeliveryError('ssh_deadline')
    monkeypatch.setattr(remote,'fetch_request',fetch)
    with pytest.raises(ContextError,match='ssh_deadline'):audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert calls==[1]


@pytest.mark.parametrize('raw',[b'x'*32769,b'{"host":"remote-box","host":"PRIVATE_VALUE"}'],ids=['oversized','duplicate'])
def test_settings_are_bounded_and_duplicate_safe_before_any_probe(settings,monkeypatch,raw):
    p,_=settings;p.write_bytes(raw)
    monkeypatch.setattr(audit,'command',lambda c,r:pytest.fail('command called'))
    with pytest.raises(ContextError) as e:audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert 'PRIVATE_VALUE' not in str(e.value)


@pytest.mark.parametrize('probe,timeout',[(1,25),('yes',25),(False,0),(False,float('nan')),(False,float('inf'))])
def test_only_explicit_bool_and_finite_budget_allowed(settings,probe,timeout):
    p,_=settings
    with pytest.raises(ContextError):audit.inspect('remote-box',settings=p,probe=probe,timeout=timeout)


def test_partial_native_metadata_stays_unknown(settings,monkeypatch):
    p,_=settings;monkeypatch.setattr(audit,'command',lambda c,r:['fixed'])
    row=observed();row['modules']['native']=dict(state='unknown',sha256=None,bytes=None)
    monkeypatch.setattr(remote,'fetch_request',lambda *a,**kw:row)
    result=audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert result['state']=='PARTIAL_METADATA' and result['native_implementation']=='unknown'


def test_even_foreign_delivery_code_is_not_echoed(settings,monkeypatch):
    p,_=settings;monkeypatch.setattr(audit,'command',lambda c,r:['fixed'])
    def fetch(*a,**kw):
        error=remote.DeliveryError('ssh_failed');error.code='PRIVATE_VALUE';raise error
    monkeypatch.setattr(remote,'fetch_request',fetch)
    with pytest.raises(ContextError,match='ssh_failed') as e:audit.inspect('remote-box',settings=p,probe=True,code_root='/approved/aegis')
    assert 'PRIVATE_VALUE' not in str(e.value)


def reader(tmp_path,monkeypatch,*,oversized=False,expire=False,duplicate=False):
    package=tmp_path/'aegis';pkg=package/'context';pkg.mkdir(parents=True)
    (package/'__init__.py').write_text("raise RuntimeError('UNAPPROVED_EXECUTION')")
    for k in audit.MODULES:(pkg/(k+'.py')).write_bytes(b'x'*262145 if oversized and k=='native' else b'synthetic code')
    store=tmp_path/'journal.sqlite3';store.write_bytes(b'PRIVATE_JOURNAL_DO_NOT_READ')
    Path(str(store)+'.agent.json').write_text(json.dumps({'sources':{'codex':['PRIVATE_PATH']},
        'machine_name':'PRIVATE_NAME'}))
    Path(str(store)+'.agent.status.json').write_text(json.dumps({'state':'running','pid':23,
        'cycles':5,'secret':'PRIVATE_STATUS'}))
    if duplicate:Path(str(store)+'.agent.status.json').write_text('{"state":"running","state":"PRIVATE_STATUS"}')
    monkeypatch.setattr(importlib.util,'find_spec',lambda name:pytest.fail('No package code imports permitted'))
    monkeypatch.setattr(sys,'argv',['fixed',str(store),str(package)])
    monkeypatch.setattr(sys,'stdin',SimpleNamespace(buffer=io.BytesIO(b'{}')))
    output=io.StringIO();monkeypatch.setattr(sys,'stdout',output)
    monkeypatch.setattr(signal,'alarm',lambda n:0,raising=False)
    monkeypatch.setattr(signal,'SIGALRM',14,raising=False)
    handlers={}
    monkeypatch.setattr(signal,'signal',lambda sig,handler:handlers.update({sig:handler}))
    opened=[];original=__import__('os').open
    def opening(path,*a,**kw):
        path=Path(path);assert path!=store
        assert path.parent==pkg or path in {Path(str(store)+'.agent.json'),Path(str(store)+'.agent.status.json')}
        opened.append(path)
        if expire:handlers[signal.SIGALRM](None,None)
        return original(path,*a,**kw)
    monkeypatch.setattr(__import__('os'),'open',opening)
    exec(compile(audit.READER,'fixed-metadata-reader','exec'),{})
    raw=output.getvalue();assert 'PRIVATE_' not in raw
    return json.loads(raw),opened


def test_reader_reads_only_four_source_files_and_two_aegis_metadata_files(tmp_path,monkeypatch):
    row,opened=reader(tmp_path,monkeypatch)
    assert audit.validate(row)==row and len(opened)==6
    assert row['agent']['configured_roots']=={'codex':1} and row['agent']['cycles']==5
    assert not row['journal_opened'] and not row['loaded_code_attested']


def test_oversize_code_not_opened_and_metadata_remains_partial(tmp_path,monkeypatch):
    row,opened=reader(tmp_path,monkeypatch,oversized=True)
    assert row['modules']['native']==dict(state='unknown',sha256=None,bytes=None)
    assert not any(p.name=='native.py' for p in opened)
    audit.validate(row)


def test_reader_budget_expiry_aborts_all_further_reads(tmp_path,monkeypatch):
    row,opened=reader(tmp_path,monkeypatch,expire=True)
    assert row=={'schema_version':1,'unavailable':True} and len(opened)==1


def test_duplicate_metadata_is_unknown_without_echo(tmp_path,monkeypatch):
    row,_=reader(tmp_path,monkeypatch,duplicate=True)
    assert row['agent']['state']=='unknown' and row['agent']['pid'] is None


def test_probe_without_approved_code_root_refuses_before_ssh(settings,monkeypatch):
    p,_=settings;monkeypatch.setattr(remote,'ssh_command',lambda c:pytest.fail('No SSH'))
    with pytest.raises(ContextError,match='package root'):audit.inspect('remote-box',settings=p,probe=True)


def test_cli_is_preview_by_default_and_remote_start_keeps_original_handler(settings,monkeypatch):
    from aegis.cli import app
    p,_=settings;monkeypatch.setattr(remote,'settings_path',lambda host:p)
    monkeypatch.setattr(remote,'fetch_request',lambda *a,**kw:pytest.fail('unexpected SSH'))
    result=CliRunner().invoke(app,['context','remote','code-status','remote-box','--json'])
    assert result.exit_code==0 and json.loads(result.stdout)['state']=='PREVIEW'
    calls=[];monkeypatch.setattr(remote,'start_receiver',lambda path:calls.append(path) or {'state':'fixture'})
    result=CliRunner().invoke(app,['context','remote','start','remote-box','--json'])
    assert result.exit_code==0 and calls==[p]
