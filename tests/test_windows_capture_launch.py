import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace as NS
import uuid

import pytest
from aegis.context import startup,windows_launch as m,watch
from aegis.context.safety import ContextError
REAL_CREATE=m.create_process


@pytest.fixture
def case(tmp_path,monkeypatch):
    settings=tmp_path/'startup.json'
    config=startup.StartupConfig(interpreter=str(Path(sys.executable)),store=str(tmp_path/'store.sqlite3'),
        sources=[startup.Source(provider='codex',roots=[str(tmp_path/'source')])])
    settings.write_text(config.model_dump_json())
    creator=dict(pid=os.getpid(),birth=100,alive=True,image=config.interpreter,in_job=True)
    child=dict(pid=4000,birth=200,alive=True,image=config.interpreter,in_job=False)
    monkeypatch.setattr(m,'process_metadata',lambda pid:dict(creator if pid==os.getpid() else child))
    monkeypatch.setattr(m,'create_process',lambda command,directory:4000)
    monkeypatch.setattr(m.os,'getppid',lambda:4000)
    return NS(settings=settings,config=config,creator=creator,child=child,instance=str(uuid.uuid4()))


def reserve(case):
    with watch.capture_lock(startup.paths(case.settings)['lock']):
        return m.reserve(case.settings,case.instance)


def test_launch_and_runtime_independently_verify_fenced_origin(case):
    ticket=reserve(case);ready=m.launch(case.settings,case.config,ticket)
    assert ready['phase']=='ready' and not Path(case.config.store).exists()
    with watch.capture_lock(startup.paths(case.settings)['lock']):
        result=m.activate(case.settings,case.instance,m.ticket_path(case.settings))
    assert result['launcher_identity_verified_at_activation']
    assert result['caller_job_independence']=='not_individually_observed'
    assert m.load_ticket(case.settings)['phase']=='activated'
    assert not Path(case.config.store).exists()  # activation does not ingest anything


def test_any_job_is_an_observation_not_caller_job_identity(case):
    case.child['in_job']=True
    ticket=reserve(case);m.launch(case.settings,case.config,ticket)
    result=m.activate(case.settings,case.instance,m.ticket_path(case.settings))
    assert result['launcher_in_job_at_activation'] is True
    assert result['caller_job_independence']=='not_individually_observed'
    assert 'launcher_no_job_verified_at_activation' not in result


@pytest.mark.parametrize('platform,override',[('nt',False),('posix',None)])
def test_explicit_rollback_or_nonwindows_uses_direct_path(case,monkeypatch,platform,override):
    calls=[]
    monkeypatch.setattr(startup,'os',NS(name=platform))
    monkeypatch.setattr(m,'reserve',lambda *a:pytest.fail('Broker not selected'))
    def spawn(command):
        calls.append(command)
        watch.atomic_json(startup.paths(case.settings)['status'],dict(instance=command[-1],state='running',pid=4000,
            heartbeat=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()))
        return NS(poll=lambda:None)
    monkeypatch.setattr(startup,'spawn_local',spawn)
    result=startup.start_supervisor(case.settings,os_broker=override)
    assert result['state']=='running' and len(calls)==1


def test_windows_default_selects_fenced_broker_without_direct_fallback(case,monkeypatch):
    monkeypatch.setattr(startup,'os',NS(name='nt'))
    monkeypatch.setattr(startup,'spawn_local',lambda *args:pytest.fail('No direct default/fallback'))
    calls=[]
    def launch(settings,config,ticket):
        calls.append(ticket)
        watch.atomic_json(startup.paths(settings)['status'],dict(instance=ticket['instance'],state='running',
            pid=4000,heartbeat=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()))
    monkeypatch.setattr(m,'launch',launch)
    result=startup.start_supervisor(case.settings)
    assert len(calls)==1 and result['instance']==calls[0]['instance']


def test_windows_default_broker_error_has_no_direct_retry(case,monkeypatch):
    monkeypatch.setattr(startup,'os',NS(name='nt'))
    monkeypatch.setattr(startup,'spawn_local',lambda *args:pytest.fail('No direct fallback after failure'))
    def failed(*args):raise ContextError('Broker refused')
    monkeypatch.setattr(m,'create_process',failed)
    with pytest.raises(ContextError,match='Broker refused'):startup.start_supervisor(case.settings)
    ticket=m.load_ticket(case.settings)
    assert m.decision(case.settings,ticket['instance'])=='cancelled'


def test_live_pending_cannot_launch_again_but_activated_free_lock_can_restart(case):
    reserve(case)
    with pytest.raises(ContextError,match='pending'):reserve(case)
    m.cancel(case.settings,case.instance)
    reserve(case)
    m.atomic_json(m.ticket_path(case.settings),dict(m.load_ticket(case.settings),phase='activated'))
    case.instance=str(uuid.uuid4());reserve(case)


def test_dead_creator_fences_late_launch_before_any_store_or_worker(case,monkeypatch):
    ticket=reserve(case);m.launch(case.settings,case.config,ticket);case.creator['alive']=False
    monkeypatch.setattr(startup,'start_capture',lambda *a,**k:pytest.fail('No collector before activation'))
    with pytest.raises(ContextError,match='Stale'):
        startup.run_supervisor(case.settings,instance=case.instance,launch_ticket=m.ticket_path(case.settings))
    assert not Path(case.config.store).exists()
    assert not startup.paths(case.settings)['status'].exists()


@pytest.mark.parametrize('change',['cancel','other_instance','config','wrong_path','creator_birth','job_unknown','parent','image'])
def test_late_or_changed_activation_has_no_fallback(case,change,monkeypatch):
    ticket=reserve(case);m.launch(case.settings,case.config,ticket);path=m.ticket_path(case.settings)
    if change=='cancel':m.cancel(case.settings,case.instance)
    elif change=='other_instance':case.instance=str(uuid.uuid4())
    elif change=='config':case.settings.write_text(case.settings.read_text()+' ')
    elif change=='wrong_path':path=case.settings
    elif change=='creator_birth':case.creator['birth']+=1
    elif change=='job_unknown':case.child['in_job']=None
    elif change=='parent':
        monkeypatch.setattr(m.os,'getppid',lambda:3999)
    else:case.child['image']=str(case.settings)
    with pytest.raises(ContextError):m.activate(case.settings,case.instance,path,timeout=0)
    assert m.load_ticket(case.settings)['phase']=='ready' and not Path(case.config.store).exists()


@pytest.mark.parametrize('change',['job_unknown','image','dead','changed_ticket','failed_rpc'])
def test_refused_launch_is_cancelled_never_direct(case,change,monkeypatch):
    ticket=reserve(case)
    if change=='job_unknown':case.child['in_job']=None
    elif change=='image':case.child['image']=str(case.settings)
    elif change=='dead':case.child['alive']=False
    elif change=='changed_ticket':m.atomic_json(m.ticket_path(case.settings),dict(ticket,creator_birth=101))
    else:
        def failed(*a):raise ContextError('OS refused')
        monkeypatch.setattr(m,'create_process',failed)
    monkeypatch.setattr(watch,'spawn_local',lambda *a:pytest.fail('No direct fallback'))
    with pytest.raises(ContextError):m.launch(case.settings,case.config,ticket)
    assert m.decision(case.settings,case.instance)=='cancelled'


def test_replaced_ticket_refuses_old_bootstrap_even_with_live_creator(case):
    ticket=reserve(case);m.launch(case.settings,case.config,ticket);old=case.instance
    m.cancel(case.settings,old);case.instance=str(uuid.uuid4());reserve(case)
    with pytest.raises(ContextError):m.activate(case.settings,old,m.ticket_path(case.settings),timeout=0)
    assert m.load_ticket(case.settings)['instance']==case.instance


def test_reserve_error_is_not_disguised_as_a_stale_running_supervisor(case,monkeypatch):
    reserve(case)
    watch.atomic_json(startup.paths(case.settings)['status'],dict(state='running',instance='old',pid=1,heartbeat='2000-01-01T00:00:00+00:00'))
    monkeypatch.setattr(startup,'os',NS(name='nt'))
    with pytest.raises(ContextError,match='pending'):startup.start_supervisor(case.settings,os_broker=True)


def test_pending_bootstrap_lock_never_reports_old_receipt_as_running(case,monkeypatch):
    reserve(case)
    watch.atomic_json(startup.paths(case.settings)['status'],dict(state='running',instance='old',pid=1,heartbeat='2000-01-01T00:00:00+00:00'))
    monkeypatch.setattr(startup,'os',NS(name='nt'))
    with watch.capture_lock(startup.paths(case.settings)['lock']):
        result=startup.start_supervisor(case.settings,os_broker=True)
    assert result['instance']=='old' and result['state']=='stale'
    assert result['launch_intent']['instance']==case.instance and result['launch_intent']['relation_to_lock_holder']=='unknown'


def test_cancel_and_activation_have_one_atomic_winner(case,monkeypatch):
    ticket=reserve(case);m.launch(case.settings,case.config,ticket);choose=m.choose
    def cancel_first(settings,instance,value):
        if value==b'A':assert m.cancel(settings,instance)['cancelled']
        return choose(settings,instance,value)
    monkeypatch.setattr(m,'choose',cancel_first)
    with pytest.raises(ContextError,match='lost'):m.activate(case.settings,case.instance,m.ticket_path(case.settings))
    assert m.decision(case.settings,case.instance)=='cancelled'
    assert m.load_ticket(case.settings)['phase']=='ready' and not Path(case.config.store).exists()


def test_activation_winner_cannot_be_reported_as_successfully_cancelled(case,monkeypatch):
    ticket=reserve(case);m.launch(case.settings,case.config,ticket);write=m.atomic_json;outcomes=[]
    def interpose(path,value):
        if value.get('phase')=='activated':outcomes.append(m.cancel(case.settings,case.instance))
        return write(path,value)
    monkeypatch.setattr(m,'atomic_json',interpose)
    m.activate(case.settings,case.instance,m.ticket_path(case.settings))
    assert outcomes==[dict(cancelled=False,state='activated')]


@pytest.mark.parametrize('phase,choice',[('activated',None),('ready',b'C')])
def test_old_intent_never_replaces_current_direct_owner(case,phase,choice,monkeypatch):
    ticket=reserve(case);m.atomic_json(m.ticket_path(case.settings),dict(ticket,phase=phase))
    if choice:m.choose(case.settings,case.instance,choice)
    watch.atomic_json(startup.paths(case.settings)['status'],dict(state='running',instance='direct-B',pid=1,
        heartbeat=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()))
    monkeypatch.setattr(startup,'os',NS(name='nt'))
    with watch.capture_lock(startup.paths(case.settings)['lock']):result=startup.start_supervisor(case.settings,os_broker=True)
    assert result['instance']=='direct-B' and result['state']=='running'


def test_static_powershell_receives_quoted_data_and_filtered_environment(case,monkeypatch):
    calls=[]
    monkeypatch.setattr(m,'create_process',REAL_CREATE)
    class Process:
        returncode=0
        def communicate(self,data,timeout):
            calls.append(json.loads(data));return b'{"ProcessId":4000,"ReturnValue":0}',b''
    def spawn(command,**kwargs):
        assert command[-1]==m._SCRIPT and kwargs['creationflags']==getattr(subprocess,'CREATE_NO_WINDOW',0)
        assert '-ExecutionPolicy' not in command and '-EncodedCommand' not in command
        return Process()
    monkeypatch.setattr(m.subprocess,'Popen',spawn)
    monkeypatch.setenv('SystemDrive','C:')
    monkeypatch.setenv('ANTHROPIC_API_KEY','PRIVATE_DO_NOT_COPY')
    prior=list(m._HELPERS)
    try:
        command=[case.config.interpreter,'-m','aegis.context.startup',"a'b & space"]
        assert m.create_process(command,case.settings.parent)==4000
        assert calls[0]['flags']==m.FLAGS and calls[0]['command']==subprocess.list2cmdline(command)
        assert 'PRIVATE_DO_NOT_COPY' not in json.dumps(calls)
        assert 'SYSTEMDRIVE=C:' in [value.upper() for value in calls[0]['environment']]
    finally:m._HELPERS[:]=prior


def test_worker_launch_preserves_windows_drive_without_provider_credentials(monkeypatch):
    calls=[]
    monkeypatch.setenv('SystemDrive','C:')
    monkeypatch.setenv('ANTHROPIC_API_KEY','PRIVATE_WORKER_DO_NOT_COPY')
    monkeypatch.setenv('HTTPS_PROXY','http://PRIVATE_PROXY_DO_NOT_COPY')
    def spawn(command,**kwargs):
        calls.append(kwargs)
        return object()
    monkeypatch.setattr(watch.subprocess,'Popen',spawn)
    watch.spawn_local(['own-fixture-interpreter','-m','own.fixture'])
    assert {key.upper():value for key,value in calls[0]['env'].items()}['SYSTEMDRIVE']=='C:'
    assert 'ANTHROPIC_API_KEY' not in calls[0]['env']
    assert 'HTTPS_PROXY' not in calls[0]['env']


def test_unknown_rpc_is_retained_not_retried_or_killed(case,monkeypatch):
    calls=[]
    monkeypatch.setattr(m,'create_process',REAL_CREATE)
    class Process:
        def communicate(self,*a,**k):raise subprocess.TimeoutExpired('own helper',15)
        def kill(self):pytest.fail('Unknown WMI operation must not be killed/retried')
    def spawn(*a,**k):calls.append(1);return Process()
    monkeypatch.setattr(m.subprocess,'Popen',spawn);prior=list(m._HELPERS)
    try:
        with pytest.raises(ContextError,match='unconfirmed'):m.create_process([case.config.interpreter],case.settings.parent)
        assert calls==[1] and len(m._HELPERS)==len(prior)+1
    finally:m._HELPERS[:]=prior


def test_malformed_ticket_errors_omit_secret_values(case):
    ticket=reserve(case);ticket['instance']='PRIVATE_INVALID_ID'
    m.atomic_json(m.ticket_path(case.settings),ticket)
    with pytest.raises(ContextError) as error:m.load_ticket(case.settings)
    assert 'PRIVATE_INVALID_ID' not in str(error.value)
