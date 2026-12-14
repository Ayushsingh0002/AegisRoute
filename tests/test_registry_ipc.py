"""Owned registry protocol; all backends are synthetic, never real HKCU."""
import json
from pathlib import Path
import sys
import threading

import pytest

from aegis.context import registry_ipc as ipc
from aegis.context import windows_registry as registry
from aegis.context.safety import ContextError


def packet(operation='write', **extra):
    return dict(operation=operation, key=registry.RUN_KEY,
                name='AegisRouteContext', value='synthetic-command' if operation=='write' else None,
                expected=None, **extra)


class Clock:
    def __init__(self):
        self.value=0

    def now(self):
        return self.value

    def sleep(self, seconds):
        self.value+=seconds


def authorized(tmp_path, data=None):
    directory=ipc.prepare(tmp_path/'ipc',data or packet())
    assert ipc.choose(directory,b'A')
    return directory


def test_cancel_wins_before_delayed_helper_that_already_read_payload(tmp_path):
    staged=[]
    parsed=[]
    writes=[]
    clock=Clock()

    def delayed_launch(directory):
        staged.append(directory)
        parsed.append(ipc.load(directory)[0]['payload'])

    with pytest.raises(ipc.RegistryUnconfirmed) as error:
        ipc.call(tmp_path/'ipc',packet(),delayed_launch,timeout=.1,clock=clock.now,sleep=clock.sleep)
    directory=staged[0]
    assert parsed[0]['operation']=='write'
    assert error.value.operation_id==directory.name
    assert ipc.decision(directory)==b'C'
    assert ipc.inspect(directory)['slot_owned']
    result=ipc.execute(directory,lambda data:writes.append(data))
    assert result['phase']=='cancelled'
    assert writes==[]
    assert not (directory/'execution.json').exists()
    assert ipc.reconcile(directory)['slot_owned'] # inspection never releases
    assert not ipc.reconcile(directory,apply=True)['slot_owned']
    assert (directory/'intent.json').exists() and (directory/'result.json').exists()


def test_lost_reply_after_authorization_blocks_new_write_until_bound_completion(tmp_path):
    started=threading.Event()
    finish=threading.Event()
    writes=[]
    outcomes=[]
    staged=[]
    threads=[]

    def backend(data):
        writes.append(data['value'])
        started.set()
        assert finish.wait(3)
        return {'ok':True}

    def launch(directory):
        staged.append(directory)
        worker=threading.Thread(target=lambda:outcomes.append(ipc.execute(directory,backend)))
        threads.append(worker)
        worker.start()

    try:
        with pytest.raises(ipc.RegistryUnconfirmed):
            ipc.call(tmp_path/'ipc',packet(),launch,timeout=.3)
        assert started.is_set()
        directory=staged[0]
        assert ipc.decision(directory)==b'A'
        assert not ipc.choose(directory,b'C')
        with pytest.raises(ContextError):
            ipc.prepare(tmp_path/'ipc',packet())
        read=ipc.prepare(tmp_path/'ipc',packet('read'))
        assert ipc.load(read)[0]['slot']!=ipc.load(directory)[0]['slot']
        assert ipc.inspect(directory)['slot_owned']
    finally:
        finish.set()
        for worker in threads:worker.join(3)
    assert not threads[0].is_alive()
    assert outcomes[0]['phase']=='complete'
    assert ipc.execute(directory,backend)==outcomes[0] # no second backend call
    assert writes==['synthetic-command']
    assert ipc.reconcile(directory)['slot_owned']
    assert not ipc.reconcile(directory,apply=True)['slot_owned']


def test_normal_request_thread_handshake_and_release(tmp_path):
    workers=[]
    staged=[]
    effects=[]

    def launch(directory):
        staged.append(directory)
        def run():
            ipc.execute(directory,lambda data:effects.append(data['value']) or {'ok':True})
        worker=threading.Thread(target=run)
        workers.append(worker)
        worker.start()
    try:
        assert ipc.call(tmp_path/'ipc',packet(),launch,timeout=2)=={'ok':True}
    finally:
        for worker in workers:worker.join(3)
    assert effects==['synthetic-command']
    assert not ipc.inspect(staged[0])['slot_owned']
    assert (staged[0]/'execution.json').exists()


def test_launch_failure_keeps_intent_and_cancellation(tmp_path):
    staged=[]
    def launch(directory):
        staged.append(directory)
        raise TimeoutError('synthetic launch timeout')
    with pytest.raises(ipc.RegistryUnconfirmed):
        ipc.call(tmp_path/'ipc',packet(),launch)
    assert ipc.inspect(staged[0])==dict(operation_id=staged[0].name,decision='C',
                                      phase='pending',effect_possible=None,slot_owned=True,records_retained=True)
    assert not ipc.reconcile(staged[0],apply=True)['slot_owned']


@pytest.mark.parametrize('operation',['write','remove','read'])
def test_native_failure_is_not_replayed_or_released(tmp_path,operation):
    directory=authorized(tmp_path,packet(operation))
    calls=[]
    def backend(data):
        calls.append(data)
        raise RuntimeError('synthetic sensitive detail')
    result=ipc.execute(directory,backend)
    assert result['phase']=='unknown'
    assert result['effect_possible']==(operation!='read')
    assert 'sensitive' not in json.dumps(result)
    assert ipc.execute(directory,backend)==result
    with pytest.raises(ipc.RegistryUnconfirmed):ipc.release(directory)
    assert ipc.reconcile(directory,apply=True)['slot_owned']
    assert len(calls)==1


def test_prewrite_conflict_proves_no_effect(tmp_path):
    directory=authorized(tmp_path)
    def conflict(data):raise ipc.RegistryConflict('synthetic changed expected')
    assert ipc.execute(directory,conflict)['phase']=='conflict'
    assert ipc.release(directory)['effect_possible'] is False


def test_negative_backend_reply_is_unknown(tmp_path):
    directory=authorized(tmp_path)
    assert ipc.execute(directory,lambda data:{'ok':False})['phase']=='unknown'
    with pytest.raises(ipc.RegistryUnconfirmed):ipc.release(directory)


def test_abandoned_claim_cannot_be_replayed(tmp_path):
    directory=authorized(tmp_path)
    intent=ipc.load(directory)[0]
    ipc.record(directory,'claim.json',intent,claimed=True)
    with pytest.raises(ipc.RegistryUnconfirmed):
        ipc.execute(directory,lambda data:pytest.fail('must not call registry'))
    assert ipc.inspect(directory)['slot_owned']


def test_read_lane_does_not_resolve_pending_mutation(tmp_path):
    mutation=authorized(tmp_path)
    read=authorized(tmp_path,packet('read'))
    ipc.execute(read,lambda data:{'ok':True,'current':None})
    ipc.reconcile(read,apply=True)
    assert ipc.inspect(mutation)['slot_owned']
    assert ipc.inspect(mutation)['phase']=='pending'


def test_registry_value_names_share_case_insensitive_slot(tmp_path):
    a=packet();a['name']='AegisRouteRemote_Receiver'
    b=packet();b['name']='AegisRouteRemote_receiver'
    ipc.prepare(tmp_path/'ipc',a)
    with pytest.raises(ContextError,match='unresolved'):ipc.prepare(tmp_path/'ipc',b)


@pytest.mark.parametrize('bad',['', 'A\n','AC','CC'])
def test_partial_or_malformed_decision_never_executes(tmp_path,bad):
    directory=ipc.prepare(tmp_path/'ipc',packet())
    (directory/'decision').write_text(bad)
    with pytest.raises(ContextError):
        ipc.execute(directory,lambda data:pytest.fail('must not call registry'))
    assert not (directory/'execution.json').exists()


def test_helper_default_timeout_cancels_without_effect(tmp_path):
    directory=ipc.prepare(tmp_path/'ipc',packet())
    clock=Clock()
    result=ipc.execute(directory,lambda data:pytest.fail('no permission'),
                       timeout=.1,clock=clock.now,sleep=clock.sleep)
    assert result['phase']=='cancelled'
    assert ipc.decision(directory)==b'C'


def test_identity_drift_never_releases_other_operation(tmp_path):
    directory=authorized(tmp_path)
    ipc.execute(directory,lambda data:{'ok':True})
    _,pointer,active,_=ipc.load(directory)
    changed={**pointer,'operation_id':'00000000-0000-0000-0000-000000000001'}
    active.write_bytes(ipc.canonical(changed))
    with pytest.raises(ContextError):ipc.release(directory)
    assert ipc.read(active)==changed


@pytest.mark.parametrize('record_name',['intent.json','result.json'])
def test_bound_record_hash_drift_refused(tmp_path,record_name):
    directory=authorized(tmp_path)
    ipc.execute(directory,lambda data:{'ok':True})
    path=directory/record_name
    value=ipc.read(path);value['payload_sha256']='0'*64
    path.write_bytes(ipc.canonical(value))
    with pytest.raises(ContextError):ipc.reconcile(directory,apply=True)


def test_terminal_result_without_execution_is_not_completion(tmp_path):
    directory=authorized(tmp_path)
    intent=ipc.load(directory)[0]
    ipc.record(directory,'result.json',intent,phase='complete',ok=True,effect_possible=True,result={'ok':True})
    with pytest.raises(ContextError,match='execution'):ipc.release(directory)


@pytest.mark.parametrize('raw',[b'{"a":1,"a":2}',b'not-json',b'\xff',b' '* (ipc.MAX_BYTES+1)],
                         ids=['duplicate-key','not-json','not-utf8','oversize'])
def test_invalid_or_excess_metadata_is_refused(tmp_path,raw):
    path=tmp_path/'bad.json';path.write_bytes(raw)
    with pytest.raises(ContextError):ipc.read(path)


@pytest.mark.parametrize('bad',[True,0,-1,float('nan'),float('inf'),31,None])
def test_invalid_deadline_refused_before_any_intent(tmp_path,bad):
    with pytest.raises(ContextError):ipc.call(tmp_path/'ipc',packet(),lambda _:None,timeout=bad)
    assert not (tmp_path/'ipc').exists()


def test_legacy_cli_refuses_mutation_and_keeps_request(tmp_path,monkeypatch):
    path=tmp_path/'00000000-0000-0000-0000-000000000001.json'
    path.write_text(json.dumps(packet()))
    monkeypatch.setattr(registry,'ipc_directory',lambda:tmp_path)
    monkeypatch.setattr(registry,'native_operation',lambda _:pytest.fail('unfenced write'))
    monkeypatch.setattr(sys,'argv',['helper','--request',str(path)])
    assert registry.main()==2
    assert ipc.read(path.with_suffix('.reply.json'))=={'ok':False}
    assert path.exists()


def test_cli_rejects_ticket_outside_owned_directory(tmp_path,monkeypatch):
    directory=authorized(tmp_path)
    monkeypatch.setattr(registry,'ipc_directory',lambda:tmp_path/'elsewhere')
    monkeypatch.setattr(registry,'native_operation',lambda _:pytest.fail('wrong directory'))
    monkeypatch.setattr(sys,'argv',['helper','--ticket',str(directory)])
    assert registry.main()==2


def test_cli_reconcile_is_read_only_by_default(tmp_path,monkeypatch,capsys):
    base=tmp_path/'owned';directory=ipc.prepare(base/'v2',packet())
    monkeypatch.setattr(registry,'ipc_directory',lambda:base)
    monkeypatch.setattr(registry,'native_operation',lambda _:pytest.fail('reconcile registry access'))
    monkeypatch.setattr(sys,'argv',['helper','--reconcile',directory.name])
    assert registry.main()==0
    output=json.loads(capsys.readouterr().out)
    assert output['phase']=='pending' and output['slot_owned']
    assert ipc.decision(directory) is None
    assert 'synthetic-command' not in json.dumps(output)


def test_late_completed_helper_cannot_claim_new_generation(tmp_path):
    directory=authorized(tmp_path)
    ipc.execute(directory,lambda data:{'ok':True})
    ipc.release(directory)
    successor=ipc.prepare(tmp_path/'ipc',packet())
    with pytest.raises(ContextError):
        ipc.execute(directory,lambda data:pytest.fail('old helper must not run'))
    assert ipc.inspect(successor)['slot_owned']


def test_legacy_cli_keeps_read_compatibility(tmp_path,monkeypatch):
    path=tmp_path/'00000000-0000-0000-0000-000000000001.json'
    path.write_text(json.dumps(packet('read')))
    monkeypatch.setattr(registry,'ipc_directory',lambda:tmp_path)
    def backend(data):
        assert data['operation']=='read'
        return {'ok':True,'current':None}
    monkeypatch.setattr(registry,'native_operation',backend)
    monkeypatch.setattr(sys,'argv',['helper','--request',str(path)])
    assert registry.main()==0
    assert ipc.read(path.with_suffix('.reply.json'))=={'ok':True,'current':None}


def test_dispatch_uses_existing_tracked_cim_launcher(tmp_path,monkeypatch):
    from aegis.context import windows_launch
    calls=[]
    monkeypatch.setattr(windows_launch,'create_process',lambda command,directory:calls.append((command,directory)) or 123)
    assert registry._launch_ticket(tmp_path)==123
    command,directory=calls[0]
    assert command[1:]==['-B','-m','aegis.context.windows_registry','--ticket',str(tmp_path)]
    assert Path(command[0]).name=='python.exe' and directory==tmp_path


def test_invalid_ready_binding_cancels_before_authorization(tmp_path):
    staged=[]
    def launch(directory):
        staged.append(directory)
        intent=ipc.load(directory)[0]
        ipc.record(directory,'claim.json',intent,claimed=True)
        ipc.record(directory,'ready.json',{**intent,'payload_sha256':'0'*64},ready=True)
    with pytest.raises(ContextError):ipc.call(tmp_path/'ipc',packet(),launch)
    assert ipc.decision(staged[0])==b'C'
    assert not (staged[0]/'execution.json').exists()


def test_decision_race_has_only_one_winner(tmp_path):
    directory=ipc.prepare(tmp_path/'ipc',packet())
    barrier=threading.Barrier(2)
    outcomes=[]
    def choose(value):
        barrier.wait(timeout=2)
        outcomes.append((value,ipc.choose(directory,value)))
    workers=[threading.Thread(target=choose,args=(value,)) for value in (b'A',b'C')]
    for worker in workers:worker.start()
    for worker in workers:worker.join(3)
    assert len(outcomes)==2 and sum(won for _,won in outcomes)==1
    assert ipc.decision(directory)==next(value for value,won in outcomes if won)


def test_reconciled_cancel_blocks_late_helper_without_waiting_for_launch(tmp_path):
    directory=ipc.prepare(tmp_path/'ipc',packet())
    assert not ipc.reconcile(directory,apply=True)['slot_owned']
    successor=ipc.prepare(tmp_path/'ipc',packet())
    with pytest.raises(ContextError):
        ipc.execute(directory,lambda data:pytest.fail('late cancelled helper'))
    assert ipc.inspect(successor)['slot_owned']
