"""Cooperative retirement of original process objects, never PID adoption/kill.

The deadline bounds polling, not arbitrary request/notification callback I/O.
No claim is made about workers outside the supplied original-owned set.
"""
import time

from .safety import ContextError


def validate_timeout(value):
    if type(value) not in (int, float) or not 0 <= value <= 30:
        raise ContextError('Invalid acquisition shutdown observation budget')


def retire_originals(owned, request, *, timeout=5, notify=None, clock=None, sleep=None):
    validate_timeout(timeout)
    # Validate the whole internal set before issuing any request.
    for key, (instance, process) in owned.items():
        if (not isinstance(key, str) or not 1 <= len(key) <= 200
                or not isinstance(instance, str) or not 1 <= len(instance) <= 200
                or not callable(getattr(process, 'poll', None))):
            raise ContextError('Invalid original acquisition child set')
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    rows={key:dict(instance=instance, request_state='not_requested',
                   process_state='unknown', exit_code=None) for key,(instance,_) in owned.items()}
    report=dict(schema_version=1, state='in_progress', scope='original_owned_processes_only',
                children=rows, publication_errors=0)
    def publish():
        if notify is not None:
            snapshot={**report, 'children':{key:dict(row) for key,row in rows.items()}}
            try:notify(snapshot)
            except Exception:report['publication_errors']+=1
    # A failure for one owner must not strand the others. A stopped reply is
    # only a request observation and never substitutes for the original poll.
    for key,(instance,_) in owned.items():
        try:
            result=request(key,instance)
            state=result.get('state') if isinstance(result,dict) else None
            rows[key]['request_state']=state if state in {
                'stop_requested','stopped','error','instance_changed','not_started'} else 'unknown'
        except Exception:
            rows[key]['request_state']='unknown'
    publish()
    deadline=clock()+timeout
    pending=set(owned)
    while pending:
        for key in sorted(pending):
            try:
                code=owned[key][1].poll()
                if type(code) is int:
                    rows[key].update(process_state='exited',exit_code=code)
                    rows[key].pop('reason',None)
                    pending.remove(key)
                elif code is None:
                    rows[key].update(process_state='alive',reason='original_child_still_alive')
                else:
                    rows[key].update(process_state='unknown',reason='invalid_process_observation')
            except Exception:
                rows[key].update(process_state='unknown',reason='process_observation_unconfirmed')
        publish()
        if not pending or clock()>=deadline:break
        sleep(min(.05,max(0,deadline-clock())))
    for key in pending:
        rows[key]['process_state']='unknown'
    report['state']='unknown' if pending else 'complete'
    publish()
    return report
