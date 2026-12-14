"""Retained owned-registry intents. No effect without an exclusive A decision.

Pending writes serialize by owned value. Read observations use a separate lane
and never resolve a pending write. No automatic replay, rollback or pruning.
"""
import hashlib
import json
import math
from contextlib import ExitStack
from pathlib import Path
import time
import uuid

from .safety import ContextError, checked_path, publish as publish_bytes
from .watch import capture_lock

MAX_BYTES=512*1024
TERMINAL={'complete','cancelled','conflict','refused'}


class RegistryConflict(ContextError):
    """Only raised before native mutation when the expected value differs."""


class RegistryUnconfirmed(ContextError):
    def __init__(self,operation_id):
        self.operation_id=operation_id
        super().__init__('Owned registry operation unconfirmed; retained operation '+operation_id+'; no automatic retry')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()


def identifier(value):
    try:
        if not isinstance(value,str) or str(uuid.UUID(value))!=value:raise ValueError()
    except (ValueError,TypeError,AttributeError):raise ContextError('Invalid owned registry operation identity') from None
    return value


def read(path):
    path=checked_path(path)
    with path.open('rb') as stream:raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ContextError('Owned registry metadata size refused')
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError()
            result[key]=value
        return result
    try:return json.loads(raw.decode('utf-8'),object_pairs_hook=unique)
    except (ValueError,TypeError,RecursionError):raise ContextError('Owned registry metadata invalid; values omitted') from None


def publish(path,value):
    """Exclusive immutable record. Partial records refuse; never overwrite."""
    raw=canonical(value)
    if len(raw)>MAX_BYTES:raise ContextError('Owned registry record too large')
    publish_bytes(checked_path(path),raw)


def layout(base,data):
    # Read lane can observe a pending write, but never clears/adopts it.
    # Windows registry keys/value names are case insensitive.
    slot=digest([data['key'].casefold(),data['name'].casefold(),'read' if data['operation']=='read' else 'mutate'])
    return slot,base/'slots'/(slot+'.active.json'),base/'slots'/(slot+'.lock')


def prepare(base,data,*,operation_id=None):
    from .windows_registry import validate_request
    data=validate_request(data);base=checked_path(Path(base))
    op=identifier(operation_id) if operation_id is not None else str(uuid.uuid4())
    (base/'slots').mkdir(parents=True,exist_ok=True)
    slot,active,lock=layout(base,data)
    with capture_lock(lock):
        if active.exists():raise ContextError('Owned registry value has an unresolved operation; reconcile first')
        directory=base/op;directory.mkdir()
        intent=dict(schema_version=2,operation_id=op,slot=slot,payload=data,payload_sha256=digest(data))
        publish(directory/'intent.json',intent)
        publish(active,{k:intent[k] for k in ('schema_version','operation_id','slot','payload_sha256')})
    return directory


def load(directory):
    from .windows_registry import validate_request
    directory=checked_path(Path(directory));identifier(directory.name)
    value=read(directory/'intent.json')
    if (not isinstance(value,dict) or set(value)!={'schema_version','operation_id','slot','payload','payload_sha256'}
            or value['schema_version']!=2 or value['operation_id']!=directory.name):
        raise ContextError('Owned registry intent binding invalid')
    data=validate_request(value['payload']);slot,active,lock=layout(directory.parent,data)
    if value['payload_sha256']!=digest(data) or value['slot']!=slot:
        raise ContextError('Owned registry payload binding invalid')
    pointer={k:value[k] for k in ('schema_version','operation_id','slot','payload_sha256')}
    return value,pointer,active,lock


def choose(directory,value):
    if value not in (b'A',b'C'):raise ContextError('Invalid registry decision')
    path=directory/'decision'
    try:publish_bytes(path,value);return True
    except ContextError:
        if path.exists() and decision(directory) in (b'A',b'C'):return False
        raise


def decision(directory):
    path=directory/'decision'
    if not path.exists():return None
    with path.open('rb') as stream:value=stream.read(2)
    if value not in (b'A',b'C'):raise ContextError('Owned registry decision unconfirmed')
    return value


def record(directory,name,intent,**fields):
    value=dict(operation_id=intent['operation_id'],payload_sha256=intent['payload_sha256'],**fields)
    publish(directory/name,value);return value


def bound_record(directory,name,intent):
    path=directory/name
    if not path.exists():return None
    value=read(path)
    if (not isinstance(value,dict) or value.get('operation_id')!=intent['operation_id']
            or value.get('payload_sha256')!=intent['payload_sha256']):
        raise ContextError('Owned registry receipt binding invalid')
    return value


def result_record(directory,intent):
    value=bound_record(directory,'result.json',intent)
    if value is not None:
        phase=value.get('phase')
        if (phase not in TERMINAL|{'unknown'} or type(value.get('ok')) is not bool
                or type(value.get('effect_possible')) is not bool
                or (phase=='complete' and (value['ok'] is not True or not isinstance(value.get('result'),dict)
                                           or value['result'].get('ok') is not True))
                or (phase in {'cancelled','conflict','refused'} and (value['ok'] or value['effect_possible']))):
            raise ContextError('Owned registry result schema invalid')
        expected=b'C' if phase=='cancelled' else b'A'
        if decision(directory)!=expected:
            raise ContextError('Owned registry result decision differs')
        if phase!='cancelled':
            execution=bound_record(directory,'execution.json',intent)
            if execution is None or execution.get('started') is not True:
                raise ContextError('Owned registry execution receipt missing')
    return value


def checked_timeout(value):
    if type(value) not in (int,float) or not math.isfinite(value) or not 0<value<=30:
        raise ContextError('Owned registry timeout must be finite and bounded')
    return value


def execute(directory,operation,*,timeout=10,clock=None,sleep=None):
    """Helper critical section: one claim, one native call at most."""
    timeout=checked_timeout(timeout)
    clock,sleep=clock or time.monotonic,sleep or time.sleep
    intent,pointer,active,lock=load(directory)
    with capture_lock(lock):
        if read(active)!=pointer:raise ContextError('Owned registry active operation differs')
        prior=result_record(directory,intent)
        if prior is not None:return prior
        if (directory/'claim.json').exists():
            raise RegistryUnconfirmed(intent['operation_id']) # never replay an abandoned claim
        record(directory,'claim.json',intent,claimed=True)
        record(directory,'ready.json',intent,ready=True)
        deadline=clock()+timeout
        while decision(directory) is None:
            if clock()>=deadline:
                choose(directory,b'C');break
            sleep(.02)
        if decision(directory)==b'C':
            return record(directory,'result.json',intent,phase='cancelled',ok=False,effect_possible=False)
        if decision(directory)!=b'A':raise RegistryUnconfirmed(intent['operation_id'])
        record(directory,'execution.json',intent,started=True)
        try:
            result=operation(intent['payload'])
            if not isinstance(result,dict) or result.get('ok') is not True:
                raise ContextError('Native owned registry result unconfirmed')
        except RegistryConflict:
            return record(directory,'result.json',intent,phase='conflict',ok=False,effect_possible=False)
        except Exception:
            return record(directory,'result.json',intent,phase='unknown',ok=False,
                          effect_possible=intent['payload']['operation']!='read')
        return record(directory,'result.json',intent,phase='complete',ok=True,
                      effect_possible=intent['payload']['operation']!='read',result=result)


def release(directory):
    """Only a bound terminal helper result, under the same slot lock."""
    intent,pointer,active,lock=load(directory)
    with ExitStack() as stack:
        # Result publication precedes releasing the helper's lock. Only retry
        # acquisition of that same lock, never the native operation.
        deadline=time.monotonic()+.3
        while True:
            try:
                stack.enter_context(capture_lock(lock));break
            except ContextError:
                if time.monotonic()>=deadline:raise RegistryUnconfirmed(intent['operation_id']) from None
                time.sleep(.01)
        result=result_record(directory,intent)
        if result is None or result.get('phase') not in TERMINAL:
            raise RegistryUnconfirmed(intent['operation_id'])
        if active.exists():
            if read(active)!=pointer:raise ContextError('Owned registry slot changed; refused to release')
            active.unlink() # operation records retained; never delete UNKNOWN
    return result


def inspect(directory):
    """Read-only receipt view. No registry access, cancellation or cleanup."""
    intent,pointer,active,_=load(directory)
    result=result_record(directory,intent)
    return dict(operation_id=intent['operation_id'],decision=(decision(directory) or b'').decode(),
                phase=result.get('phase') if result else 'pending',effect_possible=result.get('effect_possible') if result else None,
                slot_owned=active.exists() and read(active)==pointer,records_retained=True)


def reconcile(directory,*,apply=False):
    """Explicit cancellation/release, never replay or inferred rollback."""
    intent,pointer,active,lock=load(directory)
    if apply:
        if decision(directory) is None:choose(directory,b'C')
        if decision(directory)==b'C':
            # An irrevocable C proves no V2 effect, even if launch failed before
            # a helper existed. This is NOT a process-exit or V1-helper proof.
            with capture_lock(lock):
                if active.exists() and read(active)!=pointer:
                    raise ContextError('Owned registry slot changed; refused to reconcile')
                if result_record(directory,intent) is None:
                    record(directory,'result.json',intent,phase='cancelled',ok=False,
                           effect_possible=False,origin='cancel_fence_reconcile')
        result=result_record(directory,intent)
        if result is not None and result.get('phase') in TERMINAL:release(directory)
    return inspect(directory)


def call(base,data,launch,*,timeout=6,clock=None,sleep=None,operation_id=None,on_prepared=None):
    timeout=checked_timeout(timeout)
    clock,sleep=clock or time.monotonic,sleep or time.sleep
    directory=prepare(base,data,operation_id=operation_id);intent,_,_,_=load(directory)
    try:
        if on_prepared is not None:on_prepared(directory)
        launch(directory)
        deadline=clock()+timeout
        while True:
            result=result_record(directory,intent)
            if result is not None:
                if result.get('phase') not in TERMINAL:raise RegistryUnconfirmed(intent['operation_id'])
                result=release(directory)
                if result.get('phase')!='complete' or result.get('ok') is not True:
                    raise ContextError('Owned registry operation refused; retained operation '+intent['operation_id'])
                return result['result']
            if clock()>=deadline:raise RegistryUnconfirmed(intent['operation_id'])
            ready=bound_record(directory,'ready.json',intent)
            if ready is not None:
                if ready.get('ready') is not True:raise ContextError('Registry readiness invalid')
                claim=bound_record(directory,'claim.json',intent)
                if claim is None or claim.get('claimed') is not True:
                    raise ContextError('Registry helper claim missing')
                if decision(directory) is None:choose(directory,b'A')
            sleep(.02)
    except BaseException as error:
        # CREATE_NEW loses to an already granted A. UNKNOWN after A retains its
        # slot and evidence; a second operation must not race the late effect.
        if decision(directory) is None:choose(directory,b'C')
        if isinstance(error,(ContextError,KeyboardInterrupt,SystemExit)):raise
        raise RegistryUnconfirmed(intent['operation_id']) from None
