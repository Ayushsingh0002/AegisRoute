"""Owned settings/registration journal; never snapshot or restore context data.

This fences cooperating new APIs, not old loaded code or hostile same-user
writers. Pending outcomes are retained; there is no automatic reconciliation.
"""
import base64
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import uuid

from .registry_ipc import digest, identifier, publish, read
from .safety import ContextError, checked_path
from .watch import atomic_json, capture_lock

_CURRENT = ContextVar('aegis_capture_change', default=None)
_RESTORE = ContextVar('aegis_capture_registry_restore', default=None)
PHASES = {'pending', 'ready', 'launching', 'complete', 'unknown', 'recovering', 'rolled_back'}
TERMINAL = {'complete','rolled_back'}


def locations(settings):
    settings = checked_path(Path(settings))
    return dict(settings=settings, registration=Path(str(settings)+'.registration.json'),
                state=Path(str(settings)+'.change.json'), lock=Path(str(settings)+'.change.lock'),
                history=Path(str(settings)+'.changes'))


def settings_id(settings):
    return hashlib.sha256(os.path.normcase(str(checked_path(settings))).encode()).hexdigest()


def snapshot(path):
    path = checked_path(path)
    if not path.exists():
        return None
    with path.open('rb') as stream:
        raw = stream.read(32769)
    if len(raw)>32768:
        raise ContextError('Capture change metadata size refused')
    return raw


def state(settings):
    paths = locations(settings)
    if not paths['state'].exists():
        return None
    # This one record is replaced atomically. Reuse the bounded Windows read
    # retry, never retry a mutation because a status reader raced a replacement.
    from .startup import read_json
    value = read_json(paths['state'])
    if (not isinstance(value, dict) or value.get('schema_version')!=1
            or value.get('settings_id')!=settings_id(paths['settings'])
            or value.get('phase') not in PHASES or value.get('kind') not in {'enable','disable'}):
        raise ContextError('Capture change journal invalid; no retry')
    op = identifier(value.get('operation_id'))
    intent = read(paths['history']/op/'intent.json')
    if (not isinstance(intent, dict) or digest(intent)!=value.get('intent_sha256')
            or intent.get('operation_id')!=op or intent.get('settings_id')!=value['settings_id']
            or intent.get('kind')!=value['kind']):
        raise ContextError('Capture change intent binding differs; no retry')
    if value['phase']=='complete' and read(paths['history']/op/'outcome.json')!=value:
        raise ContextError('Capture change terminal receipt differs')
    if value['phase'] in {'recovering','rolled_back'}:
        recovery=read(paths['history']/op/'recovery.json')
        if digest(recovery)!=value.get('recovery_sha256') or recovery.get('operation_id')!=op:
            raise ContextError('Capture recovery binding differs')
        if value['phase']=='rolled_back' and read(paths['history']/op/'recovery-result.json')!=value:
            raise ContextError('Capture recovery terminal receipt differs')
    return value


def inspect(settings):
    value = state(settings)
    if value is None:
        return dict(phase='legacy_no_journal', pending=False, applied=False)
    return dict(phase=value['phase'], operation_id=value['operation_id'],kind=value['kind'],
                pending=value['phase'] not in TERMINAL, snapshots_retained=True, applied=False)


def require_clear(settings):
    value = state(settings)
    if value is not None and value['phase'] not in TERMINAL:
        raise ContextError('Capture change unconfirmed; pending operation '+value['operation_id']+'; no automatic retry')


def parent_entry(settings):
    owner = _CURRENT.get()
    if owner is not None and owner.paths['settings']==checked_path(Path(settings)):
        owner.validate()
        return owner
    require_clear(settings)
    return None


def child_entry(settings, instance):
    value = state(settings)
    if value is None or value['phase'] in TERMINAL:
        return
    if (value['phase']=='launching' and value.get('launch_instance')==instance
            and value.get('config_sha256')==hashlib.sha256(snapshot(checked_path(Path(settings))) or b'').hexdigest()):
        return
    raise ContextError('Capture change pending; this supervisor generation is not authorized')


class Change:
    def __init__(self, settings, kind):
        if kind not in {'enable','disable'}:
            raise ContextError('Invalid capture change kind')
        self.paths = locations(settings)
        self.kind = kind
        self.operation_id = str(uuid.uuid4())
        self.record = None
        self._active = False

    def __enter__(self):
        self._lock = capture_lock(self.paths['lock'])
        self._lock.__enter__()
        try:
            require_clear(self.paths['settings'])
            if _CURRENT.get() is not None:
                raise ContextError('Nested capture changes refused')
            self._token = _CURRENT.set(self)
            self._active = True
            return self
        except BaseException:
            self._lock.__exit__(None,None,None)
            raise

    def _intent_evidence(self, *, before_sha256, after_sha256):
        """Private bound extensions; ordinary changes keep their exact shape."""
        return {}

    def begin(self, *, registry_before, after, unchanged=False):
        if not self._active or self.record is not None:
            raise ContextError('Capture change cannot begin again')
        before = {}
        hashes={}
        for name in ('settings','registration'):
            raw = snapshot(self.paths[name])
            before[name] = None if raw is None else dict(
                base64=base64.b64encode(raw).decode('ascii'), sha256=hashlib.sha256(raw).hexdigest())
            if name in after:
                if unchanged:
                    if raw is None or json.loads(raw)!=after[name]:
                        raise ContextError('Unchanged capture metadata does not match desired values')
                    hashes[name]=hashlib.sha256(raw).hexdigest()
                else:hashes[name]=hashlib.sha256(json.dumps(after[name],ensure_ascii=False).encode('utf-8')).hexdigest()
        if set(after)-{'settings','registration'}:raise ContextError('Capture metadata scope differs')
        intent = dict(schema_version=1, operation_id=self.operation_id, kind=self.kind,
                      settings_id=settings_id(self.paths['settings']), before=before,
                      registry_operation_id=str(uuid.uuid4()),
                      registry_before=list(registry_before) if registry_before is not None else None,
                      after_sha256=hashes)
        evidence = self._intent_evidence(
            before_sha256={name: None if value is None else value['sha256'] for name, value in before.items()},
            after_sha256=dict(hashes))
        if not isinstance(evidence, dict) or set(evidence) - {'forward_recovery'}:
            raise ContextError('Unsupported capture intent evidence')
        if evidence:
            intent['evidence'] = evidence
        directory = self.paths['history']/self.operation_id
        directory.mkdir(parents=True,exist_ok=False)
        publish(directory/'intent.json',intent)
        self.record = {k:intent[k] for k in ('schema_version','operation_id','kind','settings_id')}
        self.record.update(intent_sha256=digest(intent),phase='pending')
        self.record['registry_operation_id']=intent['registry_operation_id']
        self._after=intent['after_sha256']
        atomic_json(self.paths['state'],self.record)

    def reserve_enable(self, *, registry_before, after):
        """Journal before cooperative retirement; consume once in _enable."""
        if self.kind!='enable':raise ContextError('Only enable can reserve a handover')
        self.begin(registry_before=registry_before,after=after)
        self._reserved_enable=True

    def consume_enable(self, *, registry_before, after):
        self.validate()
        if not getattr(self,'_reserved_enable',False) or self.record['phase']!='pending':
            raise ContextError('Capture handover reservation already consumed')
        intent=read(self.paths['history']/self.operation_id/'intent.json')
        hashes={name:hashlib.sha256(json.dumps(data,ensure_ascii=False).encode('utf-8')).hexdigest()
                for name,data in after.items()}
        if intent['registry_before']!=(list(registry_before) if registry_before is not None else None) or hashes!=self._after:
            raise ContextError('Capture handover enable differs from reserved intent')
        for name,before in intent['before'].items():
            raw=snapshot(self.paths[name])
            if (None if raw is None else hashlib.sha256(raw).hexdigest())!=(before['sha256'] if before else None):
                raise ContextError('Capture handover preimage changed')
        self._reserved_enable=False

    def validate(self):
        if not self._active or self.record is None:
            raise ContextError('Capture change has no active intent')
        if state(self.paths['settings'])!=self.record:
            raise ContextError('Capture change generation differs')

    def launching(self, instance):
        self.validate()
        if self.record['phase']!='ready' or self.kind!='enable':
            raise ContextError('Capture registration not confirmed before activation')
        self.verify_files()
        identifier(instance)
        self.record.update(phase='launching',launch_instance=instance,
                           config_sha256=hashlib.sha256(snapshot(self.paths['settings']) or b'').hexdigest())
        atomic_json(self.paths['state'],self.record)

    def verify_files(self):
        for name,expected in self._after.items():
            if hashlib.sha256(snapshot(self.paths[name]) or b'').hexdigest()!=expected:
                raise ContextError('Capture settings changed during registration; no activation')

    def __exit__(self, kind, error, traceback):
        try:
            if self.record is not None:
                self.validate()
                outcome=dict(self.record,phase='complete' if kind is None else 'unknown')
                if kind is not None:
                    # Exception messages may contain private values. Keep only
                    # the exact owned registry operation identity when supplied.
                    operation=getattr(error,'operation_id',None)
                    if isinstance(operation,str):
                        try:
                            operation=identifier(operation)
                            if operation!=self.record['registry_operation_id']:
                                outcome['registry_error_operation_id']=operation
                        except ContextError:pass
                # Never expose COMPLETE before its immutable terminal receipt.
                publish(self.paths['history']/self.operation_id/'outcome.json',outcome)
                atomic_json(self.paths['state'],outcome)
                self.record=outcome
        finally:
            self._active=False
            _CURRENT.reset(self._token)
            self._lock.__exit__(kind,error,traceback)
        if kind is not None and not isinstance(error,(ContextError,KeyboardInterrupt,SystemExit)):
            raise ContextError('Capture change unconfirmed; retained operation '+self.operation_id) from None


def begin(settings, *, registry_before, after):
    owner=_CURRENT.get()
    if owner is None or owner.paths['settings']!=checked_path(Path(settings)):
        raise ContextError('Capture change lease missing')
    if owner.record is None:owner.begin(registry_before=registry_before,after=after)
    else:owner.consume_enable(registry_before=registry_before,after=after)


def registration_confirmed(settings):
    owner=parent_entry(settings)
    if owner is None:
        raise ContextError('Capture change lease missing')
    owner.verify_files()
    owner.record=dict(owner.record,phase='ready')
    atomic_json(owner.paths['state'],owner.record)


def registry_request_options(data):
    """Bind the native request BEFORE helper launch, including caller death."""
    if data['operation']=='read':return {}
    restore=_RESTORE.get()
    if restore is not None:
        if data!=restore['payload']:
            raise ContextError('Recovery registry payload differs')
        return dict(operation_id=restore['operation_id'],on_prepared=restore['prepared'])
    owner=_CURRENT.get()
    if owner is None:return {}
    owner.validate()
    from .windows_registry import RUN_KEY
    intent=read(owner.paths['history']/owner.operation_id/'intent.json')
    if (data['key']!=RUN_KEY or data['name']!='AegisRouteContext'
            or data['expected']!=intent['registry_before']
            or data['operation']!=('write' if owner.kind=='enable' else 'remove')):
        raise ContextError('Capture registry request scope differs')
    if owner.kind=='enable':
        expected=digest({'schema_version':1,'command':data['value']})
        actual=json.loads((snapshot(owner.paths['registration']) or b'').decode('utf-8'))
        if digest(actual)!=expected:
            raise ContextError('Capture registry command differs from owned metadata')
        owner.verify_files()
    def prepared(directory):
        from .registry_ipc import load
        native=load(directory)[0]
        if native['operation_id']!=intent['registry_operation_id'] or native['payload']!=data:
            raise ContextError('Capture registry operation link differs')
        publish(owner.paths['history']/owner.operation_id/'registry-link.json',
                dict(operation_id=owner.operation_id,registry_operation_id=native['operation_id'],
                     payload_sha256=native['payload_sha256']))
    return dict(operation_id=intent['registry_operation_id'],on_prepared=prepared)
