"""Bounded code/status inspection on an already configured SSH capture host.

Default is local preview. A probe reads application code and Aegis status only;
it neither opens the journal nor attests the code loaded by the running agent.
"""
import hashlib
from pathlib import Path, PurePosixPath
import re
import shlex
import time

from . import remote
from .safety import ContextError, checked_path

REVIEWED_NATIVE = '3d816ae675897ef2512ac7ac81f67dd9a858aa616661eecb1f7a6766e5caa5a3'
LEGACY_NATIVE = 'e9b665a86f5ba0581c91122ed4a53463ee09e74d77bfddd9712061702f5d89c6'
MODULES = ('native', 'remote', 'store', 'backup')

# Standard library only: works before a remote software upgrade. Never inspect
# auth, transcripts, environment, process memory/arguments or journal contents.
READER = r'''
import hashlib, json, os, signal, stat, sys
from pathlib import Path
class BudgetExpired(Exception):pass
def read_owned(path, maximum):
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or getattr(before,'st_file_attributes',0)&0x400:
        raise ValueError('not_regular')
    if before.st_size>maximum:raise ValueError('size')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
    with os.fdopen(fd,'rb') as stream:
        first=os.fstat(stream.fileno());raw=stream.read(maximum+1);last=os.fstat(stream.fileno())
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
    if len(raw)>maximum or stamp(before)!=stamp(first) or stamp(first)!=stamp(last):raise ValueError('changed')
    return raw
def metadata(path):
    try:
        def unique(pairs):
            result={}
            for key,value in pairs:
                if key in result:raise ValueError('duplicate')
                result[key]=value
            return result
        value=json.loads(read_owned(path,65536),object_pairs_hook=unique)
        return value if type(value)is dict else {}
    except (OSError,ValueError,RecursionError):return {}
def inspect():
    if sys.stdin.buffer.read(3)!=b'{}':raise ValueError('request')
    package=Path(sys.argv[2])
    if not package.is_absolute() or package.name!='aegis':raise ValueError('origin')
    base=package/'context'
    for directory in (package,base):
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:raise ValueError('origin')
    modules={}
    for name in ('native','remote','store','backup'):
        try:
            raw=read_owned(base/(name+'.py'),262144)
            modules[name]={'state':'observed_on_disk','sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
        except (OSError,ValueError):modules[name]={'state':'unknown','sha256':None,'bytes':None}
    store=Path(sys.argv[1])
    config=metadata(Path(str(store)+'.agent.json'))
    status=metadata(Path(str(store)+'.agent.status.json'))
    sources=config.get('sources',{})
    providers={}
    if (type(sources)is dict and set(sources)<= {'codex','claude-code'}
        and all(type(v)is list and len(v)<=16 and all(type(p)is str for p in v) for v in sources.values())):
        providers={k:len(v) for k,v in sources.items()}
    state=status.get('state')
    state=state if state in ('starting','running','stopped','error','stale') else 'unknown'
    number=lambda k:status[k] if type(status.get(k))is int and 0<=status[k]<2**63 else None
    return {'schema_version':1,'modules':modules,'agent':{'state':state,'pid':number('pid'),
        'cycles':number('cycles'),'configured_roots':providers},'journal_opened':False,
        'conversation_bodies_read':False,'loaded_code_attested':False}
try:
    if hasattr(signal,'alarm'):
        def expired(*a):raise BudgetExpired('read_budget')
        signal.signal(signal.SIGALRM,expired);signal.alarm(5)
    result=inspect()
except Exception:
    result={'schema_version':1,'unavailable':True}
finally:
    if hasattr(signal,'alarm'):signal.alarm(0)
sys.stdout.write(json.dumps(result,separators=(',',':')))
'''


def command(config, code_root):
    """Reuse the approved SSH transport; replace only the fixed remote program."""
    result = remote.ssh_command(config)
    if len(result) < 2 or result[-2] != config.host:
        raise ContextError('Remote code transport binding refused; values omitted')
    options = ['-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes',
               '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
               '-o', 'PermitLocalCommand=no', '-o', 'ForkAfterAuthentication=no']
    return result[:-2] + options + [config.host, shlex.join([
        config.remote_python, '-I', '-S', '-B', '-c', READER, config.remote_store, code_root])]


def validate(value):
    """Do not echo an unexpected response, including foreign/private fields."""
    fail = ContextError('Remote code metadata unavailable; values omitted')
    keys = {'schema_version', 'modules', 'agent', 'journal_opened',
            'conversation_bodies_read', 'loaded_code_attested'}
    if (type(value) is not dict or set(value) != keys or type(value['schema_version']) is not int
            or value['schema_version'] != 1 or any(value[k] is not False for k in
            ('journal_opened', 'conversation_bodies_read', 'loaded_code_attested'))):
        raise fail
    if type(value['modules']) is not dict or set(value['modules']) != set(MODULES):
        raise fail
    for row in value['modules'].values():
        if type(row) is not dict or set(row) != {'state', 'sha256', 'bytes'}:
            raise fail
        if row['state'] == 'unknown':
            if row['sha256'] is not None or row['bytes'] is not None:raise fail
        elif (row['state'] != 'observed_on_disk' or type(row['bytes']) is not int
              or not 0 <= row['bytes'] <= 262144 or not isinstance(row['sha256'], str)
              or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
            raise fail
    agent = value['agent']
    if (type(agent) is not dict or set(agent) != {'state', 'pid', 'cycles', 'configured_roots'}
            or not isinstance(agent['state'], str)
            or agent['state'] not in {'starting', 'running', 'stopped', 'error', 'stale', 'unknown'}):
        raise fail
    if any(agent[k] is not None and (type(agent[k]) is not int or not 0 <= agent[k] < 2**63)
           for k in ('pid', 'cycles')):
        raise fail
    providers = agent['configured_roots']
    if (type(providers) is not dict or not set(providers) <= {'codex', 'claude-code'}
            or any(type(v) is not int or not 0 <= v <= 16 for v in providers.values())):
        raise fail
    return value


def inspect(host, *, probe=False, settings=None, timeout=25, code_root=None):
    if (type(host) is not str or not remote.ALIAS.fullmatch(host) or type(probe) is not bool
            or type(timeout) not in (int, float) or not 0 < timeout <= 25):
        raise ContextError('Bounded existing SSH host required')
    if code_root is not None and (type(code_root) is not str or len(code_root)>512
            or any(c in code_root for c in '\\\r\n\0') or not PurePosixPath(code_root).is_absolute()
            or '..' in PurePosixPath(code_root).parts or PurePosixPath(code_root).name != 'aegis'):
        raise ContextError('Approved absolute Aegis package root required; values omitted')
    if probe and code_root is None:
        raise ContextError('Approved absolute Aegis package root required; capture unchanged')
    started = time.monotonic()
    try:
        path = checked_path(Path(settings) if settings is not None else remote.settings_path(host))
        def snapshot():
            with path.open('rb') as stream:raw = stream.read(32769)
            if len(raw) > 32768:raise ContextError('Remote code settings exceed size limit; values omitted')
            return raw
        raw = snapshot()
        try:
            from .adapters import load_json
            config = remote.RemoteConfig.model_validate(load_json(raw.decode('utf-8-sig')))
        except (ValueError, TypeError, RecursionError):
            raise ContextError('Remote code settings invalid; values omitted') from None
        if config.host != host:
            raise ContextError('Remote code settings host differs; values omitted')
        result = dict(state='PREVIEW', read_only=True, remote_contacted=False,
                      settings_sha256=hashlib.sha256(raw).hexdigest(),
                      system_mutations=0, capture_lifecycle_actions=0, context_protection_complete=False,
                      loaded_code_attested=False, journal_opened=False, provider_requests=0)
        if not probe:return result
        argv = command(config, code_root)
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:raise remote.DeliveryError('ssh_deadline')
        value = validate(remote.fetch_request(argv, {}, timeout=remaining, deadline=started+timeout))
        if snapshot() != raw:
            raise ContextError('Remote code settings changed; result not attributed')
        native = value['modules']['native']['sha256']
        classification = ('unknown' if native is None else 'reviewed_source_on_disk' if native == REVIEWED_NATIVE else
                          'legacy_source_on_disk' if native == LEGACY_NATIVE else 'unrecognized_source_on_disk')
        complete = all(row['state'] == 'observed_on_disk' for row in value['modules'].values()) and value['agent']['state'] != 'unknown'
        return result | dict(state='OBSERVED_METADATA' if complete else 'PARTIAL_METADATA', remote_contacted=True,
                             native_implementation=classification, observation=value)
    except remote.DeliveryError as error:
        code = error.code if error.code in remote.DELIVERY_FAILURE_CODES else 'ssh_failed'
        raise ContextError('Remote code read unavailable ('+code+'); capture unchanged') from None
    except OSError:
        raise ContextError('Remote code metadata unavailable; values omitted') from None
