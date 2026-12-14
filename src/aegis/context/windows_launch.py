"""OS-brokered local supervisor launch, default on Windows after live handover.

Only configured acquisition is launched. PIDs are read-only identity/lifetime
observations, never stop/adoption authority. Worker Popen ownership is unchanged.
Late WMI launches are fenced under the original supervisor capture lock.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from .safety import ContextError, checked_path
from .watch import atomic_json

FLAGS = 0x01000000 | 0x08000000 | 0x00000200
ENVIRONMENT = {'SYSTEMDRIVE','SYSTEMROOT','WINDIR','PATH','TEMP','TMP','USERPROFILE','HOME','LOCALAPPDATA','APPDATA','PROGRAMDATA'}
_HELPERS = []
_UNCLOSED_QUERY_HANDLES = []


class LaunchRefused(ContextError):
    def __init__(self,code,**indicators):
        super().__init__('Acquisition launch refused: '+code+'; no direct fallback')
        self.code=code
        self.indicators=indicators
_SCRIPT = r"""
$ErrorActionPreference='Stop'
[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$r=[Console]::In.ReadToEnd() | ConvertFrom-Json
$s=New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{
    ShowWindow=[uint16]0; CreateFlags=[uint32]$r.flags; EnvironmentVariables=[string[]]$r.environment
}
$p=Invoke-CimMethod -ClassName Win32_Process -MethodName Create -OperationTimeoutSec 10 -Arguments @{
    CommandLine=[string]$r.command; CurrentDirectory=[string]$r.directory; ProcessStartupInformation=$s
}
$p | Select-Object ProcessId,ReturnValue | ConvertTo-Json -Compress
"""


def ticket_path(settings):
    return checked_path(Path(str(checked_path(settings)) + '.launch.json'))


def cancel_path(settings, instance):
    try:
        if type(instance) is not str or str(uuid.UUID(instance))!=instance:raise ValueError()
    except (ValueError,TypeError,AttributeError):raise ContextError('Invalid acquisition launch identity') from None
    return checked_path(Path(str(checked_path(settings)) + '.launch.' + instance + '.cancel'))


def decision_path(settings,instance):
    cancel_path(settings,instance)  # validate identity before constructing any path
    return checked_path(Path(str(checked_path(settings))+'.launch.'+instance+'.decision'))


def decision(settings,instance):
    if cancel_path(settings,instance).exists():return 'cancelled'  # earlier unpublished format
    path=decision_path(settings,instance)
    if not path.exists():return None
    raw=path.read_bytes()
    if raw not in (b'A',b'C'):raise ContextError('Acquisition launch decision unconfirmed')
    return 'activated' if raw==b'A' else 'cancelled'


def choose(settings,instance,value):
    """CREATE_NEW is the single cancellation-versus-activation decision."""
    if value not in (b'A',b'C'):raise ContextError('Invalid acquisition launch decision')
    try:
        with decision_path(settings,instance).open('xb') as stream:stream.write(value)
        return True
    except FileExistsError:return False


def digest(settings):
    return hashlib.sha256(checked_path(settings).read_bytes()).hexdigest()


def _process_kernel():
    if os.name!='nt':raise ContextError('Windows acquisition identity unavailable')
    k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
    for name,args,result in (
        ('OpenProcess',[W.DWORD,W.BOOL,W.DWORD],W.HANDLE), ('CloseHandle',[W.HANDLE],W.BOOL),
        ('GetProcessId',[W.HANDLE],W.DWORD), ('WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD),
        ('GetProcessTimes',[W.HANDLE,*([C.POINTER(W.FILETIME)]*4)],W.BOOL),
        ('QueryFullProcessImageNameW',[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)],W.BOOL),
        ('IsProcessInJob',[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)],W.BOOL)):
        fn=getattr(k,name);fn.argtypes=args;fn.restype=result
    return k


def _describe_process(k,handle,pid):
    creation,end,kernel,user=(W.FILETIME() for _ in range(4))
    if k.GetProcessId(handle)!=pid or not k.GetProcessTimes(handle,C.byref(creation),C.byref(end),C.byref(kernel),C.byref(user)):
        raise ContextError('Acquisition identity query unconfirmed')
    image=C.create_unicode_buffer(32768);size=W.DWORD(len(image));member=W.BOOL()
    if not k.QueryFullProcessImageNameW(handle,0,image,C.byref(size)) or not k.IsProcessInJob(handle,None,C.byref(member)):
        raise ContextError('Acquisition lifetime query unconfirmed')
    signal=k.WaitForSingleObject(handle,0)
    if type(signal) is not int or signal not in (0,258):raise ContextError('Acquisition lifetime query unconfirmed')
    return dict(pid=pid,birth=(creation.dwHighDateTime<<32)|creation.dwLowDateTime,
                image=image.value,alive=signal==258,in_job=bool(member.value))


def process_metadata(pid):
    """Point-in-time query; a missing PID is not retained lifetime evidence."""
    if type(pid) is not int or not 0<pid<=0xffffffff:
        raise ContextError('Windows acquisition identity unavailable')
    k=_process_kernel()
    handle=k.OpenProcess(0x101400,False,pid)
    if not handle:
        if C.get_last_error()==87:return {'pid':pid,'alive':False}
        raise ContextError('Acquisition identity query refused; values omitted')
    try:
        return _describe_process(k,handle,pid)
    finally:
        if not k.CloseHandle(handle):
            _UNCLOSED_QUERY_HANDLES.append((k,handle))
            raise ContextError('Own acquisition query handle close unconfirmed')


class ProcessObservation:
    """A retained read/query/synchronize HANDLE, not Popen or process ownership.

    Bind checks PID+birth+observed image on the SAME handle before exposing it.
    There is deliberately no poll/stop/terminate/kill API: this observation must
    not be passed to original-owned child retirement or used as adoption rights.
    """
    def __init__(self,expected,*,_kernel=None):
        if (not isinstance(expected,dict) or type(expected.get('pid')) is not int
                or not 0<expected['pid']<=0xffffffff or type(expected.get('birth')) is not int
                or not 0<expected['birth']<=0xffffffffffffffff
                or not isinstance(expected.get('image'),str) or '\x00' in expected['image']
                or not 1<=len(expected['image'])<=32768 or not Path(expected['image']).is_absolute()):
            raise ContextError('Invalid acquisition process observation identity')
        self._kernel=_kernel if _kernel is not None else _process_kernel()
        self._closed=False;self._close_attempted=False
        self._handle=self._kernel.OpenProcess(0x101400,False,expected['pid'])
        if not self._handle:
            # Even ERROR_INVALID_PARAMETER is not the original HANDLE signalling.
            raise ContextError('Acquisition process observation unavailable; no exit proof')
        try:
            value=_describe_process(self._kernel,self._handle,expected['pid'])
            normalize=lambda p:os.path.normcase(os.path.abspath(p))
            if (value['pid']!=expected['pid'] or value['birth']!=expected['birth']
                    or normalize(value['image'])!=normalize(expected['image'])):
                raise ContextError('Acquisition process observation identity changed')
            self._identity=dict(value)
        except BaseException:
            self.close()
            raise

    def _active(self):
        if self._close_attempted:
            raise ContextError('Acquisition process observation closed or close unconfirmed')

    def exited(self):
        self._active()
        signal=self._kernel.WaitForSingleObject(self._handle,0)
        if type(signal) is not int or signal not in (0,258):
            raise ContextError('Original acquisition process lifetime unconfirmed')
        return signal==0

    def snapshot(self):
        return dict(self._identity,alive=not self.exited(),evidence='same_retained_query_handle',
                    stop_or_adopt_authority=False)

    def close(self):
        if self._closed:return
        self._active()
        self._close_attempted=True
        if not self._kernel.CloseHandle(self._handle):
            _UNCLOSED_QUERY_HANDLES.append((self._kernel,self._handle))
            raise ContextError('Own acquisition query handle close unconfirmed; not retried')
        self._closed=True

    def __enter__(self):self._active();return self
    def __exit__(self,*args):self.close()


def creator_alive(ticket):
    value=process_metadata(ticket['creator_pid'])
    return value['alive'] and value.get('birth')==ticket['creator_birth']


def load_ticket(settings):
    from .startup import read_json
    value=read_json(ticket_path(settings))
    required={'schema_version','instance','settings_sha256','creator_pid','creator_birth','phase'}
    if (not isinstance(value,dict) or not required <= value.keys()
            or value.keys()-required-{'launcher_pid','launcher_birth'} or value['schema_version']!=1
            or type(value['creator_pid']) is not int or value['creator_pid']<=0
            or type(value['creator_birth']) is not int or value['creator_birth']<=0
            or type(value['settings_sha256']) is not str or len(value['settings_sha256'])!=64
            or any(c not in '0123456789abcdef' for c in value['settings_sha256'])
            or value['phase'] not in ('prepared','ready','activated')):
        raise ContextError('Acquisition launch ticket invalid; values omitted')
    cancel_path(settings,value['instance'])
    return value


def reserve(settings,instance):
    """Caller must hold the same supervisor OS lock used by activate()."""
    path=ticket_path(settings)
    if path.exists():
        previous=load_ticket(settings)
        if (previous['phase']!='activated' and decision(settings,previous['instance']) is None
                and creator_alive(previous)):
            raise ContextError('Acquisition launch already pending; no second launch')
    creator=process_metadata(os.getpid())
    if not creator['alive']:raise ContextError('Acquisition launch creator unavailable')
    value=dict(schema_version=1,instance=instance,settings_sha256=digest(settings),
               creator_pid=os.getpid(),creator_birth=creator['birth'],phase='prepared')
    atomic_json(path,value)
    return value


def cancel(settings,instance):
    if decision(settings,instance) is None:choose(settings,instance,b'C')
    state=decision(settings,instance)
    return dict(cancelled=state=='cancelled',state=state or 'unknown')


def create_process(command,directory):
    executable=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
    request=dict(command=subprocess.list2cmdline(command),directory=str(directory),flags=FLAGS,
                 environment=[k+'='+v for k,v in os.environ.items() if k.upper() in ENVIRONMENT])
    try:
        process=subprocess.Popen([str(executable),'-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',_SCRIPT],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    except OSError:raise ContextError('OS acquisition helper did not start; no direct fallback') from None
    _HELPERS.append(process)  # retain before response/timeout; never retry or kill by PID
    try:
        output,_=process.communicate(json.dumps(request,ensure_ascii=False).encode('utf-8'),timeout=15)
        _HELPERS.remove(process)  # original helper terminal; WMI outcome still needs validation
        if process.returncode or len(output)>4096:raise ContextError('OS acquisition launch unconfirmed; no direct fallback')
        value=json.loads(output.decode('utf-8-sig'))
        if (type(value) is not dict or set(value)!={'ProcessId','ReturnValue'}
                or type(value['ReturnValue']) is not int or value['ReturnValue']!=0
                or type(value['ProcessId']) is not int or value['ProcessId']<=0):
            raise ContextError('OS acquisition launch refused; no direct fallback')
        return value['ProcessId']
    except (OSError,ValueError,subprocess.SubprocessError):
        raise ContextError('OS acquisition launch unconfirmed; no direct fallback') from None


def launch(settings,config,ticket):
    instance=ticket['instance']
    command=[config.interpreter,'-B','-m','aegis.context.startup','--config',str(settings),'--instance',instance,
             '--launch-ticket',str(ticket_path(settings))]
    try:
        pid=create_process(command,settings.parent)
        observed=process_metadata(pid);verify_launcher(observed,config.interpreter)
        if (load_ticket(settings)!=ticket or digest(settings)!=ticket['settings_sha256']
                or decision(settings,instance) is not None or not creator_alive(ticket)):
            raise ContextError('Acquisition launch ticket changed')
        ready=dict(ticket,phase='ready',launcher_pid=pid,launcher_birth=observed['birth'])
        atomic_json(ticket_path(settings),ready)
        return ready
    except BaseException:
        cancel(settings,instance)
        raise


def verify_launcher(observed,expected):
    alive=observed['alive'];in_job=observed.get('in_job')
    matches=bool(alive and os.path.normcase(os.path.abspath(observed['image']))==os.path.normcase(os.path.abspath(expected)))
    if not alive or type(in_job) is not bool or not matches:
        raise LaunchRefused('LAUNCHER_ORIGIN_UNCONFIRMED',alive=alive,in_job=in_job,image_matches_expected=matches)


def activate(settings,instance,path,*,timeout=20):
    """Called inside the original supervisor OS lock, before any workers/backup."""
    if checked_path(path)!=ticket_path(settings):raise ContextError('Acquisition launch ticket scope differs')
    deadline=time.monotonic()+timeout
    while True:
        ticket=load_ticket(settings)
        if (ticket['instance']!=instance or ticket['settings_sha256']!=digest(settings)
                or decision(settings,instance)=='cancelled' or not creator_alive(ticket)):
            raise ContextError('Stale or cancelled acquisition launch refused')
        if ticket['phase']=='ready':break
        if ticket['phase']!='prepared' or time.monotonic()>=deadline:
            raise ContextError('Acquisition launch activation unconfirmed')
        time.sleep(.05)
    pid=ticket.get('launcher_pid');birth=ticket.get('launcher_birth')
    if type(pid) is not int or type(birth) is not int:raise ContextError('OS launcher identity unavailable')
    observed=process_metadata(pid)
    from .startup import load_config
    expected=load_config(settings).interpreter
    if (not observed['alive'] or observed.get('birth')!=birth or type(observed.get('in_job')) is not bool
            or os.path.normcase(os.path.abspath(observed['image']))!=os.path.normcase(os.path.abspath(expected))
            or pid not in (os.getpid(),os.getppid()) or decision(settings,instance)=='cancelled'):
        raise ContextError('OS launcher origin unconfirmed; no direct fallback')
    if not choose(settings,instance,b'A'):
        raise ContextError('Acquisition launch activation lost or already consumed')
    atomic_json(ticket_path(settings),dict(ticket,phase='activated'))
    return dict(mechanism='windows_wmi_breakaway',launcher_identity_verified_at_activation=True,
                launcher_in_job_at_activation=observed['in_job'],caller_job_independence='not_individually_observed',
                instance=instance,scope='Local acquisition only; no network admission')
