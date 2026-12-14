import ctypes as C
import ipaddress
import socket
import sys
import pytest
from aegis.context import windows_interface as win, ssh_transport as ssh
from aegis.context.safety import ContextError

ETH='59a6fa79-1d92-4cca-a945-e33e52e8cdcd'
WIFI='17e8a7df-7b6b-4656-ad6c-9b168404ab75'

def config(**changes):
    return ssh.InterfaceTransport.model_validate(dict(interface_index=8,local_ipv4='192.168.3.7',
        target_ipv4='203.0.113.10',interface_guid=ETH,renew_local_ipv4=True,
        approved_interface_guids=[ETH,WIFI])|changes)

def arena():
    buffer=C.create_string_buffer(2048);base=C.addressof(buffer)
    adapters=[]
    for offset,index,luid,kind in [(0,7,99,6),(512,3,100,71)]:
        a=win._Adapter.from_buffer(buffer,offset);a.length=C.sizeof(win._Adapter)
        a.index,a.luid,a.type,a.status=index,luid,kind,1;a.unicast=base+offset+256
        u=win._Unicast.from_buffer(buffer,offset+256);u.length=C.sizeof(win._Unicast)
        u.dad_state,u.preferred_lifetime=4,100;u.address.pointer=base+offset+384;u.address.length=16
        C.memmove(u.address.pointer,(2).to_bytes(2,sys.byteorder)+b'\0\0'+ipaddress.IPv4Address('192.168.3.'+str(index)).packed+b'\0'*8,16)
        adapters.append(a)
    adapters[0].next=base+512
    return buffer,adapters

def identity(luid):return {99:(ETH,7),100:(WIFI,3)}[luid]

def test_guid_lookup_handles_changed_indexes_and_multiple_adapters():
    buffer,_=arena()
    assert win._parse(buffer,None,identity,interface_guid=ETH)==win.InterfaceObservation(7,ETH,'192.168.3.7')
    assert win._parse(buffer,None,identity,interface_guid=WIFI)==win.InterfaceObservation(3,WIFI,'192.168.3.3')

def test_down_and_missing_are_positive_unavailability_not_unknown():
    buffer,adapters=arena();adapters[0].status=2
    with pytest.raises(win.InterfaceUnavailable):win._parse(buffer,None,identity,interface_guid=ETH)
    with pytest.raises(win.InterfaceUnavailable):win._parse(buffer,None,identity,interface_guid='12345678-1234-1234-1234-123456789abc')

def test_unrelated_loopback_nil_guid_is_not_a_candidate():
    buffer,adapters=arena();adapters[0].type=24
    callback=lambda luid:('00000000-0000-0000-0000-000000000000',7) if luid==99 else identity(luid)
    assert win._parse(buffer,None,callback,interface_guid=WIFI).interface_guid==WIFI

@pytest.mark.skipif(sys.platform!='win32',reason='Windows API boundary')
def test_native_boundary_keeps_positive_unavailability(monkeypatch):
    # Reuse valid local DLL acquisition, but stop parsing before any returned value
    # can select an adapter. No network/socket/receiver activity.
    def unavailable(*args,**kwargs):raise win.InterfaceUnavailable('down')
    monkeypatch.setattr(win,'_parse',unavailable)
    with pytest.raises(win.InterfaceUnavailable):win.observe_interface_by_guid(ETH)

@pytest.mark.parametrize('failure',['duplicate','mismatched_index','wrong_type','bad_pointer','multiple_addresses'])
def test_unknown_identity_is_not_skip_permission(failure):
    buffer,adapters=arena();callback=identity
    if failure=='duplicate':callback=lambda luid:(ETH,7 if luid==99 else 3)
    if failure=='mismatched_index':callback=lambda luid:(ETH,9) if luid==99 else identity(luid)
    if failure=='wrong_type':adapters[0].type=131
    if failure=='bad_pointer':adapters[0].next=C.addressof(buffer)+2048
    if failure=='multiple_addresses':
        u=win._Unicast.from_buffer(buffer,256);u.next=C.addressof(buffer)+1024
        other=win._Unicast.from_buffer(buffer,1024);C.memmove(C.addressof(other),C.addressof(u),C.sizeof(u));other.next=0
    with pytest.raises(ContextError) as error:win._parse(buffer,None,callback,interface_guid=ETH)
    assert type(error.value) is not win.InterfaceUnavailable

@pytest.mark.parametrize('available',[[],[ETH],[WIFI],[ETH,WIFI]])
def test_priority_uses_only_approved_positively_available_set(monkeypatch,available):
    calls=[]
    def observe(guid):
        calls.append(guid)
        if guid not in available:raise win.InterfaceUnavailable('down')
        return win.InterfaceObservation(7 if guid==ETH else 3,guid,'192.168.3.9')
    monkeypatch.setattr(win,'observe_interface_by_guid',observe)
    monkeypatch.setattr(socket,'socket',lambda *args:pytest.fail('selection opened socket'))
    if not available:
        with pytest.raises(ContextError):ssh.select_approved_transport(config())
    else:
        value=ssh.select_approved_transport(config())
        assert value.interface_guid==(ETH if ETH in available else WIFI)
        assert value.approved_interface_guids==[] and value.local_ipv4=='192.168.3.9'
    assert calls==([ETH] if ETH in available else [ETH,WIFI])

def test_unknown_primary_cannot_fall_through_to_wifi(monkeypatch):
    calls=[]
    def unknown(guid):calls.append(guid);raise ContextError('unknown')
    monkeypatch.setattr(win,'observe_interface_by_guid',unknown)
    with pytest.raises(ContextError):ssh.select_approved_transport(config())
    assert calls==[ETH]

@pytest.mark.parametrize('change',[{'approved_interface_guids':[ETH,ETH]},
    {'approved_interface_guids':['bad']},{'approved_interface_guids':'bad'},
    {'approved_interface_guids':[True]},{'renew_local_ipv4':False},
    {'interface_guid':None},{'approved_interface_guids':[WIFI]}])
def test_invalid_policy_never_becomes_ambient_transport(change):
    with pytest.raises(ValueError):config(**change)

def test_proxycommand_carries_entire_approved_order():
    text=ssh.proxy_command(config())
    assert text.index('--approved-interface-guid '+ETH)<text.index('--approved-interface-guid '+WIFI)

def test_cli_dual_preview_is_explicit_and_system_mode_refuses(monkeypatch,tmp_path):
    import json
    from typer.testing import CliRunner
    from aegis.cli import app
    from aegis.context import remote_transport
    monkeypatch.setenv('AEGIS_DATA_DIR',str(tmp_path));calls=[]
    def preview(path,transport,*,apply):
        calls.append((transport,apply));return dict(after=transport.model_dump(),apply=apply)
    monkeypatch.setattr(remote_transport,'update_transport',preview)
    monkeypatch.setattr(socket,'socket',lambda *a:pytest.fail('preview dialled'))
    args=['context','remote','transport','fixture','--interface-index','8',
        '--local-ipv4','192.168.3.7','--target-ipv4','203.0.113.10','--interface-guid',ETH,
        '--renew-local-ipv4','--approved-interface-guid',ETH,'--approved-interface-guid',WIFI,'--json']
    result=CliRunner().invoke(app,args)
    assert result.exit_code==0,result.output
    assert json.loads(result.stdout)['after']['approved_interface_guids']==[ETH,WIFI]
    assert calls==[(config(),False)]
    result=CliRunner().invoke(app,['context','remote','transport','fixture','--system','--approved-interface-guid',WIFI,'--json'])
    assert result.exit_code==2 and len(calls)==1

@pytest.mark.skipif(sys.platform!='win32',reason='Windows socket option')
@pytest.mark.parametrize('failure',['none','before','after','dial'])
def test_one_selected_socket_no_mid_attempt_switch(monkeypatch,failure):
    calls=[];observations=0;selected=win.InterfaceObservation(3,WIFI,'192.168.3.9')
    def choose(guid):
        calls.append(('choice',guid))
        if guid==ETH:raise win.InterfaceUnavailable('down')
        return selected
    def pinned(index):
        nonlocal observations
        observations+=1
        if (failure=='before' and observations==2) or (failure=='after' and observations==3):
            return win.InterfaceObservation(4,WIFI,selected.local_ipv4)
        return selected
    class Socket:
        def settimeout(self,value):pass
        def setsockopt(self,*args):calls.append(('option',args))
        def getsockopt(self,*args):return 3
        def bind(self,address):calls.append(('bind',address))
        def connect(self,address):
            calls.append(('dial',address))
            if failure=='dial':raise OSError('synthetic')
        def getsockname(self):return (selected.local_ipv4,1234)
        def close(self):calls.append(('close',))
    sock=Socket()
    monkeypatch.setattr(win,'observe_interface_by_guid',choose);monkeypatch.setattr(win,'observe_interface',pinned)
    monkeypatch.setattr(socket,'socket',lambda *args:calls.append(('socket',)) or sock)
    monkeypatch.setattr(socket,'getaddrinfo',lambda *args:pytest.fail('DNS fallback'))
    if failure=='none':assert ssh.connect_interface(config()) is sock
    else:
        with pytest.raises((ContextError,OSError)):ssh.connect_interface(config())
        assert ('close',) in calls
    assert sum(c[0]=='socket' for c in calls)==1
    assert sum(c[0]=='dial' for c in calls)==(0 if failure=='before' else 1)
    assert [c for c in calls if c[0]=='choice']==[('choice',ETH),('choice',WIFI)]
