import os
import socket

import pytest

from aegis.context import ssh_transport as ssh, windows_interface as win
from aegis.context.safety import ContextError

GUID = '17e8a7df-7b6b-4656-ad6c-9b168404ab75'


def config(**change):
    return ssh.InterfaceTransport.model_validate(dict(interface_index=4,
        local_ipv4='192.168.3.4', target_ipv4='203.0.113.10', interface_guid=GUID,
        renew_local_ipv4=True) | change)


@pytest.mark.parametrize('change', [{'interface_guid':None},{'interface_guid':'invalid'},
    {'interface_guid':'00000000-0000-0000-0000-000000000000'}, {'renew_local_ipv4':'true'}])
def test_renewal_requires_explicit_valid_identity_and_strict_opt_in(change):
    with pytest.raises(ValueError): config(**change)


def test_proxy_command_carries_pinned_identity_and_opt_in_only():
    command = ssh.proxy_command(config())
    assert '--interface-guid '+GUID in command and '--renew-local-ipv4' in command
    fixed = ssh.proxy_command(config(interface_guid=None,renew_local_ipv4=False))
    assert '--interface-guid' not in fixed and '--renew-local-ipv4' not in fixed


def test_cli_exposes_opt_in_preview_without_apply_or_transport(monkeypatch, tmp_path):
    from typer.testing import CliRunner
    from aegis.cli import app
    from aegis.context import remote_transport
    monkeypatch.setenv('AEGIS_DATA_DIR',str(tmp_path))
    calls = []
    def preview(path,transport,*,apply):
        calls.append((transport,apply))
        return dict(apply=apply,after=transport.model_dump())
    monkeypatch.setattr(remote_transport,'update_transport',preview)
    monkeypatch.setattr(socket,'socket',lambda *args: pytest.fail('CLI preview opened socket'))
    result = CliRunner().invoke(app,['context','remote','transport','fixture',
        '--interface-index','4','--local-ipv4','192.168.3.4','--target-ipv4','203.0.113.10',
        '--interface-guid',GUID,'--renew-local-ipv4','--json'])
    assert result.exit_code == 0, result.output
    assert len(calls) == 1 and calls[0] == (config(),False)


@pytest.mark.parametrize('options', [['--system','--renew-local-ipv4'],['--system','--interface-guid',GUID]])
def test_cli_system_mode_cannot_silently_absorb_pinned_renewal(monkeypatch, options):
    from typer.testing import CliRunner
    from aegis.cli import app
    from aegis.context import remote_transport
    monkeypatch.setattr(remote_transport,'update_transport',lambda *args,**kwargs: pytest.fail('Invalid transport applied'))
    result = CliRunner().invoke(app,['context','remote','transport','fixture',*options,'--json'])
    assert result.exit_code == 2


@pytest.mark.skipif(os.name != 'nt', reason='Windows socket option')
@pytest.mark.parametrize('failure', ['none','guid','index','fixed_address','before_connect','after_connect','socket_address','unknown'])
def test_renewal_keeps_one_bound_transport_without_default_fallback(monkeypatch, failure):
    calls, count = [], 0
    selected = win.InterfaceObservation(4,GUID,'10.37.43.158')
    def observe(index):
        nonlocal count
        count += 1
        calls.append(('observe',index))
        if failure == 'unknown': raise ContextError('Local observation unavailable')
        if failure == 'guid': return win.InterfaceObservation(4,'12345678-1234-1234-1234-123456789abc',selected.local_ipv4)
        if failure == 'index': return win.InterfaceObservation(5,GUID,selected.local_ipv4)
        if (failure == 'before_connect' and count == 2) or (failure == 'after_connect' and count == 3):
            return win.InterfaceObservation(4,GUID,'10.37.43.159')
        return selected
    class Socket:
        def settimeout(self,value): calls.append(('timeout',value))
        def setsockopt(self,*args): calls.append(('bind_interface',args))
        def getsockopt(self,*args): return 4
        def bind(self,address): calls.append(('bind',address))
        def connect(self,address): calls.append(('connect',address))
        def getsockname(self): return ('10.37.43.159' if failure == 'socket_address' else selected.local_ipv4,1234)
        def close(self): calls.append(('close',))
    instance = Socket()
    monkeypatch.setattr(win,'observe_interface',observe)
    monkeypatch.setattr(socket,'socket',lambda *args: calls.append(('socket',args)) or instance)
    monkeypatch.setattr(socket,'getaddrinfo',lambda *args: pytest.fail('DNS fallback'))
    value = config(renew_local_ipv4=failure != 'fixed_address')
    if failure == 'none':
        assert ssh.connect_interface(value) is instance
        assert ('bind',('10.37.43.158',0)) in calls and count == 3
        assert ('connect',('203.0.113.10',22)) in calls
    else:
        with pytest.raises(ContextError): ssh.connect_interface(value)
        if failure in {'guid','index','fixed_address','unknown'}:
            assert not any(item[0] == 'socket' for item in calls)
        else:
            assert ('close',) in calls
        if failure == 'before_connect':
            assert not any(item[0] == 'connect' for item in calls)
    assert sum(item[0] == 'socket' for item in calls) <= 1
