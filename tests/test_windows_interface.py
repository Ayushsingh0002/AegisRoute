import ctypes as C
import ipaddress
import os
import socket
import sys

import pytest

from aegis.context import windows_interface as win
from aegis.context.safety import ContextError

GUID = '17e8a7df-7b6b-4656-ad6c-9b168404ab75'


def arena():
    buffer = C.create_string_buffer(2048)
    base = C.addressof(buffer)
    adapter = win._Adapter.from_buffer(buffer)
    adapter.length, adapter.index, adapter.status, adapter.luid = C.sizeof(win._Adapter), 4, 1, 99
    adapter.unicast = base + 256
    address = win._Unicast.from_buffer(buffer, 256)
    address.length, address.dad_state, address.preferred_lifetime = C.sizeof(win._Unicast), 4, 100
    address.address.pointer, address.address.length = base + 384, 16
    raw = (2).to_bytes(2, sys.byteorder) + b'\0\0' + ipaddress.IPv4Address('192.168.3.4').packed + b'\0'*8
    C.memmove(base+384, raw, len(raw))
    return buffer, adapter, address


def identity(luid):
    assert luid == 99
    return GUID, 4


def test_original_native_arena_bounds_and_identity_without_network(monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError('Interface inspection must be local')
    monkeypatch.setattr(socket, 'socket', no_network)
    monkeypatch.setattr(socket, 'getaddrinfo', no_network)
    buffer, _, _ = arena()
    assert win._parse(buffer, 4, identity) == win.InterfaceObservation(4, GUID, '192.168.3.4')


@pytest.mark.parametrize('failure', ['adapter_cycle','outside','short_adapter','address_cycle',
    'short_sockaddr','wrong_family','nonpreferred','expired','down','missing','index_reuse'])
def test_malformed_or_uncertain_observation_cannot_select_an_address(failure):
    buffer, adapter, address = arena()
    base = C.addressof(buffer)
    if failure == 'adapter_cycle': adapter.next = base
    if failure == 'outside': adapter.unicast = base + C.sizeof(buffer)
    if failure == 'short_adapter': adapter.length = 8
    if failure == 'address_cycle': address.next = base+256
    if failure == 'short_sockaddr': address.address.length = 2
    if failure == 'wrong_family': C.memmove(base+384, b'\x17\0', 2)
    if failure == 'nonpreferred': address.dad_state = 2
    if failure == 'expired': address.preferred_lifetime = 0
    if failure == 'down': adapter.status = 2
    if failure == 'missing': adapter.index = 5
    callback = (lambda luid: (GUID, 5)) if failure == 'index_reuse' else identity
    with pytest.raises(ContextError):
        win._parse(buffer, 4, callback)


def test_multiple_preferred_addresses_refuse_instead_of_choosing_first():
    buffer, _, first = arena()
    base = C.addressof(buffer)
    first.next = base+512
    second = win._Unicast.from_buffer(buffer, 512)
    second.length, second.dad_state, second.preferred_lifetime = C.sizeof(win._Unicast), 4, 100
    second.address.pointer, second.address.length = base+640, 16
    C.memmove(base+640, (2).to_bytes(2,sys.byteorder)+b'\0\0'+b'\x0a\0\0\x02'+b'\0'*8,16)
    with pytest.raises(ContextError, match='Unique preferred'):
        win._parse(buffer, 4, identity)


@pytest.mark.parametrize('address', ['0.0.0.0','127.0.0.1','224.0.0.1','169.254.1.2'])
def test_unsafe_address_not_selected(address):
    buffer, _, _ = arena()
    C.memmove(C.addressof(buffer)+388, ipaddress.IPv4Address(address).packed,4)
    with pytest.raises(ContextError):
        win._parse(buffer,4,identity)


@pytest.mark.skipif(os.name != 'nt', reason='Windows DLL boundary')
@pytest.mark.parametrize('mode', ['success','overflow_budget','repeated_overflow','api_error','identity_error','load_error'])
def test_native_boundary_is_local_bounded_and_redacts_failures(monkeypatch, mode):
    requests, loads = [], []
    class Function:
        def __init__(self, callback): self.callback = callback
        def __call__(self,*args): return self.callback(*args)
    def adapters(family, flags, reserved, buffer, size):
        requests.append((family,flags))
        assert family == 2 and flags == 0x2e and reserved is None
        if mode == 'overflow_budget':
            size._obj.value = win.MAX_BUFFER+1
            return 111
        if mode == 'repeated_overflow': return 111
        if mode == 'api_error': return 87
        base = C.addressof(buffer)
        adapter = win._Adapter.from_buffer(buffer)
        adapter.length, adapter.index, adapter.status, adapter.luid = C.sizeof(win._Adapter),4,1,99
        adapter.unicast = base+256
        address = win._Unicast.from_buffer(buffer,256)
        address.length,address.dad_state,address.preferred_lifetime = C.sizeof(win._Unicast),4,100
        address.address.pointer,address.address.length = base+384,16
        C.memmove(base+384,b'\x02\0\0\0'+b'\xc0\xa8\x03\x04'+b'\0'*8,16)
        return 0
    def guid(luid,output):
        import uuid
        assert luid._obj.value == 99
        C.memmove(output,uuid.UUID(GUID).bytes_le,16)
        return 87 if mode == 'identity_error' else 0
    def index(luid,output): output._obj.value = 4; return 0
    class Api:
        GetAdaptersAddresses = Function(adapters)
        ConvertInterfaceLuidToGuid = Function(guid)
        ConvertInterfaceLuidToIndex = Function(index)
    def load(name,**kwargs):
        loads.append((name,kwargs))
        if mode == 'load_error': raise OSError('PRIVATE_DO_NOT_PRINT')
        return Api()
    monkeypatch.setattr(C,'WinDLL',load)
    monkeypatch.setattr(socket,'socket',lambda *args: pytest.fail('Socket opened'))
    monkeypatch.setattr(socket,'getaddrinfo',lambda *args: pytest.fail('DNS attempted'))
    if mode == 'success':
        assert win.observe_interface(4) == win.InterfaceObservation(4,GUID,'192.168.3.4')
    else:
        with pytest.raises(ContextError) as error: win.observe_interface(4)
        assert 'PRIVATE_DO_NOT_PRINT' not in str(error.value)
    assert loads == [('iphlpapi.dll',{'winmode':0x800})]
    assert len(requests) <= 3
    if mode == 'overflow_budget': assert len(requests) == 1
    if mode == 'repeated_overflow': assert len(requests) == 3
