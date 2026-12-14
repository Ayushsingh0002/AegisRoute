"""Bounded, read-only IP Helper inspection for one explicit Windows adapter.

No DNS, shell, credentials, route changes or selection of a default interface.
This observation is not atomic socket admission or proof of remote egress.
"""
import ctypes as C
from dataclasses import dataclass
import ipaddress
import os
import sys
import uuid

from aegis.context.safety import ContextError

MAX_BUFFER = 128 * 1024
MAX_NODES = 1024


class InterfaceUnavailable(ContextError):
    """Positive missing/down/no preferred address; other errors stay UNKNOWN."""


class _SocketAddress(C.Structure):
    _fields_ = [('pointer', C.c_void_p), ('length', C.c_int32)]


class _Unicast(C.Structure):
    _fields_ = [('length', C.c_uint32), ('flags', C.c_uint32),
        ('next', C.c_void_p), ('address', _SocketAddress),
        ('prefix_origin', C.c_int32), ('suffix_origin', C.c_int32),
        ('dad_state', C.c_int32), ('valid_lifetime', C.c_uint32),
        ('preferred_lifetime', C.c_uint32), ('lease_lifetime', C.c_uint32),
        ('prefix_length', C.c_uint8)]


class _Adapter(C.Structure):
    # IP_ADAPTER_ADDRESSES_LH prefix through Luid; no string dereferences.
    _fields_ = [('length', C.c_uint32), ('index', C.c_uint32),
        *[(name, C.c_void_p) for name in ('next', 'name', 'unicast', 'anycast',
            'multicast', 'dns_servers', 'dns_suffix', 'description', 'friendly_name')],
        ('physical_address', C.c_ubyte * 8), ('physical_address_length', C.c_uint32),
        ('flags', C.c_uint32), ('mtu', C.c_uint32), ('type', C.c_uint32),
        ('status', C.c_int32), ('ipv6_index', C.c_uint32),
        ('zones', C.c_uint32 * 16), ('prefix', C.c_void_p),
        ('transmit_speed', C.c_uint64), ('receive_speed', C.c_uint64),
        ('wins', C.c_void_p), ('gateway', C.c_void_p),
        ('ipv4_metric', C.c_uint32), ('ipv6_metric', C.c_uint32), ('luid', C.c_uint64)]


@dataclass(frozen=True)
class InterfaceObservation:
    interface_index: int
    interface_guid: str
    local_ipv4: str


def canonical_guid(value):
    parsed = uuid.UUID(value)
    if parsed.int == 0:
        raise ValueError('Concrete interface GUID required')
    return str(parsed)


def _parse(buffer, interface_index, identity, *, interface_guid=None):
    begin, end = C.addressof(buffer), C.addressof(buffer) + C.sizeof(buffer)
    def span(pointer, size):
        if type(pointer) is not int or pointer < begin or not 0 < size <= end - pointer:
            raise ContextError('Interface observation unavailable; values omitted')
        return pointer - begin
    def record(pointer, kind):
        offset = span(pointer, C.sizeof(kind))
        if offset % C.alignment(kind):
            raise ContextError('Interface observation unavailable; values omitted')
        value = kind.from_buffer(buffer, offset)
        span(pointer, value.length)
        if value.length < C.sizeof(kind):
            raise ContextError('Interface observation unavailable; values omitted')
        return value
    selected, seen, pointer, matched = [], set(), begin, 0
    while pointer:
        if pointer in seen or len(seen) >= MAX_NODES:
            raise ContextError('Interface observation unavailable; values omitted')
        seen.add(pointer)
        adapter = record(pointer, _Adapter)
        pointer = adapter.next
        if interface_guid is not None:
            guid, actual_index = identity(adapter.luid)
            # Windows may report a nil GUID for an unrelated loopback adapter.
            # It is never an approved candidate, but is valid UUID data to skip.
            if str(uuid.UUID(guid)) != interface_guid:
                continue
            if actual_index != adapter.index:
                raise ContextError('Interface identity changed; selection refused')
            matched += 1
            if matched > 1:
                raise ContextError('Interface identity ambiguous; selection refused')
            if adapter.type not in (6, 71):  # approved physical Ethernet/Wi-Fi only
                raise ContextError('Approved physical interface type changed')
        else:
            if adapter.index != interface_index:
                continue
            guid, actual_index = identity(adapter.luid)
        if adapter.status != 1:  # IfOperStatusUp
            if interface_guid is not None:
                continue
            raise ContextError('Explicit interface is not up')
        if actual_index != adapter.index:
            raise ContextError('Interface identity changed; renewal refused')
        addresses, address_seen, address_pointer = [], set(), adapter.unicast
        while address_pointer:
            if address_pointer in address_seen or len(address_seen) >= MAX_NODES:
                raise ContextError('Interface observation unavailable; values omitted')
            address_seen.add(address_pointer)
            address = record(address_pointer, _Unicast)
            address_pointer = address.next
            offset = span(address.address.pointer, address.address.length)
            raw = bytes(buffer[offset:offset + address.address.length])
            if len(raw) < 16 or int.from_bytes(raw[:2], sys.byteorder) != 2:
                raise ContextError('IPv4 interface observation unavailable')
            ip = ipaddress.IPv4Address(raw[4:8])
            if address.dad_state == 4 and address.preferred_lifetime and not (
                ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local
            ):
                addresses.append(str(ip))
        if not addresses and interface_guid is not None:
            continue
        if len(addresses) != 1:
            raise ContextError('Unique preferred IPv4 required; renewal refused')
        selected.append(InterfaceObservation(actual_index, canonical_guid(guid), addresses[0]))
    if len(selected) != 1:
        if interface_guid is not None and not selected:
            raise InterfaceUnavailable('Approved interface unavailable')
        raise ContextError('Explicit interface unavailable or ambiguous')
    return selected[0]


def observe_interface(interface_index):
    if type(interface_index) is not int or not 0 < interface_index <= 0xffffffff:
        raise ContextError('Explicit Windows interface required')
    return _observe(interface_index)


def observe_interface_by_guid(interface_guid):
    if type(interface_guid) is not str:
        raise ContextError('Explicit Windows interface GUID required')
    try:
        guid = canonical_guid(interface_guid)
    except ValueError:
        raise ContextError('Explicit Windows interface GUID required') from None
    return _observe(None, interface_guid=guid)


def _observe(interface_index, *, interface_guid=None):
    if os.name != 'nt':
        raise ContextError('Explicit Windows interface required')
    try:
        api = C.WinDLL('iphlpapi.dll', winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
        api.GetAdaptersAddresses.argtypes = [C.c_uint32, C.c_uint32, C.c_void_p, C.c_void_p, C.POINTER(C.c_uint32)]
        api.GetAdaptersAddresses.restype = C.c_uint32
        api.ConvertInterfaceLuidToGuid.argtypes = [C.POINTER(C.c_uint64), C.c_void_p]
        api.ConvertInterfaceLuidToGuid.restype = C.c_uint32
        api.ConvertInterfaceLuidToIndex.argtypes = [C.POINTER(C.c_uint64), C.POINTER(C.c_uint32)]
        api.ConvertInterfaceLuidToIndex.restype = C.c_uint32
        size = C.c_uint32(15 * 1024)
        for attempt in range(3):
            if not 0 < size.value <= MAX_BUFFER:
                raise ContextError('Interface observation buffer budget exceeded')
            buffer = C.create_string_buffer(size.value)
            result = api.GetAdaptersAddresses(2, 0x2e, None, buffer, C.byref(size))
            if result == 111:  # ERROR_BUFFER_OVERFLOW, finite fresh buffer retry
                continue
            if result != 0:
                raise ContextError('Interface observation unavailable; values omitted')
            def identity(value):
                luid, guid, index = C.c_uint64(value), (C.c_ubyte * 16)(), C.c_uint32()
                if (api.ConvertInterfaceLuidToGuid(C.byref(luid), guid) != 0
                        or api.ConvertInterfaceLuidToIndex(C.byref(luid), C.byref(index)) != 0):
                    raise ContextError('Interface identity unavailable; renewal refused')
                return str(uuid.UUID(bytes_le=bytes(guid))), index.value
            return _parse(buffer, interface_index, identity, interface_guid=interface_guid)
        raise ContextError('Interface observation changed repeatedly; renewal refused')
    except InterfaceUnavailable:
        raise  # Positive unavailability must survive the generic redaction boundary.
    except (OSError, ValueError, OverflowError):
        raise ContextError('Interface observation unavailable; values omitted') from None
