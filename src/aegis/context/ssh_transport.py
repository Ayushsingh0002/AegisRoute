"""Explicit Windows IPv4 socket transport for an approved SSH alias.

This is an opaque ProxyCommand: SSH retains authentication and host-key checks.
It has no DNS, credentials, route changes, or fallback to the system interface.
"""
import argparse
import ipaddress
import math
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

from pydantic import Field, field_validator, model_validator

from aegis.config.models import StrictModel
from aegis.context.safety import ContextError


class InterfaceTransport(StrictModel):
    interface_index: int = Field(strict=True, ge=1, le=0xFFFFFFFF)
    local_ipv4: str
    target_ipv4: str
    target_port: int = Field(default=22, strict=True, ge=1, le=65535)
    interface_guid: str | None = None
    renew_local_ipv4: bool = Field(default=False, strict=True)
    approved_interface_guids: list[str] = Field(default_factory=list, max_length=8)

    @field_validator('approved_interface_guids', mode='before')
    @classmethod
    def approved_guids(cls, value):
        from aegis.context.windows_interface import canonical_guid
        if type(value) is not list or any(type(item) is not str for item in value):
            raise ValueError('Explicit approved interface GUID list required')
        normalized = [canonical_guid(item) for item in value]
        if len(set(normalized)) != len(normalized):
            raise ValueError('Distinct approved interface identities required')
        return normalized

    @field_validator("interface_guid")
    @classmethod
    def pinned_guid(cls, value):
        if value is None:
            return None
        from aegis.context.windows_interface import canonical_guid
        return canonical_guid(value)

    @model_validator(mode="after")
    def renewal_requires_identity(self):
        if self.renew_local_ipv4 and self.interface_guid is None:
            raise ValueError("IPv4 renewal requires an explicit interface GUID")
        if self.approved_interface_guids and (not self.renew_local_ipv4 or self.interface_guid not in self.approved_interface_guids):
            raise ValueError('Approved-set selection requires pinned identity and IPv4 renewal')
        return self

    @field_validator("local_ipv4", "target_ipv4")
    @classmethod
    def literal_ipv4(cls, value):
        address = ipaddress.IPv4Address(value)
        if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_reserved:
            raise ValueError("Concrete unicast IPv4 address required")
        return str(address)


def verify_ssh_target(alias, config):
    """Read effective SSH target locally; never silently connect a stale IP."""
    if os.name != "nt":
        raise ContextError("Explicit SSH interface transport requires Windows")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", alias):
        raise ContextError("Concrete existing SSH alias required")
    try:
        result = subprocess.run(["ssh", "-G", "-o", "CanonicalizeHostname=no", alias], capture_output=True, timeout=5,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode or len(result.stdout) > 1024 * 1024:
            raise ContextError("SSH target configuration unavailable; details omitted")
        fields = {}
        for line in result.stdout.decode("utf-8").splitlines():
            key, _, value = line.partition(" ")
            if key in {"hostname", "port", "proxyjump", "proxycommand"}:
                fields[key] = value.strip()
        if fields.get("hostname") != config.target_ipv4 or fields.get("port") != str(config.target_port):
            raise ContextError("SSH alias target changed; explicit interface transport refused")
        if any(fields.get(key, "none") != "none" for key in ("proxyjump", "proxycommand")):
            raise ContextError("SSH alias already owns another transport; refusing override")
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise ContextError("SSH target configuration unavailable; details omitted") from None


def _deadline_remaining(deadline):
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise ContextError('Finite explicit SSH operation deadline required')
    remaining = deadline - time.monotonic()
    if not 0 < remaining <= 120:
        raise ContextError('SSH operation deadline expired or exceeds 120 seconds')
    return remaining


def proxy_command(config, *, deadline=None):
    # Use the currently executing installation, not a mutable helper script or
    # shell interpolation. On Windows pythonw has no usable pipe stdio.
    executable = sys.executable
    if os.name == "nt" and os.path.basename(executable).lower() == "pythonw.exe":
        executable = os.path.join(os.path.dirname(executable), "python.exe")
    arguments = [executable, "-m", "aegis.context.ssh_transport", "--interface-index",
                 str(config.interface_index), "--local-ipv4", config.local_ipv4,
                 "--target-ipv4", config.target_ipv4, "--target-port", str(config.target_port)]
    if config.interface_guid is not None:
        arguments.extend(["--interface-guid", config.interface_guid])
    if config.renew_local_ipv4:
        arguments.append("--renew-local-ipv4")
    for guid in config.approved_interface_guids:
        arguments.extend(['--approved-interface-guid', guid])
    if deadline is not None:
        _deadline_remaining(deadline)
        arguments.extend(['--deadline-monotonic', repr(deadline)])
    # OpenSSH expands percent tokens in ProxyCommand before launching it.
    return subprocess.list2cmdline(arguments).replace("%", "%%")


def connect_interface(config, *, deadline=None):
    if os.name != "nt":
        raise ContextError("Explicit SSH interface transport requires Windows")
    if deadline is not None:
        _deadline_remaining(deadline)
    config = select_approved_transport(config)
    observation = _observe_pinned(config) if config.interface_guid is not None else None
    local_ipv4 = observation.local_ipv4 if config.renew_local_ipv4 else config.local_ipv4
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        connection.settimeout(5 if deadline is None else min(5, _deadline_remaining(deadline)))
        # IP_UNICAST_IF: set DWORD in network order, get DWORD in host order.
        connection.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", config.interface_index))
        if connection.getsockopt(socket.IPPROTO_IP, 31) != config.interface_index:
            raise ContextError("SSH socket interface could not be confirmed")
        connection.bind((local_ipv4, 0))
        if observation is not None and _observe_pinned(config) != observation:
            raise ContextError("SSH interface changed before connect; no fallback")
        if deadline is not None:
            connection.settimeout(min(5, _deadline_remaining(deadline)))
        connection.connect((config.target_ipv4, config.target_port))
        if connection.getsockname()[0] != local_ipv4:
            raise ContextError("SSH socket local address changed")
        if observation is not None and _observe_pinned(config) != observation:
            raise ContextError("SSH interface changed during connect; no fallback")
        if deadline is not None:
            _deadline_remaining(deadline)
        connection.settimeout(0.25)
        return connection
    except BaseException:
        connection.close()
        raise


def select_approved_transport(config):
    """One selection per attempt. UNKNOWN refuses; only positive unavailability skips."""
    if not config.approved_interface_guids:
        return config
    from aegis.context.windows_interface import observe_interface_by_guid, InterfaceObservation, InterfaceUnavailable
    for guid in config.approved_interface_guids:
        try:
            observed = observe_interface_by_guid(guid)
        except InterfaceUnavailable:
            continue
        if (type(observed) is not InterfaceObservation or observed.interface_guid != guid
                or type(observed.interface_index) is not int or not 0 < observed.interface_index <= 0xffffffff):
            raise ContextError('Approved interface observation unknown; no fallback')
        return InterfaceTransport.model_validate(config.model_dump() | dict(
            interface_index=observed.interface_index, interface_guid=guid,
            local_ipv4=observed.local_ipv4, approved_interface_guids=[]))
    raise ContextError('No approved Ethernet/Wi-Fi interface available; no system fallback')


def _observe_pinned(config):
    from aegis.context.windows_interface import InterfaceObservation, observe_interface
    observation = observe_interface(config.interface_index)
    if (type(observation) is not InterfaceObservation
            or observation.interface_index != config.interface_index
            or observation.interface_guid != config.interface_guid
            or not config.renew_local_ipv4 and observation.local_ipv4 != config.local_ipv4):
        raise ContextError("Pinned SSH interface/address mismatch; no fallback")
    return observation


def bridge(connection, incoming, outgoing, *, lifetime=35, deadline=None):
    """Binary stdio pump with bounded lifetime even after its SSH parent dies."""
    ended = threading.Event()
    if type(lifetime) not in (int, float) or not math.isfinite(lifetime) or not 0 < lifetime <= 120:
        connection.close()
        raise ContextError('Finite SSH bridge lifetime within 120 seconds required')
    if deadline is not None:
        try:
            _deadline_remaining(deadline)
        except ContextError:
            connection.close()
            raise
    deadline = min(time.monotonic() + lifetime, deadline) if deadline is not None else time.monotonic() + lifetime

    def upload():
        try:
            while not ended.is_set():
                chunk = incoming.read(65536)
                if not chunk:
                    # Do not discard a response still arriving after stdin EOF.
                    connection.shutdown(socket.SHUT_WR)
                    return
                view = memoryview(chunk)
                while view and not ended.is_set():
                    try:
                        sent = connection.send(view)
                    except socket.timeout:
                        continue
                    if not sent:
                        raise OSError("Closed socket")
                    view = view[sent:]
        except (OSError, ValueError):
            ended.set()

    worker = threading.Thread(target=upload, daemon=True)
    worker.start()
    try:
        while not ended.is_set() and time.monotonic() < deadline:
            connection.settimeout(min(.25, max(.001, deadline-time.monotonic())))
            try:
                chunk = connection.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                return
            outgoing.write(chunk)
            outgoing.flush()
    finally:
        ended.set()
        connection.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface-index", type=int, required=True)
    parser.add_argument("--local-ipv4", required=True)
    parser.add_argument("--target-ipv4", required=True)
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--interface-guid", default=None)
    parser.add_argument("--renew-local-ipv4", action="store_true")
    parser.add_argument('--approved-interface-guid', dest='approved_interface_guids', action='append', default=[])
    parser.add_argument('--deadline-monotonic', type=float, default=None)
    args = parser.parse_args()
    try:
        values = vars(args).copy()
        deadline = values.pop('deadline_monotonic')
        if deadline is not None:
            _deadline_remaining(deadline)
        config = InterfaceTransport.model_validate(values)
        connection = connect_interface(config) if deadline is None else connect_interface(config, deadline=deadline)
        if os.name == "nt":
            import msvcrt
            msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
            msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
        # FileIO.read returns available pipe bytes; buffered .read(n) can wait
        # for n bytes and deadlock SSH's small initial banner.
        incoming = os.fdopen(os.dup(sys.stdin.fileno()), "rb", buffering=0)
        with incoming:
            if deadline is None:
                bridge(connection, incoming, sys.stdout.buffer)
            else:
                bridge(connection, incoming, sys.stdout.buffer, lifetime=120, deadline=deadline)
    except (OSError, ValueError, ContextError):
        print("Explicit SSH interface transport unavailable; no fallback", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
