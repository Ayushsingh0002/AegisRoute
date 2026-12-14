"""Own HKCU values through an uncontained Windows helper.

MSIX may virtualize registry writes independently of token virtualization and
GetCurrentPackageFullName. Win32_Process.Create launches outside that parent
chain. No elevation, browser control, policies or third-party values involved.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

from aegis.context.safety import ContextError, checked_path
from aegis.context.watch import atomic_json
from aegis.context.registry_ipc import RegistryConflict

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def validate_request(data):
    if not isinstance(data, dict) or set(data) != {"operation", "key", "name", "value", "expected"}:
        raise ContextError("Invalid owned registry request")
    key, name = data["key"], data["name"]
    if not isinstance(key, str) or not isinstance(name, str) or not isinstance(data["operation"], str):
        raise ContextError("Invalid owned registry request types")
    startup = key == RUN_KEY and isinstance(name, str) and (name == "AegisRouteContext" or re.fullmatch(r"AegisRouteRemote_[A-Za-z0-9][A-Za-z0-9._-]{0,99}", name))
    if not startup:
        raise ContextError("Registry request is outside AegisRoute ownership")
    if data["operation"] not in {"read", "write", "remove"}:
        raise ContextError("Invalid owned registry operation")
    if data["operation"] == "write" and (not isinstance(data["value"], str) or not data["value"] or len(data["value"]) > 32768):
        raise ContextError("Invalid owned registry value")
    expected = data["expected"]
    if expected is not None and (not isinstance(expected, list) or len(expected) != 2 or not isinstance(expected[0], str) or type(expected[1]) is not int):
        raise ContextError("Invalid expected registry value")
    return data


def native_operation(data, reg=None):
    data = validate_request(data)
    if reg is None:
        import winreg as reg
    key, name, operation = data["key"], data["name"], data["operation"]
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, key, 0, reg.KEY_QUERY_VALUE) as handle:
            value, kind = reg.QueryValueEx(handle, name)
            current = [value if isinstance(value, str) else "<non-string value>", kind]
    except FileNotFoundError:
        current = None
    if operation == "read":
        return {"ok": True, "current": current}
    if current != data["expected"]:
        raise RegistryConflict("Owned registry value changed; mutation refused")
    if operation == "write":
        with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, key, 0, reg.KEY_SET_VALUE) as handle:
            reg.SetValueEx(handle, name, 0, reg.REG_SZ, data["value"])
    elif current is not None:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, key, 0, reg.KEY_SET_VALUE) as handle:
            reg.DeleteValue(handle, name)
    return {"ok": True}


def ipc_directory():
    return checked_path(Path.home() / ".aegisroute" / "registry-requests")


def request(data):
    validate_request(data)
    if os.name != "nt":
        raise ContextError("Owned registry integration requires Windows")
    from . import registry_ipc
    from .capture_change import registry_request_options
    try:
        return registry_ipc.call(ipc_directory() / 'v2', data, _launch_ticket, **registry_request_options(data))
    except ContextError:
        raise
    except (OSError,ValueError):
        raise ContextError('Owned registry operation unconfirmed; inspect retained operations before retry') from None


def _launch_ticket(directory):
    # Reuse the existing original-helper tracking / bounded CIM launcher.
    # A delayed helper cannot mutate before the caller's A decision.
    from .windows_launch import create_process
    return create_process([str(Path(sys.executable).with_name('python.exe')),'-B','-m',
                           'aegis.context.windows_registry','--ticket',str(directory)],directory)


class OwnedRegistry:
    def __init__(self):
        self.observed = {}

    def read(self, key, name=""):
        result = request({"operation": "read", "key": key, "name": name, "value": None, "expected": None})
        self.observed[key, name] = result["current"]
        return tuple(result["current"]) if result["current"] is not None else None

    def mutate(self, operation, key, name, value=None):
        if (key, name) not in self.observed:
            raise ContextError("Read owned registry value before mutation")
        request({"operation": operation, "key": key, "name": name, "value": value, "expected": self.observed[key, name]})
        self.observed[key, name] = [value, 1] if operation == "write" else None

    def write(self, key, value, name=""):
        self.mutate("write", key, name, value)

    def remove(self, key, name=""):
        self.mutate("remove", key, name)


def main():
    parser = argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--request',type=Path)
    group.add_argument('--ticket',type=Path)
    group.add_argument('--reconcile')
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    from . import registry_ipc
    if args.reconcile is not None:
        try:
            op=registry_ipc.identifier(args.reconcile)
            result=registry_ipc.reconcile(ipc_directory()/'v2'/op,apply=args.apply)
            print(json.dumps(result));return 0
        except (ContextError,OSError,ValueError):return 2
    if args.ticket is not None:
        path=checked_path(args.ticket)
        if path.parent!=checked_path(ipc_directory()/'v2'):return 2
        try:
            result=registry_ipc.execute(path,native_operation)
            return 0 if result.get('phase')=='complete' else 2
        except (ContextError,OSError,ValueError):return 2
    path = checked_path(args.request)
    if path.parent != ipc_directory() or not re.fullmatch(r"[0-9a-f-]{36}\.json", path.name):
        return 2
    try:
        if path.stat().st_size > 131072:
            raise ContextError("Request size exceeded")
        data = registry_ipc.read(path)
        validate_request(data)
        if data['operation']!='read':raise ContextError('Legacy unfenced mutation refused')
        result = native_operation(data)
    except (OSError, ValueError, TypeError):
        result = {"ok": False}  # No values, exception text or credentials in replies.
    atomic_json(path.with_suffix(".reply.json"), result)
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
