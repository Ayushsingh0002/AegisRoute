from contextlib import contextmanager
import os
from pathlib import Path

import pytest

from aegis.context.safety import ContextError
from aegis.context.store import data_directory, default_store
from aegis.context.windows_registry import native_operation, validate_request, RUN_KEY


class Registry:
    HKEY_CURRENT_USER = 1
    KEY_QUERY_VALUE = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1

    def __init__(self):
        self.values = {}
        self.mutations = []

    @contextmanager
    def OpenKey(self, hive, key, zero, access):
        yield key

    CreateKeyEx = OpenKey

    def QueryValueEx(self, key, name):
        if (key, name) not in self.values:
            raise FileNotFoundError()
        return self.values[key, name]

    def SetValueEx(self, key, name, zero, kind, value):
        self.mutations.append((key, name))
        self.values[key, name] = (value, kind)

    def DeleteValue(self, key, name):
        self.mutations.append((key, name))
        del self.values[key, name]


def packet(operation="read", **kwargs):
    return {"operation": operation, "key": RUN_KEY, "name": "AegisRouteContext", "value": None, "expected": None, **kwargs}


@pytest.mark.parametrize("changes", [
    {"key": r"Software\Policies\Google\Chrome"},
    {"name": "AnotherApplication"},
    {"operation": "delete_key"},
    {"key": r"Software\Google\Chrome\NativeMessagingHosts\another.host", "name": ""},
    {"unknown": "private-value"},
])
def test_registry_helper_cannot_change_browser_policies_or_other_applications(changes):
    registry = Registry()
    with pytest.raises(ContextError) as error:
        native_operation(packet(**changes), registry)
    assert "private-value" not in str(error.value)
    assert not registry.mutations


def test_changed_owned_value_refuses_write_and_remove_and_preserves_other_values():
    registry = Registry()
    registry.values[RUN_KEY, "AegisRouteContext"] = ("foreign", 1)
    registry.values[RUN_KEY, "other"] = ("untouched", 1)
    for operation in ["write", "remove"]:
        with pytest.raises(ContextError, match="changed"):
            native_operation(packet(operation, value="new", expected=["old-owned", 1]), registry)
    assert not registry.mutations
    assert len(registry.values) == 2


def test_owned_read_write_remove_with_expected_value():
    registry = Registry()
    assert native_operation(packet(), registry)["current"] is None
    assert not registry.mutations
    native_operation(packet("write", value="owned-command"), registry)
    assert native_operation(packet(), registry)["current"] == ["owned-command", 1]
    native_operation(packet("remove", expected=["owned-command", 1]), registry)
    assert not registry.values


def test_runtime_override_is_absolute_and_default_is_outside_localappdata(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    assert default_store() == tmp_path / "context" / "context.sqlite3"
    monkeypatch.setenv("AEGIS_DATA_DIR", "relative")
    with pytest.raises(ContextError, match="absolute"):
        data_directory()
    monkeypatch.delenv("AEGIS_DATA_DIR")
    if os.name == "nt":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "invisible-msix-view"))
        assert data_directory() == Path.home() / ".aegisroute"


@pytest.mark.skipif(os.name != "nt", reason="Windows legacy data path")
def test_old_archive_never_silently_becomes_an_empty_new_store(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_DATA_DIR", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user-home")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "legacy"))
    old = tmp_path / "legacy" / "AegisRoute" / "context" / "context.sqlite3"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"existing archive fixture")
    with pytest.raises(ContextError, match="No empty replacement"):
        default_store()
    assert old.read_bytes() == b"existing archive fixture"
    assert not (tmp_path / "user-home").exists()
