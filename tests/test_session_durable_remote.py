"""A failed delivery receipt must not erase or masquerade as archive evidence."""
import json
import socket
from datetime import datetime, timezone

import pytest

from aegis import session
from aegis.context import remote
from aegis.context.store import SQLiteStore


@pytest.fixture
def archive(tmp_path, monkeypatch):
    monkeypatch.setenv('AEGIS_DATA_DIR', str(tmp_path))
    store = tmp_path/'context.sqlite3'
    settings = remote.settings_path('fixture')
    settings.parent.mkdir(parents=True, exist_ok=True)
    config = remote.RemoteConfig(host='fixture', remote_python='/usr/bin/python3',
        remote_store='/opt/context.sqlite3', store=str(store), interpreter=str(tmp_path/'python.exe'))
    settings.write_text(config.model_dump_json(), encoding='utf-8')
    def refused(*args, **kwargs):
        raise AssertionError('Status must not connect, resolve, spawn or restart')
    monkeypatch.setattr(socket, 'getaddrinfo', refused)
    monkeypatch.setattr(socket.socket, 'connect', refused)
    monkeypatch.setattr(session.subprocess, 'Popen', refused)
    return store, settings, config


def commit(db, config, *, text=1484, image=87):
    key = 'ssh-relay:'+config.host+':'+config.remote_store
    db.capture_commit(key, {'cursor': text, 'private': 'PRIVATE_DO_NOT_PRINT'}, None)
    db.capture_commit('images:'+key, {'cursor': image}, None)


def test_real_committed_cursors_survive_partial_error_receipt(archive, monkeypatch):
    store, settings, config = archive
    commit(SQLiteStore(store), config)
    before = store.read_bytes()
    monkeypatch.setattr(session, 'process_presence', lambda pid: 'running')
    monkeypatch.setattr(remote, 'status', lambda path: dict(state='retrying', pid=1,
        heartbeat=datetime.now(timezone.utc).isoformat(), error='PRIVATE_DO_NOT_PRINT',
        last_sync={'cursor': 1484, 'image_delivery': {'state': 'warning'}}))
    report = session.status(store=store, settings=store.parent/'absent-startup.json', remote_hosts=['fixture'])
    receiver = report['remote']['fixture']
    assert receiver['health'] == 'error' and report['exit_code'] == 2
    assert receiver['image_cursor'] is None
    assert receiver['archive_cursor_observation'] == dict(state='observed',
        evidence='local_archive_capture_state', text_cursor=1484, image_cursor=87,
        current_delivery='not_evaluated')
    assert 'PRIVATE_DO_NOT_PRINT' not in json.dumps(report)
    assert store.read_bytes() == before


def test_missing_archive_checkpoints_are_not_invented_or_created(archive):
    store, settings, _ = archive
    result = session.remote_archive_cursors(settings, store)
    assert result['state'] == 'not_checked' and result['text_cursor'] is None
    assert not store.exists()


def test_different_archive_is_not_read_as_selected_store_evidence(archive, monkeypatch):
    store, settings, config = archive
    config.store = str(store.parent/'different.sqlite3')
    settings.write_text(config.model_dump_json(), encoding='utf-8')
    monkeypatch.setattr(SQLiteStore, 'capture_states', lambda *args: pytest.fail('Foreign archive read'))
    assert session.remote_archive_cursors(settings, store) == dict(
        state='not_checked', reason='different_archive_scope')


@pytest.mark.parametrize('cursor', [True, -1, 'PRIVATE_DO_NOT_PRINT'])
def test_invalid_checkpoint_is_unknown_without_exposing_values(archive, cursor):
    store, settings, config = archive
    commit(SQLiteStore(store), config, image=cursor)
    result = session.read_component(lambda: session.remote_archive_cursors(settings, store))
    assert result['state'] == 'unknown'
    assert 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result)


def test_committed_zero_is_a_real_cursor(archive):
    store, settings, config = archive
    commit(SQLiteStore(store), config, text=0, image=0)
    result = session.remote_archive_cursors(settings, store)
    assert result['state'] == 'observed' and result['text_cursor'] == result['image_cursor'] == 0
