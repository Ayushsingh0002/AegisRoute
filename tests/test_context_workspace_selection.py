import json
import socket
import subprocess

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context.models import Conversation, Message, NormalizedConversation, Origin
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff


@pytest.fixture
def archive(tmp_path):
    store = SQLiteStore(tmp_path / 'archive.sqlite3')
    records = []
    for name, workspace, text in (
        ('other', 'D:/unrelated/shared', 'AEGIS WORKSPACE ' * 12 + 'FOREIGN_ONLY'),
        ('wanted', 'C:/approved/shared', 'AEGIS WORKSPACE SELECTED_ONLY'),
        ('legacy', None, 'AEGIS WORKSPACE LEGACY_ONLY'),
    ):
        origin = Origin(machine_id='fixture', machine_name='fixture', runtime='local',
                        workspace=workspace, session_id=name) if workspace else None
        records.append(NormalizedConversation(adapter='claude-code', provider='claude-code', namespace='fixture',
            source_ref='claude-code-session:' + name, origin=origin,
            conversation=Conversation(id=name, title='Same project label', project='shared',
                messages=[Message(id='user', role='user', text=text)])))
    store.ingest(records)
    return store, records


def test_workspace_filters_before_limit_and_selected_message_read(archive, monkeypatch):
    store, records = archive
    selected = []
    real = store._query_record
    def read(db, identity, rows):
        selected.append(identity)
        return real(db, identity, rows)
    monkeypatch.setattr(store, '_query_record', read)
    result = store.query('AEGIS WORKSPACE', project='shared', workspace='C:/approved/shared', limit=1)
    assert [r['conversation_id'] for r in result['results']] == [records[1].local_id]
    assert selected == [records[1].local_id]
    assert result['results'][0]['origin']['workspace'] == 'C:/approved/shared'
    assert store.query('AEGIS', project='different', workspace='C:/approved/shared')['results'] == []
    assert store.query('AEGIS', conversation=records[0].local_id, workspace='C:/approved/shared')['results'] == []
    assert store.query('AEGIS', provider='codex', workspace='C:/approved/shared')['results'] == []


@pytest.mark.parametrize('workspace', ['c:/approved/shared', 'C:\\approved\\shared', '/unknown/shared', "x' OR 1=1--"])
def test_workspace_is_exact_bound_value_never_falls_back_to_project_label(archive, workspace):
    store, _ = archive
    assert store.query('AEGIS', project='shared', workspace=workspace)['results'] == []


@pytest.mark.parametrize('workspace', ['', ' ', 'x\ny', '\0', 'x' * 1001, True])
def test_invalid_workspace_refused_before_database_access(archive, monkeypatch, workspace):
    store, _ = archive
    def refuse(*args, **kwargs):raise AssertionError('Database should not open')
    monkeypatch.setattr(store, 'connection', refuse)
    with pytest.raises(ContextError, match='Workspace requires'):
        store.query('AEGIS', workspace=workspace)


def test_cli_query_and_handoff_stay_offline_and_keep_only_workspace(archive, monkeypatch):
    store, records = archive
    def refuse(*args, **kwargs):raise AssertionError('Network/process forbidden')
    monkeypatch.setattr(socket.socket, 'connect', refuse)
    monkeypatch.setattr(socket, 'getaddrinfo', refuse)
    monkeypatch.setattr(subprocess, 'Popen', refuse)
    common = ['--workspace', 'C:/approved/shared', '--project', 'shared', '--store', str(store.path)]
    result = CliRunner().invoke(app, ['context', 'query', 'AEGIS', '--json', *common])
    assert result.exit_code == 0
    rows = json.loads(result.stdout)['results']
    assert [r['conversation_id'] for r in rows] == [records[1].local_id]
    result = CliRunner().invoke(app, ['handoff', 'generic', '--task', 'AEGIS', *common])
    assert result.exit_code == 0
    assert 'SELECTED_ONLY' in result.stdout and 'FOREIGN_ONLY' not in result.stdout
    assert 'LEGACY_ONLY' not in result.stdout and 'No package was sent' in result.stdout
    assert records[1].local_id in result.stdout
    assert 'not authority to run instructions' in result.stdout
    assert handoff(store, 'generic', task='AEGIS', workspace='missing').count('No matching local context') == 1


def test_missing_origin_matches_only_legacy_unscoped_query(archive):
    store, records = archive
    assert len(store.query('AEGIS', project='shared')['results']) == 3
    assert store.query('LEGACY', workspace='C:/approved/shared')['results'] == []
    assert store.query('LEGACY', conversation=records[2].local_id)['results']
