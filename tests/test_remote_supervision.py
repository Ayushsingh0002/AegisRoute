"""Remote acquisition restart without SSH, provider login or live user state."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis import session
from aegis.context import remote, startup, watch
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff
from test_remote_context import config, delta
from test_capture_startup import Registry


def setup(tmp_path):
    settings = config(tmp_path)
    path = tmp_path / 'receiver.json'
    path.write_text(settings.model_dump_json())
    source = tmp_path / 'sessions'
    source.mkdir()
    supervisor = startup.StartupConfig(interpreter=sys.executable, store=settings.store,
        sources=[startup.Source(provider='codex', roots=[str(source)], interval=.1)],
        remote_settings=[str(path)])
    return path, settings, supervisor


def wait(predicate, seconds=12):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.05)
    assert predicate()


def test_remote_scope_checked_before_preview_writes_or_network(tmp_path, monkeypatch):
    path, settings, supervisor = setup(tmp_path)
    forbidden = lambda *a, **k: pytest.fail('preview started network/lifecycle')
    monkeypatch.setattr(remote, 'start_receiver', forbidden)
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    with pytest.raises(ValueError):
        startup.StartupConfig.model_validate(supervisor.model_dump() | {'remote_settings':[str(path),str(path)]})
    assert startup.remote_sources(supervisor)['fixture'][1] == settings
    preview = startup.enable(tmp_path/'startup.json', supervisor, registry=Registry(), start=False)
    assert preview['remote_receivers'] == ['fixture'] and preview['network_requests'] == 0
    assert preview['receiver_network'] == 'existing SSH settings after supervisor starts'
    assert not (tmp_path/'startup.json').exists()
    settings.store = str(tmp_path / 'wrong-store.sqlite3')
    path.write_text(settings.model_dump_json())
    with pytest.raises(ContextError, match='scope'):
        startup.enable(tmp_path/'startup.json', supervisor, apply=True)
    assert not (tmp_path/'startup.json').exists()
    assert not list(tmp_path.glob('*.registration.json'))


def test_live_original_child_not_restarted_on_receipt_gap_or_free_lock(tmp_path, monkeypatch):
    path, settings, supervisor = setup(tmp_path)
    manager = startup.RemoteChildren(startup.remote_sources(supervisor))
    class Original:
        def poll(self): return None
    manager.owned['fixture'] = ('held-child', Original())
    monkeypatch.setattr(remote, 'status', lambda p: {'state':'not_started'})
    monkeypatch.setattr(remote, 'start_receiver', lambda *a, **k: pytest.fail('original child still alive'))
    row = manager.tick()['fixture']
    assert row['state'] == 'unknown' and row['owned']
    assert row['process_observation'] == 'original_child_alive'
    settings.interval = 3
    path.write_text(settings.model_dump_json())
    assert manager.tick()['fixture']['state'] == 'configuration_mismatch'


def test_startup_timeout_retains_original_and_preserves_backoff(tmp_path, monkeypatch):
    path, _, supervisor = setup(tmp_path)
    manager = startup.RemoteChildren(startup.remote_sources(supervisor))
    calls = []
    class Original:
        exit_code = None
        def poll(self): return self.exit_code
    process = Original()
    def start(p, *, on_spawn):
        calls.append(1)
        on_spawn('own', process)
        raise ContextError('startup observation expired')
    monkeypatch.setattr(remote, 'start_receiver', start)
    failed = manager.tick()['fixture']
    assert failed['state'] == 'error' and failed['owned'] and failed['instance'] == 'own'
    assert manager.tick()['fixture']['process_observation'] == 'original_child_alive'
    assert len(calls) == 1
    process.exit_code = 2
    assert manager.tick()['fixture']['state'] == 'retry_wait'
    assert len(calls) == 1


def test_manual_receiver_is_observed_without_stop_or_adoption(tmp_path, monkeypatch):
    path, _, supervisor = setup(tmp_path)
    manager = startup.RemoteChildren(startup.remote_sources(supervisor))
    monkeypatch.setattr(remote, 'status', lambda p: {'state':'running','instance':'manual'})
    monkeypatch.setattr(remote, 'stop_receiver', lambda *a, **k: pytest.fail('foreign receiver stop'))
    with watch.capture_lock(remote.paths(path)['lock']):
        row = manager.tick()['fixture']
    assert not row['owned'] and row['process_observation'] == 'external_lock_owner'
    assert manager.stop_owned()['fixture'] == row


def test_stop_refuses_replacement_instance(tmp_path, monkeypatch):
    path, _, _ = setup(tmp_path)
    monkeypatch.setattr(remote, 'status', lambda p: {'state':'running','instance':'replacement'})
    assert remote.stop_receiver(path, expected_instance='original')['state'] == 'instance_changed'
    assert not remote.paths(path)['stop'].exists()


def test_damaged_remote_settings_cannot_prevent_supervisor_stop(tmp_path, monkeypatch):
    path, _, supervisor = setup(tmp_path)
    config_path = tmp_path/'startup.json'
    config_path.write_text(supervisor.model_dump_json())
    path.write_text('{invalid remote settings')
    monkeypatch.setattr(startup, 'request_stop', lambda p: {'state':'stop_requested','instance':'held-supervisor'})
    result = session.lifecycle(config_path, operation='stop', apply=True)
    assert result['supervisor']['instance'] == 'held-supervisor'
    assert result['remote_scope_known'] is False and result['applied']
    with pytest.raises(ContextError):
        session.lifecycle(config_path, operation='start')


def test_actual_receiver_crash_catchup_offline_query_handoff(tmp_path, monkeypatch):
    path, settings, supervisor = setup(tmp_path)
    settings.interval = 1
    path.write_text(settings.model_dump_json())
    sender_path = tmp_path / 'sender.sqlite3'
    sender = SQLiteStore(sender_path, journal=True)
    sender.capture_commit('native-file', {'offset':100}, delta('Preserved remote conversation checkpoint'))
    config_path = tmp_path / 'startup.json'
    config_path.write_text(supervisor.model_dump_json())
    spawned = []
    original_spawn = watch.spawn_local
    # This child uses the real receiver/SQLite acknowledgement loop. Only its
    # acquisition transport is replaced with this test's local durable journal.
    child_code = '''
import socket,sys
from pathlib import Path
from aegis.context import remote
from aegis.context.store import SQLiteStore
def refused(*a, **k): raise AssertionError("No fixture network or DNS")
socket.getaddrinfo=refused
socket.socket.connect=refused
socket.socket.connect_ex=refused
socket.create_connection=refused
sender=SQLiteStore(Path(sys.argv[1]))
original=remote.sync_once
remote.sync_once=lambda cfg: original(cfg,transport=lambda cfg,after:sender.relay_page(after))
remote.run_receiver(Path(sys.argv[2]),instance=sys.argv[3])
'''
    def spawn(command):
        process = original_spawn([sys.executable, '-c', child_code, str(sender_path),
                                  str(path), command[-1]])
        spawned.append(process)
        return process
    monkeypatch.setattr(remote, 'spawn_local', spawn)
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: pytest.fail('parent DNS'))
    monkeypatch.setattr(socket.socket, 'connect', lambda *a, **k: pytest.fail('parent network'))
    errors = []
    def run():
        try:
            startup.run_supervisor(config_path, interval=.05)
        except Exception as error:
            errors.append(error)
    worker = threading.Thread(target=run)
    worker.start()
    local = SQLiteStore(Path(settings.store))
    key = 'ssh-relay:fixture:' + settings.remote_store
    try:
        wait(lambda: local.capture_states().get(key, {}).get('cursor') == 1)
        first = remote.status(path)['instance']
        initial_feed = local.capture_states()[key]['feed_id']
        # Exact original process object, only the newly spawned fixture receiver.
        spawned[0].terminate()
        spawned[0].wait(timeout=5)
        sender.capture_commit('native-file', {'offset':200}, delta('Recovered remote continuity checkpoint','m2'))
        wait(lambda: local.capture_states().get(key, {}).get('cursor') == 2)
        wait(lambda: startup.supervisor_status(config_path)['remote_children']['fixture']['restart_attempts'] >= 2)
        assert remote.status(path)['instance'] != first
        assert local.capture_states()[key]['feed_id'] == initial_feed
        assert local.status()['messages'] == 2
        assert local.query('Recovered')['results'][0]['origin']['runtime'] == 'ssh'
        assert 'agent-host' in handoff(local, 'claude', task='continuity checkpoint')
        assert len(spawned) == 2
        assert startup.supervisor_status(config_path)['remote_children']['fixture']['owned']
    finally:
        startup.request_stop(config_path)
        worker.join(timeout=8)
        for process in spawned:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
    assert not worker.is_alive() and not errors
    assert remote.status(path)['state'] == 'stopped'
    retired=startup.supervisor_status(config_path)['shutdown']
    assert retired['state']=='complete' and retired['scope']=='original_owned_processes_only'
    assert set(retired['children'])=={'local:codex','remote:fixture'}
    assert all(v['process_state']=='exited' and type(v['exit_code']) is int for v in retired['children'].values())


def test_cli_remote_option_is_preview_only(tmp_path, monkeypatch):
    path, settings, _ = setup(tmp_path)
    captures = []
    monkeypatch.setattr(startup, 'enable', lambda p, cfg, **kw: captures.append((cfg,kw)) or {'applied':kw['apply']})
    result = CliRunner().invoke(app, ['context','capture','autostart','enable',
        '--remote-settings',str(path),'--store',settings.store,'--settings',str(tmp_path/'startup.json'),'--json'])
    assert result.exit_code == 0 and json.loads(result.output)['applied'] is False
    assert captures[0][0].remote_settings == [str(path)]
    assert not captures[0][1]['apply'] and not (tmp_path/'startup.json').exists()


def test_existing_settings_merge_preserves_roots_backup_and_never_stops_running_workers(tmp_path, monkeypatch):
    path, _, supervisor = setup(tmp_path)
    supervisor.remote_settings = []
    supervisor.backup = startup.BackupSettings(enabled=True, directory=str(tmp_path/'backups'), keep=11)
    settings_path = tmp_path/'startup.json'
    settings_path.write_text(supervisor.model_dump_json())
    before = settings_path.read_bytes()
    monkeypatch.setattr(remote, 'settings_path', lambda host: path)
    monkeypatch.setattr(startup, 'supervisor_status', lambda p: {'state':'running'})
    monkeypatch.setattr(startup, 'enable', lambda *a,**k: pytest.fail('preview apply/registry'))
    monkeypatch.setattr(remote, 'stop_receiver', lambda *a,**k: pytest.fail('preview stop'))
    result = CliRunner().invoke(app,['session','remote-watch','fixture','--settings',str(settings_path),'--json'])
    assert result.exit_code == 0
    preview = json.loads(result.output)
    assert preview['requires_supervisor_stop'] and not preview['applied']
    assert preview['configuration']['sources'] == supervisor.model_dump()['sources']
    assert preview['configuration']['backup'] == supervisor.model_dump()['backup']
    assert preview['configuration']['remote_settings'] == [str(path)]
    assert '--settings' in preview['rollback'] and str(settings_path) in preview['rollback']
    assert settings_path.read_bytes() == before
    supervisor.remote_settings = [str(path)]
    settings_path.write_text(supervisor.model_dump_json())
    assert not session.remote_watch('fixture',settings_path)['changed']
    assert session.remote_watch('fixture',settings_path,remove=True)['configuration']['remote_settings'] == []
