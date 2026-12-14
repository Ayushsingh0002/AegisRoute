import json
import socket
from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

from aegis import session
from aegis.cli import app
from aegis.context import startup, watch, remote
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore


@pytest.fixture
def observed(tmp_path, monkeypatch):
    monkeypatch.setenv('AEGIS_DATA_DIR', str(tmp_path))
    settings = tmp_path/'startup.json'
    store = tmp_path/'memory.sqlite3'
    config = startup.StartupConfig(interpreter=str(tmp_path/'python.exe'), store=str(store),
                                  sources=[startup.Source(provider='codex', roots=[str(tmp_path/'sessions')])])
    settings.write_text(config.model_dump_json())
    heartbeat = datetime.now(timezone.utc).isoformat()
    worker = dict(state='running', pid=12, heartbeat=heartbeat, cycles=1, sync_state='completed',
                  last_sync=dict(discovered=1,errors=0,invalid_records=0,oversize_records=0,pending_files=0),
                  configuration=watch.adapter_configuration(config.sources[0].adapter(), 2))
    supervisor = dict(state='running', pid=13, heartbeat=heartbeat, backup={'state': 'not_configured'})
    monkeypatch.setattr(session, 'process_presence', lambda pid: 'running' if pid in (12,13,14) else 'unknown')
    monkeypatch.setattr(watch, 'capture_status', lambda p, provider: dict(worker) if provider == 'codex' else {'state':'not_started'})
    monkeypatch.setattr(startup, 'supervisor_status', lambda p: dict(supervisor))
    monkeypatch.setattr(startup, 'registration_observation', lambda p: {'installed': True,'conflict': False,
        'evidence':'current_process_registry_view_and_local_receipt'})
    def no_network(*args, **kwargs):
        raise AssertionError('status/lifecycle preview must not connect or resolve')
    monkeypatch.setattr(socket, 'socket', no_network)
    monkeypatch.setattr(socket, 'getaddrinfo', no_network)
    monkeypatch.setattr(startup, 'spawn_local', no_network)
    monkeypatch.setattr(watch, 'capture_lock', no_network)
    from aegis.context import windows_registry
    monkeypatch.setattr(windows_registry, 'request', no_network)
    return settings, store, config, worker, supervisor


def test_missing_archive_status_never_creates_data_or_claims_health(observed):
    settings, store, *_ = observed
    before = sorted(p.name for p in settings.parent.iterdir())
    result = session.status(store=store, settings=settings)
    assert result['health'] == 'unknown' and result['exit_code'] == 1
    assert result['archive']['exists'] is False and result['network_requests'] == 0
    assert not store.exists() and sorted(p.name for p in settings.parent.iterdir()) == before
    assert result['network_admission'] == 'not_evaluated'


def test_existing_archive_status_read_only_and_separates_identity_and_restore(observed):
    settings, store, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    before = store.read_bytes()
    result = session.status(store=store, settings=settings)
    assert result['health'] == 'ok' and result['exit_code'] == 0
    assert result['workers']['codex']['identity_evidence'] == 'pid_presence_only'
    assert result['workers']['codex']['scope_matches'] is True
    assert result['supervisor']['logon_registered'] is None
    assert result['supervisor']['logon_registration_in_process_view'] is True
    assert result['backup']['integrity'] == result['backup']['restore'] == 'not_checked'
    assert result['archive']['encrypted'] is False and store.read_bytes() == before


@pytest.mark.parametrize('change', ['future','old','dead','mismatch','error'])
def test_unconfirmed_or_failed_worker_is_not_hidden_by_running_supervisor(observed, monkeypatch, change):
    settings, store, _, worker, _ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    if change == 'future':
        worker['heartbeat'] = (datetime.now(timezone.utc)+timedelta(hours=2)).isoformat()
    elif change == 'old':
        worker['heartbeat'] = (datetime.now(timezone.utc)-timedelta(hours=2)).isoformat()
    elif change == 'dead':
        monkeypatch.setattr(session, 'process_presence', lambda pid: 'not_running' if pid == 12 else 'running')
    elif change == 'mismatch':
        worker['configuration'] = {'namespace':'other'}
    else:
        worker['last_error'] = 'Bearer PRIVATE_DO_NOT_PRINT'
    result = session.status(store=store, settings=settings)
    assert result['health'] == ('error' if change == 'error' else 'unknown')
    assert 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result)


def test_remote_is_local_receipt_only_and_error_values_are_omitted(observed, monkeypatch):
    settings, store, *_ = observed
    receipt = dict(state='running', pid=14, heartbeat=datetime.now(timezone.utc).isoformat(),
                   error='Bearer PRIVATE_DO_NOT_PRINT', last_sync={'cursor':8,'backlog_events':0,
                                                                'image_delivery':{'cursor':2,'backlog_events':0}})
    monkeypatch.setattr(remote, 'status', lambda p: receipt)
    monkeypatch.setattr(remote, 'ssh_command', lambda *a,**k: pytest.fail('no SSH'))
    result = session.status(store=store, settings=settings, remote_hosts=['remote-box'])
    assert result['remote']['remote-box']['health'] == 'error' and result['remote']['remote-box']['text_cursor'] == 8
    assert result['exit_code'] == 2 and 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result)


@pytest.mark.parametrize('failure_code,expected', [('ssh_timeout','ssh_timeout'), ('PRIVATE_DO_NOT_PRINT',None)])
def test_remote_retry_diagnostics_are_closed_local_and_visible(observed, monkeypatch, failure_code, expected):
    settings, store, *_ = observed
    at = datetime.now(timezone.utc).isoformat()
    receipt = dict(state='retrying', pid=14, heartbeat=at, error='PRIVATE_DO_NOT_PRINT',
        failure_code=failure_code, last_attempt_seconds=5.1, retry_seconds=60,
        next_attempt_at=at, last_sync={'cursor':8, 'last_success':at})
    monkeypatch.setattr(remote, 'status', lambda p: receipt)
    monkeypatch.setattr(remote, 'ssh_command', lambda *a, **k: pytest.fail('local status must not query SSH'))
    result = session.status(store=store, settings=settings, remote_hosts=['remote-box'])
    item = result['remote']['remote-box']
    assert item['failure_code'] == expected
    assert item['last_attempt_seconds'] == 5.1 and item['retry_seconds'] == 60
    assert item['next_attempt_at'] and item['last_success_at']
    text = session.render(result)
    assert 'PRIVATE_DO_NOT_PRINT' not in text + json.dumps(result)
    if expected:
        assert 'ssh_timeout' in text and 'next attempt' in text and 'last success' in text


def test_configured_remote_is_included_without_explicit_cli_host(observed, monkeypatch):
    settings, store, config, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    path = settings.parent/'receiver.json'
    receiver = remote.RemoteConfig(host='fixture', remote_python='/usr/bin/python3', remote_store='/opt/history.sqlite3',
                                   store=str(store), interpreter=config.interpreter)
    path.write_text(receiver.model_dump_json())
    config.remote_settings = [str(path)]
    settings.write_text(config.model_dump_json())
    monkeypatch.setattr(remote, 'status', lambda p: dict(state='running', pid=14,
        heartbeat=datetime.now(timezone.utc).isoformat(), last_sync={'cursor':9,'backlog_events':0}))
    result = session.status(store=store, settings=settings)
    assert result['remote']['fixture']['configured_for_supervision']
    assert result['remote']['fixture']['text_cursor'] == 9 and result['health'] == 'ok'
    receiver.store = str(settings.parent/'other-store.sqlite3')
    path.write_text(receiver.model_dump_json())
    result = session.status(store=store, settings=settings)
    assert result['health'] == 'unknown' and result['exit_code'] == 1


def test_local_registry_view_mismatch_is_not_a_claim_about_effective_logon_or_running_capture(observed, monkeypatch):
    settings, store, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    monkeypatch.setattr(startup, 'registration_observation', lambda p: {'installed':False,
        'conflict':True, 'evidence':'current_process_registry_view_and_local_receipt'})
    result = session.status(store=store, settings=settings)
    assert result['supervisor']['logon_registered'] is None
    assert result['supervisor']['registration_conflict'] is None
    assert result['supervisor']['registration_conflict_in_process_view'] is True
    assert result['health'] == 'ok' and result['network_admission'] == 'not_evaluated'


def test_cli_text_json_and_alias_with_read_only_lifecycle_preview(observed, monkeypatch):
    settings, store, *_ = observed
    runner = CliRunner()
    for prefix in (['status'], ['session','status']):
        result = runner.invoke(app, prefix+['--store',str(store),'--settings',str(settings),'--json'])
        assert result.exit_code == 1 and json.loads(result.output)['network_requests'] == 0
    result = runner.invoke(app, ['status','--store',str(store),'--settings',str(settings)])
    assert 'Acquisition: unknown' in result.output and 'network not evaluated' in result.output
    for operation in ('start','stop'):
        result = runner.invoke(app, ['session',operation,'--settings',str(settings),'--json'])
        assert result.exit_code == 0 and not json.loads(result.output)['applied']
    assert not startup.paths(settings)['stop'].exists() and not store.exists()
    monkeypatch.setattr(startup, 'start_supervisor', lambda p: {'state':'running','already_running':True})
    result = runner.invoke(app, ['session','start','--settings',str(settings),'--apply','--json'])
    assert result.exit_code == 0 and json.loads(result.output)['supervisor']['already_running']


def test_bad_metadata_and_alias_do_not_expose_values(observed, monkeypatch):
    settings, store, *_ = observed
    monkeypatch.setattr(watch, 'capture_status', lambda *a: (_ for _ in ()).throw(ContextError('PRIVATE_DO_NOT_PRINT')))
    result = session.status(store=store, settings=settings)
    assert result['health'] == 'unknown' and 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result)
    result = CliRunner().invoke(app, ['status','--settings',str(settings),'--store',str(store),'--remote','bad;password','--json'])
    assert result.exit_code == 2 and 'password' not in result.output


def local_receiver(observed, alias='remote-box', *, other_store=False):
    _, store, config, *_ = observed
    path = remote.settings_path(alias)
    path.parent.mkdir(exist_ok=True)
    receiver = remote.RemoteConfig(host=alias, remote_python='/usr/bin/python3',
        remote_store='/opt/history.sqlite3', store=str(store.with_name('other.sqlite3') if other_store else store),
        interpreter=config.interpreter)
    path.write_text(receiver.model_dump_json(), encoding='utf-8')
    return path, receiver


@pytest.mark.parametrize('failed', [False, True])
def test_default_status_includes_standalone_receiver_without_enabling_supervision(observed, monkeypatch, failed):
    settings, store, config, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    path, _ = local_receiver(observed)
    before = (settings.read_bytes(), path.read_bytes(), store.read_bytes())
    at = datetime.now(timezone.utc).isoformat()
    receipt = dict(state='retrying' if failed else 'running', pid=14, heartbeat=at,
        last_sync={'cursor':9, 'last_success':at, 'backlog_events':0,
                   'image_delivery':{'cursor':3,'backlog_events':0}})
    if failed:
        receipt.update(error='PRIVATE_DO_NOT_PRINT', failure_code='ssh_timeout')
    monkeypatch.setattr(remote, 'status', lambda p: receipt)
    monkeypatch.setattr(remote, 'start_receiver', lambda *a, **k: pytest.fail('discovery is not supervision'))
    monkeypatch.setattr(remote, 'ssh_command', lambda *a, **k: pytest.fail('no SSH'))
    monkeypatch.setattr(session.subprocess, 'Popen', lambda *a, **k: pytest.fail('no subprocess'))
    result = session.status(store=store, settings=settings)
    item = result['remote']['remote-box']
    assert item['discovered_from_local_settings'] and not item['configured_for_supervision']
    assert result['remote_discovery']['state'] == 'complete'
    assert result['health'] == ('error' if failed else 'ok')
    assert result['exit_code'] == (2 if failed else 0)
    assert 'remote remote-box:' in session.render(result) and 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result)
    assert before == (settings.read_bytes(), path.read_bytes(), store.read_bytes())
    assert not config.remote_settings
    cli = CliRunner().invoke(app, ['status','--store',str(store),'--settings',str(settings),'--json'])
    assert cli.exit_code == result['exit_code'] and 'remote-box' in json.loads(cli.stdout)['remote']


def test_discovery_skips_other_archive_and_never_reads_known_sidecars(observed, monkeypatch):
    _, store, *_ = observed
    path, _ = local_receiver(observed, 'remote-box.lab')
    local_receiver(observed, 'elsewhere', other_store=True)
    for suffix in ('.relay.json', '.registration.json',
                   '.transport-8372361f-1ad1-49f1-bfbc-67e918343cc5.json',
                   '.transport-8372361f-1ad1-49f1-bfbc-67e918343cc5.before.json'):
        path.with_name(path.name+suffix).write_text('PRIVATE_INVALID_DO_NOT_READ')
    original = remote.load_settings
    def read(p):
        assert p.name in ('remote-remote-box.lab.json','remote-elsewhere.json')
        return original(p)
    monkeypatch.setattr(remote, 'load_settings', read)
    found, evidence = session.discover_remote_settings(store)
    assert found == {'remote-box.lab':path}
    assert evidence['state'] == 'complete' and evidence['skipped_other_archive'] == 1


@pytest.mark.parametrize('defect', ['broken', 'host_mismatch', 'reparse'])
def test_invalid_discovered_receiver_cannot_disappear_into_healthy_status(observed, monkeypatch, defect):
    settings, store, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    path, receiver = local_receiver(observed)
    if defect == 'broken':
        path.write_text('PRIVATE_DO_NOT_PRINT')
    elif defect == 'host_mismatch':
        receiver.host = 'another'
        path.write_text(receiver.model_dump_json())
    else:
        original = session.checked_path
        def check(p):
            if p == path:
                raise ContextError('PRIVATE_DO_NOT_PRINT')
            return original(p)
        monkeypatch.setattr(session, 'checked_path', check)
    result = session.status(store=store, settings=settings)
    assert result['remote_discovery']['state'] == 'unknown'
    assert result['remote_discovery']['invalid_candidates'] == 1
    assert result['health'] == 'unknown' and result['exit_code'] == 1
    assert 'PRIVATE_DO_NOT_PRINT' not in json.dumps(result) + session.render(result)


def test_discovery_caps_candidates_and_directory_scan_without_claiming_complete(observed, monkeypatch):
    _, store, *_ = observed
    path, _ = local_receiver(observed)
    for i in range(33):
        path.with_name(f'remote-host{i}.json').write_text('bad')
    calls = []
    monkeypatch.setattr(remote, 'load_settings', lambda p: calls.append(p) or (_ for _ in ()).throw(ContextError('omitted')))
    _, evidence = session.discover_remote_settings(store)
    assert len(calls) == 32 and evidence['state'] == 'unknown'
    for i in range(257):
        path.with_name(f'ordinary-{i}.txt').touch()
    calls.clear()
    _, evidence = session.discover_remote_settings(store)
    assert len(calls) <= 32 and evidence['state'] == 'unknown'


def test_directory_read_failure_is_unknown_and_not_a_secret_error(observed, monkeypatch):
    _, store, *_ = observed
    local_receiver(observed)
    monkeypatch.setattr(session.os, 'scandir', lambda p: (_ for _ in ()).throw(PermissionError('PRIVATE_DO_NOT_PRINT')))
    found, evidence = session.discover_remote_settings(store)
    assert not found and evidence['state'] == 'unknown'
    assert 'PRIVATE_DO_NOT_PRINT' not in json.dumps(evidence)


def test_oversized_receiver_is_refused_before_loading_its_contents(observed, monkeypatch):
    _, store, *_ = observed
    path, _ = local_receiver(observed)
    path.write_bytes(b'x' * 32769)
    monkeypatch.setattr(remote, 'load_settings', lambda p: pytest.fail('no oversized settings read'))
    found, evidence = session.discover_remote_settings(store)
    assert not found and evidence['invalid_candidates'] == 1 and evidence['state'] == 'unknown'


@pytest.mark.parametrize('conflict', [False, True])
def test_supervised_and_discovered_alias_dedup_or_explicit_conflict(observed, monkeypatch, conflict):
    settings, store, config, *_ = observed
    with SQLiteStore(store).connection(write=True):
        pass
    path, receiver = local_receiver(observed)
    selected = settings.parent/'supervised.json' if conflict else path
    selected.write_text(receiver.model_dump_json())
    config.remote_settings = [str(selected)]
    settings.write_text(config.model_dump_json())
    calls = []
    def status(p):
        calls.append(p)
        return dict(state='running', pid=14, heartbeat=datetime.now(timezone.utc).isoformat())
    monkeypatch.setattr(remote, 'status', status)
    result = session.status(store=store, settings=settings, remote_hosts=['remote-box'])
    assert calls == [selected] and len(result['remote']) == 1
    assert result['remote']['remote-box']['configured_for_supervision']
    assert result['remote_discovery']['conflicting_aliases'] == int(conflict)
    assert result['health'] == ('unknown' if conflict else 'ok')
