"""Original local child ownership across delayed or damaged observations."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis.context import startup, watch
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore


def configuration(tmp_path):
    sessions = tmp_path / 'sessions'
    sessions.mkdir()
    config = startup.make_config(['codex'], tmp_path / 'archive.sqlite3', interval=.1)
    config.sources[0].roots = [str(sessions)]
    path = tmp_path / 'startup.json'
    startup.atomic_json(path, config.model_dump())
    return path, config


class Original:
    def __init__(self):
        self.exit_code = None

    def poll(self):
        return self.exit_code


def test_spawn_retained_before_receipt_timeout(tmp_path, monkeypatch):
    _, config = configuration(tmp_path)
    process = Original()
    retained = []
    monkeypatch.setattr(watch, 'spawn_local', lambda command: process)
    ticks = iter([0, 0, 6])
    monkeypatch.setattr(watch, 'time', SimpleNamespace(monotonic=lambda: next(ticks), sleep=lambda seconds: None))
    def missing(*args):
        assert len(retained) == 1 and retained[0][1] is process
        return {'state': 'not_started'}
    monkeypatch.setattr(watch, 'capture_status', missing)
    with pytest.raises(ContextError, match='startup not confirmed'):
        watch.start_capture(config.sources[0].adapter(), SQLiteStore(Path(config.store)),
                            interval=.1, on_spawn=lambda identity, child: retained.append((identity, child)))
    assert process.poll() is None and len(retained) == 1


@pytest.mark.parametrize('observation', ['missing', 'damaged', 'stopped', 'replacement', 'degraded'])
def test_live_original_not_replaced_even_with_free_lock(tmp_path, monkeypatch, observation):
    path, config = configuration(tmp_path)
    spawned, stopped = [], []
    expected_config = watch.adapter_configuration(config.sources[0].adapter(), .1)
    def spawn(adapter, store, *, interval, on_spawn):
        assert not spawned
        spawned.append(Original())
        on_spawn('original-local', spawned[0])
        return dict(state='running', instance='original-local', configuration=expected_config)
    def receipt(*args):
        if not spawned:
            return {'state': 'not_started'}
        if observation == 'damaged':
            raise ContextError('private receipt value omitted')
        if observation == 'missing':
            return {'state': 'not_started'}
        return dict(state=observation if observation != 'replacement' else 'running',
                    instance='other-local' if observation == 'replacement' else 'original-local',
                    configuration=expected_config)
    monkeypatch.setattr(startup, 'start_capture', spawn)
    monkeypatch.setattr(startup, 'capture_status', receipt)
    def stop(store, provider, *, expected_instance):
        stopped.append(expected_instance)
        # Model the original worker actually exiting after the cooperative stop.
        # A notification alone must not satisfy retire_originals.
        spawned[0].exit_code = 0
        return dict(state='stop_requested', instance=expected_instance)
    monkeypatch.setattr(startup, 'stop_capture', stop)
    startup.run_supervisor(path, interval=.01, duration=.12)
    row = startup.supervisor_status(path)['children']['codex']
    assert len(spawned) == 1 and row['owned'] and row['instance'] == 'original-local'
    assert row['process_observation'] == 'original_child_alive'
    assert row['state'] == ('unknown' if observation in {'missing', 'damaged', 'replacement'} else observation)
    assert stopped == ['original-local']


def test_startup_timeout_keeps_original_without_second_attempt(tmp_path, monkeypatch):
    path, _ = configuration(tmp_path)
    spawned, stopped = [], []
    monkeypatch.setattr(startup, 'capture_status', lambda *args: {'state': 'not_started'})
    def spawn(adapter, store, *, interval, on_spawn):
        spawned.append(Original())
        on_spawn('unconfirmed-local', spawned[-1])
        raise ContextError('observation expired')
    monkeypatch.setattr(startup, 'start_capture', spawn)
    def stop(store, provider, *, expected_instance):
        stopped.append(expected_instance)
        # Model the original worker actually exiting after the cooperative stop.
        # A notification alone must not satisfy retire_originals.
        spawned[0].exit_code = 0
        return dict(state='stop_requested', instance=expected_instance)
    monkeypatch.setattr(startup, 'stop_capture', stop)
    startup.run_supervisor(path, interval=.01, duration=.12)
    row = startup.supervisor_status(path)['children']['codex']
    assert len(spawned) == 1 and row['instance'] == 'unconfirmed-local'
    assert row['state'] == 'unknown' and row['owned'] and row['restart_attempts'] == 1
    assert stopped == ['unconfirmed-local']
