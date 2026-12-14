"""Real child pipes exercise bounded/redacted acquisition diagnostics without WAN."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from aegis.context import remote
from aegis.context.store import SQLiteStore
from test_remote_context import config, delta


@pytest.mark.parametrize('stderr,code', [
    ('connect: Connection timed out PRIVATE_SECRET', 'ssh_timeout'),
    ('Connection refused PRIVATE_SECRET', 'ssh_refused'),
    ('No route to host PRIVATE_SECRET', 'ssh_network_unreachable'),
    ('Host key verification failed PRIVATE_SECRET', 'ssh_host_key_refused'),
    ('Permission denied (publickey) PRIVATE_SECRET', 'ssh_authentication_refused'),
    ('Explicit SSH interface transport unavailable; no fallback', 'ssh_interface_refused'),
    ('unrecognized PRIVATE_SECRET', 'ssh_failed'),
])
def test_real_nonzero_child_exposes_only_fixed_code(stderr, code):
    command = [sys.executable, '-c', 'import sys;sys.stderr.write(sys.argv[1]);sys.exit(23)', stderr]
    with pytest.raises(remote.DeliveryError) as error:
        remote.fetch_request(command, {}, timeout=3)
    assert error.value.code == code
    assert 'PRIVATE_SECRET' not in str(error.value)


def test_successful_large_stderr_is_drained_without_contaminating_response():
    script = "import sys;sys.stdin.read();sys.stderr.write('PRIVATE_SECRET'*100000);print('{\"valid\":true}')"
    assert remote.fetch_request([sys.executable, '-c', script], {}, timeout=3) == {'valid': True}


def test_marker_outside_bounded_prefix_is_unknown_not_false_precision():
    script = "import sys;sys.stderr.write('x'*9000+'Connection timed out');sys.exit(1)"
    with pytest.raises(remote.DeliveryError) as error:
        remote.fetch_request([sys.executable, '-c', script], {}, timeout=3)
    assert error.value.code == 'ssh_failed'


@pytest.mark.parametrize('script,timeout,code', [
    ("import sys;sys.stdin.read();print('PRIVATE_SECRET')", 3, 'response_invalid'),
    ("import time;time.sleep(5)", .1, 'ssh_deadline'),
])
def test_invalid_response_and_hung_child_do_not_become_network_diagnosis(script, timeout, code):
    with pytest.raises(remote.DeliveryError) as error:
        remote.fetch_request([sys.executable, '-c', script], {}, timeout=timeout)
    assert error.value.code == code and 'PRIVATE_SECRET' not in str(error.value)


def test_receiver_failure_receipt_and_success_keep_same_atomic_cursor(tmp_path, monkeypatch):
    c = config(tmp_path)
    settings = tmp_path/'settings.json'; settings.write_text(c.model_dump_json())
    sender = SQLiteStore(tmp_path/'sender.sqlite3', journal=True)
    sender.capture_commit('source', {'offset': 1}, delta())
    key = 'ssh-relay:'+c.host+':'+c.remote_store
    store = SQLiteStore(Path(c.store)); store.receive_page(key, sender.relay_page())
    before = store.capture_states()
    def failed(_):
        remote.paths(settings)['stop'].write_text('failure-instance')
        raise remote.DeliveryError('ssh_timeout')
    monkeypatch.setattr(remote, 'sync_once', failed)
    remote.run_receiver(settings, instance='failure-instance')
    receipt = remote.status(settings)
    assert receipt['failure_code'] == 'ssh_timeout' and receipt['retry_seconds'] == 10
    assert 'next_attempt_at' not in receipt and receipt['last_attempt_seconds'] >= 0
    assert store.capture_states() == before
    # A successful same-feed catch-up retains atomic state and removes failure.
    sender.capture_commit('source', {'offset': 2}, delta('Arrived after reconnect', 'm2'))
    def succeeded(_):
        remote.paths(settings)['stop'].write_text('success-instance')
        return store.receive_page(key, sender.relay_page(1))
    monkeypatch.setattr(remote, 'sync_once', succeeded)
    remote.run_receiver(settings, instance='success-instance')
    receipt = remote.status(settings)
    assert 'failure_code' not in receipt and 'error' not in receipt
    assert receipt['last_sync']['cursor'] == 2
    assert store.query('reconnect')['results']
