import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.config.loader import load_policy
from aegis.proxy.client import (
    ExternalProxyError,
    build_proxy_env,
    check_proxy_reachable,
    validate_proxy_url,
)


def _free_listening_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    return sock, sock.getsockname()[1]


def test_validate_proxy_url_accepts_supported_schemes():
    assert validate_proxy_url("http://127.0.0.1:8080").normalized_url == "http://127.0.0.1:8080"
    assert validate_proxy_url("socks5://127.0.0.1:1080").is_loopback is True
    assert validate_proxy_url("socks5h://proxy.internal:1080").is_loopback is False
    assert validate_proxy_url("https://[::1]:8443").normalized_url == "https://[::1]:8443"


@pytest.mark.parametrize("bad", [
    "",
    "ftp://127.0.0.1:21",
    "http://user:pass@127.0.0.1:8080",
    "http://127.0.0.1",
    "http://127.0.0.1:8080/path",
    "http://127.0.0.1:8080?a=1",
    "http://127.0.0.1:8080\n",
])
def test_validate_proxy_url_rejects_unsafe_inputs(bad):
    with pytest.raises(ExternalProxyError):
        validate_proxy_url(bad)


def test_check_proxy_reachable_distinguishes_unconfigured_open_and_closed():
    unconf = check_proxy_reachable(None)
    assert unconf.configured is False and unconf.status == "unconfigured"

    sock, port = _free_listening_socket()
    try:
        ok = check_proxy_reachable(f"http://127.0.0.1:{port}", timeout=1.0)
        assert ok.configured is True
        assert ok.reachable is True
        assert ok.status == "reachable"
        assert ok.latency_ms is not None
    finally:
        sock.close()

    closed = check_proxy_reachable(f"http://127.0.0.1:{port}", timeout=0.5)
    assert closed.configured is True
    assert closed.reachable is False
    assert closed.status in {"refused", "timeout", "error"}


def test_build_proxy_env_sets_and_clears_ambient():
    base = {"PATH": "/usr/bin", "HTTP_PROXY": "http://ambient:8080", "https_proxy": "http://ambient:8080"}
    direct = build_proxy_env(None, base_env=base, clear_ambient=True)
    assert "HTTP_PROXY" not in direct and "https_proxy" not in direct
    assert direct["PATH"] == "/usr/bin"

    proxied = build_proxy_env("socks5h://127.0.0.1:1080", no_proxy=["localhost", "127.0.0.1"], base_env=base)
    assert proxied["HTTP_PROXY"] == "socks5h://127.0.0.1:1080"
    assert proxied["HTTPS_PROXY"] == "socks5h://127.0.0.1:1080"
    assert proxied["ALL_PROXY"] == "socks5h://127.0.0.1:1080"
    assert proxied["NO_PROXY"] == "localhost,127.0.0.1"


def test_policy_yaml_and_cli_proxy_check(tmp_path: Path):
    sock, port = _free_listening_socket()
    try:
        policy_file = tmp_path / "policies.yaml"
        policy_file.write_text(
            f"schema_version: 1\nproxy:\n  url: http://127.0.0.1:{port}\n  require_reachable: true\n",
            encoding="utf-8",
        )
        loaded = load_policy(policy_file)
        assert loaded.policy.proxy.url == f"http://127.0.0.1:{port}"

        runner = CliRunner()
        res = runner.invoke(app, ["--config", str(policy_file), "proxy", "check", "--json"])
        assert res.exit_code == 0, res.output
        assert '"reachable": true' in res.output
    finally:
        sock.close()
