import json
from pathlib import Path
import socket
import sys

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.orchestration.handoff import create_handoff_bundle, list_handoff_bundles, read_handoff_bundle
from aegis.orchestration.profiles import OrchestrationError, load_agents_config
from aegis.orchestration.runner import execute_agent_run, plan_agent_run


def _seed_store(store_path: Path) -> None:
    record = NormalizedConversation(
        adapter="generic",
        namespace="demo",
        provider="openai",
        source_ref="export:demo.json",
        conversation=Conversation(
            id="conv-1",
            title="Proxy Decoupling Plan",
            project="AegisRoute",
            messages=[
                Message(id="m1", role="user", text="Decouple optional external proxy from core agent memory."),
                Message(id="m2", role="assistant", text="Implemented aegis.proxy and MCP stdio server with zero VPN coupling."),
            ],
        ),
    )
    SQLiteStore(store_path).ingest([record])


def test_agents_config_rejects_secret_env_keys(tmp_path: Path):
    cfg = tmp_path / "agents.yaml"
    cfg.write_text(
        "schema_version: 1\nprofiles:\n  bad:\n    command: [python]\n    env:\n      OPENAI_API_KEY: sk-nope\n",
        encoding="utf-8",
    )
    with pytest.raises(OrchestrationError):
        load_agents_config(cfg)


def test_managed_handoff_bundle_lifecycle_and_tamper_detection(tmp_path: Path):
    store = tmp_path / "context.sqlite3"
    handoffs_dir = tmp_path / "handoffs"
    _seed_store(store)

    meta = create_handoff_bundle(
        target="claude",
        task="Proxy decoupling",
        project="AegisRoute",
        store=store,
        handoffs_dir=handoffs_dir,
    )
    assert meta["target"] == "claude"
    assert meta["transmitted"] is False
    listed = list_handoff_bundles(handoffs_dir=handoffs_dir)
    assert len(listed) == 1 and listed[0]["handoff_id"] == meta["handoff_id"]

    loaded = read_handoff_bundle(meta["handoff_id"], handoffs_dir=handoffs_dir)
    assert "Proxy Decoupling Plan" in loaded["content"]

    # Tampering must be detected via SHA-256 verification.
    Path(meta["markdown_path"]).write_text("tampered", encoding="utf-8")
    with pytest.raises(ContextError, match="SHA-256"):
        read_handoff_bundle(meta["handoff_id"], handoffs_dir=handoffs_dir)


def test_agent_runner_direct_and_external_proxy_preflight(tmp_path: Path):
    store = tmp_path / "context.sqlite3"
    handoffs_dir = tmp_path / "handoffs"
    _seed_store(store)

    helper = tmp_path / "echo_env.py"
    out_json = tmp_path / "result.json"
    helper.write_text(
        "import json, os, pathlib, sys\n"
        "pathlib.Path(sys.argv[1]).write_text(json.dumps({\n"
        "  'profile': os.environ.get('AEGIS_AGENT_PROFILE'),\n"
        "  'handoff_file': os.environ.get('AEGIS_HANDOFF_FILE'),\n"
        "  'http_proxy': os.environ.get('HTTP_PROXY'),\n"
        "}), encoding='utf-8')\n",
        encoding="utf-8",
    )

    agents_yaml = tmp_path / "agents.yaml"
    agents_yaml.write_text(
        f"schema_version: 1\nprofiles:\n"
        f"  worker:\n"
        f"    command: [{json.dumps(sys.executable)}, {json.dumps(str(helper))}, {json.dumps(str(out_json))}]\n"
        f"    workspace: {json.dumps(str(tmp_path))}\n"
        f"    require_proxy: false\n"
        f"  strict_proxied:\n"
        f"    command: [{json.dumps(sys.executable)}, {json.dumps(str(helper))}, {json.dumps(str(out_json))}]\n"
        f"    workspace: {json.dumps(str(tmp_path))}\n"
        f"    require_proxy: true\n",
        encoding="utf-8",
    )
    cfg = load_agents_config(agents_yaml)

    # 1. Direct mode preview + execute with handoff injection (zero proxy required).
    plan = plan_agent_run(
        "worker",
        cfg.profiles["worker"],
        task="Proxy decoupling",
        store=store,
        handoffs_dir=handoffs_dir,
    )
    assert plan.ready is True
    assert plan.proxy_url is None
    assert plan.handoff_file is not None and Path(plan.handoff_file).is_file()

    preview = execute_agent_run(plan, apply=False)
    assert preview["applied"] is False
    assert not out_json.exists()

    applied = execute_agent_run(plan, apply=True, clear_ambient_proxy=True)
    assert applied["applied"] is True and applied["returncode"] == 0
    observed = json.loads(out_json.read_text(encoding="utf-8"))
    assert observed["profile"] == "worker"
    assert observed["handoff_file"] == plan.handoff_file
    assert observed["http_proxy"] is None

    # 2. Strict proxy profile refuses when no proxy or unreachable proxy is given.
    blocked = plan_agent_run("strict_proxied", cfg.profiles["strict_proxied"])
    assert blocked.ready is False
    with pytest.raises(OrchestrationError):
        execute_agent_run(blocked, apply=True)

    # 3. Strict proxy profile succeeds and injects HTTP_PROXY when external proxy is reachable.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    try:
        port = sock.getsockname()[1]
        ok_plan = plan_agent_run(
            "strict_proxied",
            cfg.profiles["strict_proxied"],
            proxy_override=f"http://127.0.0.1:{port}",
        )
        assert ok_plan.ready is True
        ran = execute_agent_run(ok_plan, apply=True)
        assert ran["returncode"] == 0
        observed2 = json.loads(out_json.read_text(encoding="utf-8"))
        assert observed2["http_proxy"] == f"http://127.0.0.1:{port}"
    finally:
        sock.close()


def test_agent_cli_commands(tmp_path: Path):
    store = tmp_path / "context.sqlite3"
    _seed_store(store)
    agents_yaml = tmp_path / "agents.yaml"
    agents_yaml.write_text(
        f"schema_version: 1\nprofiles:\n  demo:\n    command: [{json.dumps(sys.executable)}, '-V']\n    workspace: {json.dumps(str(tmp_path))}\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    listed = runner.invoke(app, ["agent", "list", "--agents", str(agents_yaml), "--json"])
    assert listed.exit_code == 0
    assert "demo" in listed.output

    preview = runner.invoke(app, ["agent", "run", "demo", "--agents", str(agents_yaml), "--json"])
    assert preview.exit_code == 0
    payload = json.loads(preview.output)
    assert payload["ready"] is True and payload["applied"] is False
