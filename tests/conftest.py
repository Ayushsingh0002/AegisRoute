from pathlib import Path

import pytest
import yaml

from aegis.config.loader import load_policy


@pytest.fixture
def retained_capture_launchers(monkeypatch):
    """Retain original fixture Popen objects until cooperative cleanup is observed."""
    from aegis.context import startup, watch
    original = watch.spawn_local
    processes = []
    def spawn(command):
        process = original(command)
        processes.append(process)
        return process
    monkeypatch.setattr(watch, 'spawn_local', spawn)
    monkeypatch.setattr(startup, 'spawn_local', spawn)
    yield
    for process in processes:
        process.wait(timeout=10)


@pytest.fixture
def policy_factory(tmp_path):
    def create(rules=None, providers=None, **options):
        files = []
        for index, provider in enumerate(providers or []):
            filename = f"provider-{index}.yaml"
            (tmp_path / filename).write_text(yaml.safe_dump(provider), encoding="utf-8")
            files.append(filename)
        document = {"schema_version": 1, "provider_files": files, "rules": rules or [], **options}
        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
        return load_policy(path)
    return create


def rule(identifier, domains, action, priority=0, **extra):
    return {"id": identifier, "domains": domains, "action": action, "priority": priority,
            "reason": "Explicit test policy", **extra}


def provider(identifier="example-api", **extra):
    return {"id": identifier, "domains": [".api.example.com"], "action": "PROXY",
            "priority": 100, "require_proxy": True, "reason": "Proxied example service",
            "probe_domains": ["v1.api.example.com"], **extra}


@pytest.fixture
def example_policy():
    return load_policy(Path(__file__).resolve().parents[1] / "config/policies.example.yaml")

