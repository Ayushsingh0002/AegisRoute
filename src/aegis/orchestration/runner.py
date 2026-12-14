"""Preview-first local agent runner with optional handoff injection and external proxy support."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess

from aegis.config.loader import LoadedPolicy
from aegis.orchestration.handoff import create_handoff_bundle, read_handoff_bundle
from aegis.orchestration.profiles import AgentProfile, OrchestrationError
from aegis.proxy.client import (
    DEFAULT_NO_PROXY,
    ProxyCheckResult,
    build_proxy_env,
    check_proxy_reachable,
    validate_proxy_url,
)


@dataclass(frozen=True)
class AgentRunPlan:
    profile_name: str
    command: list[str]
    executable_found: bool
    workspace: str
    proxy_url: str | None
    no_proxy: tuple[str, ...]
    require_proxy: bool
    proxy_check: ProxyCheckResult
    handoff_id: str | None
    handoff_file: str | None
    injected_env_keys: tuple[str, ...]
    ready: bool
    blockers: tuple[str, ...]
    extra_env: dict[str, str]

    def to_dict(self) -> dict:
        return {
            "profile": self.profile_name,
            "command": self.command,
            "executable_found": self.executable_found,
            "workspace": self.workspace,
            "proxy_url": self.proxy_url,
            "no_proxy": list(self.no_proxy),
            "require_proxy": self.require_proxy,
            "proxy_check": self.proxy_check.to_dict(),
            "handoff_id": self.handoff_id,
            "handoff_file": self.handoff_file,
            "injected_env_keys": list(self.injected_env_keys),
            "ready": self.ready,
            "blockers": list(self.blockers),
            "applied": False,
        }


def resolve_effective_proxy(
    profile: AgentProfile,
    *,
    policy: LoadedPolicy | None = None,
    proxy_override: str | None = None,
) -> tuple[str | None, tuple[str, ...], bool]:
    """Resolve optional external proxy with strict precedence: CLI > profile > policy > direct."""
    no_proxy = tuple(profile.no_proxy)
    require_proxy = profile.require_proxy

    if proxy_override is not None:
        normalized = validate_proxy_url(proxy_override).normalized_url
        return normalized, no_proxy, require_proxy
    if profile.proxy_url is not None:
        return profile.proxy_url, no_proxy, require_proxy
    if policy is not None and policy.policy.proxy.url is not None:
        p = policy.policy.proxy
        return p.url, tuple(p.no_proxy or DEFAULT_NO_PROXY), (require_proxy or p.require_reachable)
    return None, no_proxy, require_proxy


def plan_agent_run(
    profile_name: str,
    profile: AgentProfile,
    *,
    extra_args: list[str] | None = None,
    workspace_override: Path | None = None,
    policy: LoadedPolicy | None = None,
    proxy_override: str | None = None,
    task: str | None = None,
    topic: str | None = None,
    project: str | None = None,
    handoff_id: str | None = None,
    store: Path | None = None,
    handoffs_dir: Path | None = None,
    check_proxy: bool = True,
) -> AgentRunPlan:
    """Build an auditable execution plan without spawning any external process."""
    if task and handoff_id:
        raise OrchestrationError("Choose either --task (generate new handoff) or --handoff (reuse existing bundle)")

    workspace_path = (workspace_override or Path(profile.workspace)).resolve()
    blockers: list[str] = []
    if not workspace_path.is_dir():
        blockers.append(f"Workspace directory does not exist: {workspace_path}")

    cmd = [*profile.command, *(extra_args or [])]
    exe = cmd[0]
    exe_found = Path(exe).is_file() or shutil.which(exe) is not None
    if not exe_found:
        blockers.append(f"Executable not found on PATH: {exe}")

    proxy_url, no_proxy, require_proxy = resolve_effective_proxy(
        profile,
        policy=policy,
        proxy_override=proxy_override,
    )
    if check_proxy and proxy_url is not None:
        pcheck = check_proxy_reachable(proxy_url)
    elif proxy_url is not None:
        pcheck = ProxyCheckResult(
            configured=True,
            reachable=False,
            status="unconfigured",
            detail="Proxy reachability check skipped",
            proxy_url=proxy_url,
        )
    else:
        pcheck = ProxyCheckResult(
            configured=False,
            reachable=False,
            status="unconfigured",
            detail="Direct mode (no external proxy configured)",
        )

    if require_proxy:
        if proxy_url is None:
            blockers.append("Profile requires an external proxy, but none is configured")
        elif check_proxy and not pcheck.reachable:
            blockers.append(f"Required external proxy is unreachable ({pcheck.status}): {pcheck.detail}")

    resolved_handoff_id: str | None = None
    resolved_handoff_file: str | None = None
    if handoff_id is not None:
        bundle = read_handoff_bundle(handoff_id, handoffs_dir=handoffs_dir)
        resolved_handoff_id = bundle["meta"]["handoff_id"]
        resolved_handoff_file = bundle["markdown_path"]
    elif task or topic:
        target = profile_name if profile_name in {"codex", "claude", "chatgpt"} else "generic"
        meta = create_handoff_bundle(
            target=target,
            task=task,
            topic=topic,
            project=project,
            provider=profile.provider,
            budget=profile.handoff_budget,
            store=store,
            handoffs_dir=handoffs_dir,
        )
        resolved_handoff_id = meta["handoff_id"]
        resolved_handoff_file = meta["markdown_path"]

    extra_env = dict(profile.env)
    extra_env["AEGIS_AGENT_PROFILE"] = profile_name
    if resolved_handoff_id and resolved_handoff_file:
        extra_env["AEGIS_HANDOFF_ID"] = resolved_handoff_id
        extra_env["AEGIS_HANDOFF_FILE"] = resolved_handoff_file
    if proxy_url is not None:
        extra_env = build_proxy_env(proxy_url, no_proxy=no_proxy, base_env=extra_env)

    return AgentRunPlan(
        profile_name=profile_name,
        command=cmd,
        executable_found=exe_found,
        workspace=str(workspace_path),
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        require_proxy=require_proxy,
        proxy_check=pcheck,
        handoff_id=resolved_handoff_id,
        handoff_file=resolved_handoff_file,
        injected_env_keys=tuple(sorted(extra_env)),
        ready=len(blockers) == 0,
        blockers=tuple(blockers),
        extra_env=extra_env,
    )


def execute_agent_run(
    plan: AgentRunPlan,
    *,
    apply: bool = False,
    clear_ambient_proxy: bool = False,
    timeout: float | None = None,
) -> dict:
    """Execute a prepared AgentRunPlan only when apply=True and all preflight checks pass."""
    result = plan.to_dict()
    if not apply:
        return result
    if not plan.ready:
        raise OrchestrationError("Refusing agent launch; preflight blockers: " + "; ".join(plan.blockers))

    env = build_proxy_env(
        plan.proxy_url,
        no_proxy=plan.no_proxy,
        base_env=os.environ,
        clear_ambient=clear_ambient_proxy,
    )
    env.update(plan.extra_env)

    completed = subprocess.run(
        plan.command,
        cwd=plan.workspace,
        env=env,
        shell=False,
        timeout=timeout,
        check=False,
    )
    result["applied"] = True
    result["returncode"] = completed.returncode
    return result
