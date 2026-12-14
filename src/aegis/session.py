"""One local status view and previewed lifecycle for the existing supervisor.

No provider, controller, DNS or SSH requests. PID presence is observation only;
it never authorizes a stop or restart. Existing instance/OS-lock ownership does.
"""
from datetime import datetime, timezone
from itertools import islice
import os
from pathlib import Path
import re
import sqlite3
import subprocess

from aegis.context import startup, watch
from aegis.context.safety import ContextError, checked_path
from aegis.context.store import SQLiteStore, default_store


def process_presence(pid):
    """Observe only a collector PID; no signals or mutation."""
    if type(pid) is not int or pid <= 0:
        return "unknown"
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION only
        if not handle:
            return "not_running" if ctypes.get_last_error() == 87 else "unknown"
        try:
            code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
                return "unknown"
            return "running" if code.value == 259 else "not_running"
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return "running"
    except ProcessLookupError:
        return "not_running"
    except PermissionError:
        return "running"
    except OSError:
        return "unknown"

PROVIDERS = ("codex", "claude-code", "exports", "claude-desktop")
STATES = {"not_started", "starting", "running", "stopped", "stopping", "shutdown_unknown", "stale", "error",
          "degraded", "waiting_source", "retrying", "retry_wait", "configuration_mismatch"}


def observed_process(value, *, capture_provider=None):
    state = value.get("state")
    state = state if state in STATES else "unknown"
    pid = value.get("pid")
    presence = process_presence(pid)
    age = None
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(value["heartbeat"])).total_seconds()
        if age < 0:
            age = None
    except (KeyError, ValueError, TypeError, OverflowError):
        pass
    has_error = bool(value.get("error") or value.get("last_error") or state == "error")
    acquisition = None
    if capture_provider is not None:
        from aegis.context.health import sync_observation
        acquisition = sync_observation(value, capture_provider)
        has_error = has_error or acquisition['health'] == 'error'
    interval = value.get("interval_seconds", 2)
    threshold = max(30, interval * 3) if type(interval) in (int, float) and 0 < interval <= 60 else 30
    healthy = (state == "running" and presence == "running" and age is not None and age <= threshold and not has_error
               and (acquisition is None or acquisition['health'] == 'ok'))
    return {"state": state, "health": "ok" if healthy else "error" if has_error else "unknown",
            "pid": pid if type(pid) is int and pid > 0 else None,
            "process_presence": presence, "identity_evidence": "pid_presence_only",
            "heartbeat_age_seconds": round(age, 1) if age is not None else None,
            "has_error": has_error, **({'acquisition': acquisition} if acquisition is not None else {})}


def read_component(operation):
    try:
        return operation()
    except (ContextError, OSError, ValueError, TypeError, sqlite3.Error):
        return {"state": "unknown", "health": "unknown", "detail": "Local evidence unavailable; values omitted"}


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc).isoformat() if parsed.tzinfo is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def remote_archive_cursors(settings, store):
    """Durable local checkpoints, independently of a partial delivery receipt."""
    from aegis.context import remote
    config = remote.load_settings(settings)
    if checked_path(Path(config.store)) != store:
        return {"state": "not_checked", "reason": "different_archive_scope"}
    key = "ssh-relay:" + config.host + ":" + config.remote_store
    states = SQLiteStore(store).capture_states()
    result = {"state": "not_checked", "evidence": "local_archive_capture_state",
              "text_cursor": None, "image_cursor": None,
              "current_delivery": "not_evaluated"}
    for field, source in (("text_cursor", key), ("image_cursor", "images:" + key)):
        if source not in states:
            continue
        state = states[source]
        cursor = state.get("cursor") if type(state) is dict else None
        if type(cursor) is not int or cursor < 0:
            raise ContextError("Local checkpoint unavailable; values omitted")
        result[field] = cursor
        result["state"] = "observed"
    return result


def discover_remote_settings(store):
    """Inspect bounded canonical local configs; discovery never enables a receiver."""
    from aegis.context import remote
    found = {}
    evidence = {"state": "complete", "discovered": 0, "skipped_other_archive": 0,
                "invalid_candidates": 0, "conflicting_aliases": 0,
                "scope": "canonical_local_receiver_settings",
                "supervision_changed": False}
    try:
        directory = checked_path(default_store().parent)
        if not directory.exists():
            return found, evidence
        with os.scandir(directory) as entries:
            # The directory contains journals/backups too; do not recurse or scan
            # an unbounded number of entries just to render a local status page.
            names = [entry.name for entry in islice(entries, 257)]
        if len(names) > 256:
            evidence["state"] = "unknown"
        candidates = []
        for name in sorted(names[:256]):
            if name.startswith("remote-") and name.endswith(".json"):
                # These are receipts/rollback artifacts, never configuration.
                if re.search(r"\.json\.(?:relay|registration|transport-[0-9a-f-]{36}(?:\.before)?)\.json$", name, re.I):
                    continue
                alias = name[7:-5]
                if remote.ALIAS.fullmatch(alias):
                    candidates.append((alias, directory / name))
        if len(candidates) > 32:
            evidence["state"] = "unknown"
        for alias, path in candidates[:32]:
            try:
                path = checked_path(path)
                if not path.is_file() or path.stat().st_size > 32768:
                    raise ContextError("Receiver settings must be a bounded regular file")
                config = remote.load_settings(path)
                if config.host != alias:
                    raise ContextError("Receiver alias does not match its settings name")
                if checked_path(Path(config.store)) != store:
                    evidence["skipped_other_archive"] += 1
                    continue
                found[alias] = path
            except (ContextError, OSError, ValueError, TypeError):
                evidence["state"] = "unknown"
                evidence["invalid_candidates"] += 1
    except (ContextError, OSError):
        evidence["state"] = "unknown"
    evidence["discovered"] = len(found)
    return found, evidence


def status(*, store=None, settings=None, remote_hosts=()):
    store = checked_path(store or default_store())
    settings = checked_path(settings or startup.default_config())
    report = {"schema_version": 1, "checked_at": datetime.now(timezone.utc).isoformat(),
              "network_requests": 0, "read_only": True, "workers": {}, "remote": {},
              "health_scope": "configured_local_collectors_and_local_or_selected_remote_receivers",
              "network_admission": "not_evaluated",
              "network_detail": "Use runtime preflight; acquisition status does not authorize network access"}
    config = read_component(lambda: startup.load_config(settings)) if settings.exists() else None
    expected = {s.provider for s in config.sources} if isinstance(config, startup.StartupConfig) else set()
    for provider in PROVIDERS:
        observation = read_component(lambda p=provider: observed_process(watch.capture_status(store, p), capture_provider=p))
        observation["configured_for_supervision"] = provider in expected
        report["workers"][provider] = observation
    supervisor = read_component(lambda: observed_process(startup.supervisor_status(settings)))
    supervisor["configuration_present"] = settings.exists()
    if isinstance(config, startup.StartupConfig):
        supervisor["enabled"] = config.enabled
        supervisor["store_matches"] = checked_path(Path(config.store)) == store
        for source in config.sources:
            def scope_check(s=source):
                current = watch.capture_status(store, s.provider)
                return current.get("configuration") == watch.adapter_configuration(s.adapter(), s.interval)
            matched = read_component(scope_check)
            report["workers"][source.provider]["scope_matches"] = matched if type(matched) is bool else None
            if matched is not True or not supervisor["store_matches"]:
                report["workers"][source.provider]["health"] = "unknown"
        raw = read_component(lambda: startup.supervisor_status(settings))
        backup = raw.get("backup", {})
        # Summarize observation only; do not scan backup contents or claim restore.
        report["backup"] = {"configured": config.backup.enabled,
                            "state": backup.get("state") if backup.get("state") in
                            {"idle", "running", "completed", "error", "not_configured", "created", "ready",
                             "scheduled", "ok", "warning", "cancel_pending"} else "unknown",
                            "last_success": timestamp(backup.get("last_success")),
                            "integrity": "not_checked", "restore": "not_checked"}
    else:
        report["backup"] = {"configured": None, "state": "unknown", "integrity": "not_checked", "restore": "not_checked"}
    registration = read_component(lambda: startup.registration_observation(settings))
    # Local view may be virtualized by the caller's MSIX ancestry. Do not
    # launch the existing IPC helper or claim actual logon registration here.
    supervisor["logon_registered"] = None
    supervisor["logon_registration_in_process_view"] = registration.get("installed")
    supervisor["registration_evidence"] = registration.get("evidence", "unknown")
    supervisor["registration_conflict"] = None
    supervisor["registration_conflict_in_process_view"] = registration.get("conflict")
    report["supervisor"] = supervisor
    def archive_summary():
        value = SQLiteStore(store).status()
        summary = {key: value.get(key) for key in ("exists", "conversations", "messages", "items", "encrypted")}
        summary["last_import"] = timestamp(value.get("last_import"))
        return summary
    report["archive"] = read_component(archive_summary)
    from aegis.context import remote
    configured_remotes = read_component(lambda: startup.remote_sources(config)) if isinstance(config, startup.StartupConfig) else {}
    remote_scope_unknown = configured_remotes.get("state") == "unknown"
    if remote_scope_unknown:
        configured_remotes = {}
    discovered_remotes, report["remote_discovery"] = discover_remote_settings(store)
    for host in discovered_remotes.keys() & configured_remotes.keys():
        if discovered_remotes[host] != checked_path(configured_remotes[host][0]):
            report["remote_discovery"]["state"] = "unknown"
            report["remote_discovery"]["conflicting_aliases"] += 1
    for host in dict.fromkeys([*configured_remotes, *discovered_remotes, *remote_hosts]):
        default_path = remote.settings_path(host)  # Validate alias without opening SSH.
        path = (configured_remotes[host][0] if host in configured_remotes else
                discovered_remotes.get(host, default_path))
        def remote_summary(p=path):
            value = remote.status(p)
            observation = observed_process(value)
            sync = value.get("last_sync", {})
            image = sync.get("image_delivery", {})
            for key, item in (("text_cursor", sync.get("cursor")), ("text_backlog", sync.get("backlog_events")),
                              ("image_cursor", image.get("cursor")), ("image_backlog", image.get("backlog_events"))):
                observation[key] = item if type(item) is int and item >= 0 else None
            if any(observation[key] not in (0, None) for key in ("text_backlog", "image_backlog")):
                observation["health"] = "unknown"
            observation["evidence"] = "local_receiver_receipt; no SSH health request"
            code = value.get('failure_code')
            observation['failure_code'] = code if type(code) is str and code in remote.DELIVERY_FAILURE_CODES else None
            observation['last_success_at'] = timestamp(sync.get('last_success'))
            observation['next_attempt_at'] = timestamp(value.get('next_attempt_at'))
            seconds = value.get('last_attempt_seconds')
            observation['last_attempt_seconds'] = seconds if type(seconds) in (int, float) and 0 <= seconds <= 3600 else None
            retry = value.get('retry_seconds')
            observation['retry_seconds'] = retry if type(retry) in (int, float) and 0 <= retry <= 60 else None
            return observation
        report["remote"][host] = read_component(remote_summary)
        report["remote"][host]["configured_for_supervision"] = host in configured_remotes
        report["remote"][host]["discovered_from_local_settings"] = host in discovered_remotes
        report["remote"][host]["archive_cursor_observation"] = read_component(
            lambda p=path: remote_archive_cursors(p, store))
    checks = [report["workers"][p]["health"] for p in expected] + [r["health"] for r in report["remote"].values()]
    if expected:
        checks.append(supervisor["health"])
        if not supervisor.get("enabled") or not supervisor.get("store_matches"):
            checks.append("unknown")
    if not report["archive"].get("exists") or not expected:
        checks.append("unknown")
    if remote_scope_unknown or report["remote_discovery"]["state"] != "complete":
        checks.append("unknown")
    report["health"] = "error" if "error" in checks else "unknown" if "unknown" in checks else "ok"
    report["exit_code"] = {"ok": 0, "unknown": 1, "error": 2}[report["health"]]
    return report


def lifecycle(settings=None, *, operation, apply=False):
    """Reuse lock/instance-scoped supervision; no new logon registration."""
    path = checked_path(settings or startup.default_config())
    if operation not in {"start", "stop"}:
        raise ContextError("Unknown session lifecycle operation")
    config = startup.load_config(path)
    remotes = (startup.remote_sources(config) if operation == "start" else
               read_component(lambda: startup.remote_sources(config)))
    remote_scope_known = remotes.get("state") != "unknown"
    if not remote_scope_known:
        remotes = {}
    result = {"operation": operation, "applied": False, "settings": str(path), "network_requests": 0,
              "providers": [s.provider for s in config.sources], "autostart_changed": False,
              "remote_receivers": list(remotes),
              "remote_scope_known": remote_scope_known,
              "receiver_network": "existing SSH settings after supervisor starts" if remotes and operation == "start" else "none",
              "scope": "Existing supervisor and its owned worker instances; external workers retained",
              "rollback": "aegis session stop --apply" if operation == "start" else "aegis session start --apply"}
    if apply:
        result["supervisor"] = startup.start_supervisor(path) if operation == "start" else startup.request_stop(path)
        result["applied"] = True
    return result


def remote_watch(host, settings=None, *, remove=False, apply=False):
    """Preview an opt-in merge, preserving existing roots/backup/interpreter."""
    from aegis.context import remote
    path = checked_path(settings or startup.default_config())
    receiver_path = checked_path(remote.settings_path(host))
    config = startup.load_config(path)
    if not config.enabled:
        raise ContextError("Capture is disabled; enable it explicitly before changing supervision")
    candidate = config.model_copy(deep=True)
    if remove:
        candidate.remote_settings = [value for value in candidate.remote_settings
                                     if checked_path(Path(value)) != receiver_path]
    elif not any(checked_path(Path(value)) == receiver_path for value in candidate.remote_settings):
        candidate.remote_settings.append(str(receiver_path))
    candidate = startup.StartupConfig.model_validate(candidate.model_dump())
    remotes = startup.remote_sources(candidate)
    current = startup.supervisor_status(path)
    running = current.get("state") in {"starting", "running", "stale"} or startup.shutdown_unconfirmed(current)
    result = dict(operation="remote_supervision", applied=False, host=host, remove=remove,
        changed=candidate != config, configuration=candidate.model_dump(), remote_receivers=list(remotes),
        requires_supervisor_stop=running and candidate != config, network_requests=0,
        receiver_network="existing SSH settings after supervisor starts" if remotes else "none",
        existing_remote_logon_registration="retained", existing_receiver="not_stopped_by_preview",
        rollback=subprocess.list2cmdline(["aegis", "session", "remote-watch", host,
            "--settings", str(path), *([] if remove else ["--remove"]), "--apply"]))
    if apply:
        result["installation"] = startup.enable(path, candidate, apply=True)
        result["applied"] = True
    return result


def render(report):
    lines = [f"Acquisition: {report['health']} (configured collectors/receivers; network not evaluated)",
             f"Supervisor: {report['supervisor']['state']}; effective logon registration: unknown; local view match: {report['supervisor'].get('logon_registration_in_process_view', 'unknown')}"]
    for provider, value in report["workers"].items():
        lines.append(f"  {provider}: {value['state']} / {value['health']}")
    discovery = report.get("remote_discovery", {})
    lines.append(f"Remote discovery: {discovery.get('state', 'unknown')}; supervision unchanged")
    for host, value in report["remote"].items():
        lines.append(f"  remote {host}: {value['state']} / {value['health']}; backlog {value.get('text_backlog')}/{value.get('image_backlog')}")
        if value.get('failure_code'):
            lines.append(f"    Delivery: {value['failure_code']}; attempt {value.get('last_attempt_seconds')}s; next attempt {value.get('next_attempt_at') or 'unknown'}; last success {value.get('last_success_at') or 'unknown'}")
            lines.append("    Transport observations do not establish server outage or filtering; buffered context retained, no system-path fallback.")
    archive = report["archive"]
    lines.append(f"Archive: {archive.get('conversations', 'unknown')} conversations / {archive.get('messages', 'unknown')} messages; encrypted: {archive.get('encrypted', 'unknown')}")
    lines.append("Backup integrity/restore: not checked. Use aegis doctor for policy and optional proxy checks.")
    return "\n".join(lines)
