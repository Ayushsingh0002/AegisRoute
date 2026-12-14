"""Narrow discovery of Claude Desktop's mirrored native projects transcripts.

Only known wrapper layouts are enumerated. No session indexes, VM credentials,
browser databases, tool working directories or mixed application JSON are opened.
"""
import hashlib
import os
from pathlib import Path
import stat

from aegis.context.safety import ContextError, checked_path, is_reparse_or_symlink


def default_roots():
    if os.name != "nt":
        return []
    home = Path.home()
    roots = [home / "AppData/Roaming/Claude/local-agent-mode-sessions"]
    packages = home / "AppData/Local/Packages"
    if packages.is_dir():
        for package in packages.glob("Claude_*"):
            try:
                checked_path(package)
                candidate = package / "LocalCache/Roaming/Claude/local-agent-mode-sessions"
                if candidate.is_dir():
                    roots.append(checked_path(candidate))
            except (ContextError, OSError):
                continue
    return roots


def directories(path, *, _parent_checked=False):
    if not _parent_checked:
        try:
            path = checked_path(path)
        except (ContextError, OSError):
            return []
    result = []
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                    if is_reparse_or_symlink(info):
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        result.append(Path(entry.path))
                except OSError:
                    continue
    except OSError:
        return []
    if len(result) > 2000:
        raise ContextError("Desktop source discovery exceeds bounded layout scope")
    return result


def _checked_subpath(base: Path, *parts: str) -> Path | None:
    current = base
    for part in parts:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError:
            return None
        if is_reparse_or_symlink(info):
            return None
    return current if stat.S_ISDIR(info.st_mode) else None


def project_roots(roots):
    result = set()
    for root in roots:
        root = checked_path(root)
        for account_scope in directories(root, _parent_checked=True):
            for session_scope in directories(account_scope, _parent_checked=True):
                # Observed layouts: account/session/bucket/.claude/projects,
                # account/session/agent/runtime/.claude/projects. Also accept
                # the same transcript root directly below a session wrapper.
                children = directories(session_scope, _parent_checked=True)
                candidates = [session_scope, *children]
                for child in children:
                    if child.name == "agent":
                        candidates.extend(directories(child, _parent_checked=True))
                for candidate in candidates:
                    projects = _checked_subpath(candidate, ".claude", "projects")
                    if projects is not None:
                        result.add(projects)
    return sorted(result)


def source_namespace(namespace, roots, path):
    """A filesystem scope fingerprint; never a claimed account/device identifier."""
    for root in roots:
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        if relative.parts:
            scope = os.path.normcase(str(root / relative.parts[0]))
            suffix = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:20]
            # Leave room for the source suffix under normalized namespace limits.
            if len(namespace) > 170:
                raise ContextError("Desktop source namespace exceeds length limit")
            return namespace + ":desktop:" + suffix
    raise ContextError("Desktop transcript leaves configured source scope")
