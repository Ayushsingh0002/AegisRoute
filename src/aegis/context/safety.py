import os
from pathlib import Path
import re
import stat
import tempfile


class ContextError(ValueError):
    """Safe user-facing error; never include source contents."""


MAX_INPUT = 16 * 1024 * 1024
MAX_TEXT = 256 * 1024
MAX_RECORDS = 20_000
SECRET_FIELDS = re.compile(
    r"^(?:api[_-]?key|access[_-]?token|refresh[_-]?token|oauth[_-]?secret|client[_-]?secret|"
    r"password|passwd|authorization|cookie[s]?|session[_-]?token|private[_-]?key)$", re.I)
SECRET_TEXT = re.compile(
    r"-----BEGIN\s+(?:[A-Z\s]*PRIVATE\s+KEY)-----|"
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}|"
    r"(?im:^\s*(?:cookie|set-cookie|authorization)\s*:) |"
    r"(?i:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|password|passwd|client[_ -]?secret)"
    r"[\"']?\s*[:=]\s*[\"']?[^\s\"']{6,})", re.X)


def check_text(text: str):
    if SECRET_TEXT.search(text):
        raise ContextError("Recognizable authentication/secret material detected; import/export refused")


def redact_text(text: str) -> tuple[str, bool]:
    """Native capture sanitizes only recognized auth material; never persist its original."""
    clean = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
                   "[REDACTED_AUTH]", text, flags=re.S)
    clean = re.sub(r"(?im)^\s*(?:cookie|set-cookie|authorization)\s*:.*$", "[REDACTED_AUTH]", clean)
    clean = SECRET_TEXT.sub("[REDACTED_AUTH]", clean)
    check_text(clean)
    return clean, clean != text


def check_fields(value, depth=0):
    if depth > 30:
        raise ContextError("Input nesting exceeds limit")
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and SECRET_FIELDS.fullmatch(key):
                raise ContextError("Authentication field detected; import refused")
            check_fields(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            check_fields(item, depth + 1)
    elif isinstance(value, str):
        check_text(value)


def is_reparse_or_symlink(info) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def checked_path(path: Path) -> Path:
    # Reject reparse points, including Windows junctions, at every component.
    absolute = Path(os.path.abspath(path))
    for part in (absolute, *absolute.parents):
        try:
            info = os.lstat(part)
        except OSError:
            continue
        if is_reparse_or_symlink(info):
            raise ContextError("Symlink/reparse paths are not accepted")
    return absolute


def checked_executable(path: Path) -> Path:
    """Validate an interpreter or console-script path across Windows and POSIX.

    On Windows, reject symlinks/reparse points at every component. On POSIX,
    allow the final binary itself to be a symlink (standard for virtualenvs and
    versioned installs like bin/python -> python3.12) while still enforcing
    checked_path on its parent directory chain and resolved target.
    """
    absolute = Path(os.path.abspath(path))
    if os.name == "nt":
        return checked_path(absolute)
    checked_path(absolute.parent)
    if absolute.is_symlink():
        checked_path(absolute.resolve())
    return absolute


def read_text(path: Path) -> str:
    path = checked_path(path)
    if not path.is_file() or path.stat().st_size > MAX_INPUT:
        raise ContextError("Expected a regular source file within the 16 MiB input limit")
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeError):
        raise ContextError("Cannot read UTF-8 source file") from None
    if len(text.encode("utf-8")) > MAX_INPUT:
        raise ContextError("Source exceeds input limit")
    check_text(text)
    return text


def publish(path: Path, content: bytes):
    path = checked_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".aegis-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.link(temporary, path)  # Exclusive publication; no partially written output.
    except OSError:
        raise ContextError("Cannot publish output; existing files are never overwritten") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
