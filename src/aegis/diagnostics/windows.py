import json
import os
from pathlib import Path
import subprocess
import sys


def script_path() -> Path:
    source = Path(__file__).resolve().parents[3] / "scripts" / "doctor.ps1"
    if source.is_file():
        return source
    return Path(sys.prefix) / "share" / "aegis" / "doctor.ps1"


def collect() -> dict:
    if os.name != "nt":
        return {"errors": ["Windows collector unavailable on this platform"]}
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                                 str(script_path()), "-Json"], capture_output=True,
                                encoding="utf-8", errors="replace", timeout=15, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode not in (0, 1):
            return {"errors": ["Windows collector failed; inspect script availability and execution policy"]}
        data = json.loads(result.stdout.lstrip("\ufeff"))
        if not isinstance(data, dict):
            return {"errors": ["Windows collector returned invalid report"]}
        return data
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"errors": ["Windows collector unavailable or timed out"]}

