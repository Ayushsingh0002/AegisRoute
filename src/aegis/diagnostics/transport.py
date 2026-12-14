"""Explicit HTTP/HTTPS probe transports. No ambient proxy discovery, redirects, or credential logging."""

import http.client
import ipaddress
import json
import os
import ssl
import subprocess
import sys
from urllib.parse import urlsplit

from aegis.config.models import loopback_url, public_endpoint


def https_probe(endpoint: str, proxy_url: str | None, timeout: float, family: int | None) -> dict:
    """Called in a disposable child process so DNS is covered by a hard deadline."""
    parsed = urlsplit(public_endpoint(endpoint))
    if proxy_url:
        proxy = urlsplit(loopback_url(proxy_url))
        conn = http.client.HTTPSConnection(
            proxy.hostname,
            proxy.port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        conn.set_tunnel(parsed.hostname, 443)
    else:
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    try:
        conn.request("GET", parsed.path or "/", headers={"User-Agent": "AegisRoute/0.1 diagnostic"})
        peer = conn.sock.getpeername()[0] if conn.sock else None
        response = conn.getresponse()
        result = {"http_status": response.status, "peer": peer, "actual_outbound": "unknown"}
        if 300 <= response.status < 400:
            return {**result, "status": "warning", "detail": "redirect not followed"}
        if family is not None:
            raw = response.read(4097)
            if response.status != 200 or len(raw) > 4096:
                raise ValueError("IP endpoint did not return an IP")
            address = ipaddress.ip_address(raw.decode("ascii").strip())
            if address.version != family:
                raise ValueError("IP endpoint returned unexpected address family")
            result["external_ip"] = str(address)
        return {**result, "status": "ok", "detail": "TLS/HTTP response observed"}
    finally:
        conn.close()


def run_probe(endpoint: str, proxy_url: str | None, timeout: float, family: int | None) -> dict:
    payload = {"endpoint": endpoint, "proxy_url": proxy_url, "timeout": timeout, "family": family}
    try:
        environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "VIRTUAL_ENV"}
        }
        result = subprocess.run(
            [sys.executable, "-m", "aegis.diagnostics.worker"],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode:
            return {"status": "warning", "detail": "probe worker failed", "actual_outbound": "unknown"}
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        return {"status": "warning", "detail": "probe timeout (including DNS)", "actual_outbound": "unknown"}
    except (OSError, ValueError):
        return {"status": "warning", "detail": "probe unavailable", "actual_outbound": "unknown"}
