"""Optional external proxy validation, local reachability preflight, and env injection."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import ipaddress
import socket
import time
from typing import Literal
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
DEFAULT_NO_PROXY = ("localhost", "127.0.0.1", "::1")
PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


class ExternalProxyError(ValueError):
    """Raised when an external proxy specification is invalid or unreachable."""


@dataclass(frozen=True)
class ParsedProxy:
    scheme: str
    host: str
    port: int
    is_loopback: bool
    normalized_url: str


@dataclass(frozen=True)
class ProxyCheckResult:
    configured: bool
    reachable: bool
    status: Literal["unconfigured", "reachable", "refused", "timeout", "dns_failed", "invalid_url", "error"]
    detail: str
    proxy_url: str | None = None
    latency_ms: float | None = None

    def to_dict(self) -> dict:
        return {
            "configured": self.configured,
            "reachable": self.reachable,
            "status": self.status,
            "detail": self.detail,
            "proxy_url": self.proxy_url,
            "latency_ms": self.latency_ms,
        }


def validate_proxy_url(url: str) -> ParsedProxy:
    """Validate an external proxy URL without performing any network I/O.

    Credentials in proxy URLs are deliberately rejected so secrets cannot leak
    into configuration files, process arguments, logs, or JSON receipts.
    """
    if not isinstance(url, str) or not url.strip():
        raise ExternalProxyError("Proxy URL must be a non-empty string")
    if any(ord(ch) < 32 or ch.isspace() for ch in url):
        raise ExternalProxyError("Proxy URL cannot contain whitespace or control characters")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ExternalProxyError(
            f"Unsupported proxy scheme {parsed.scheme!r}; expected one of: http, https, socks5, socks5h"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ExternalProxyError("Embedded credentials in proxy URLs are not allowed")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ExternalProxyError("Proxy URL must contain only scheme, host, and port")
    host = parsed.hostname
    if not host:
        raise ExternalProxyError("Proxy URL requires a host")
    try:
        port = parsed.port
    except ValueError:
        raise ExternalProxyError("Proxy URL has an invalid port") from None
    if port is None or not 1 <= port <= 65535:
        raise ExternalProxyError("Proxy URL requires an explicit TCP port between 1 and 65535")

    is_loopback = host.lower() == "localhost"
    try:
        addr = ipaddress.ip_address(host)
        is_loopback = addr.is_loopback
        formatted_host = f"[{addr}]" if addr.version == 6 else str(addr)
    except ValueError:
        formatted_host = host.lower()
        if any(label == "" or len(label) > 63 for label in formatted_host.split(".")):
            raise ExternalProxyError("Proxy URL has an invalid hostname")

    normalized = f"{scheme}://{formatted_host}:{port}"
    return ParsedProxy(
        scheme=scheme,
        host=host,
        port=port,
        is_loopback=is_loopback,
        normalized_url=normalized,
    )


def check_proxy_reachable(url: str | None, *, timeout: float = 2.0) -> ProxyCheckResult:
    """Verify TCP reachability of the configured proxy endpoint only (zero external requests)."""
    if url is None:
        return ProxyCheckResult(
            configured=False,
            reachable=False,
            status="unconfigured",
            detail="No external proxy configured; direct mode active",
        )
    if not 0.05 <= timeout <= 10.0:
        raise ExternalProxyError("Proxy check timeout must be between 0.05 and 10 seconds")
    try:
        parsed = validate_proxy_url(url)
    except ExternalProxyError as exc:
        return ProxyCheckResult(
            configured=True,
            reachable=False,
            status="invalid_url",
            detail=str(exc),
        )

    started = time.monotonic()
    try:
        with socket.create_connection((parsed.host, parsed.port), timeout=timeout):
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return ProxyCheckResult(
            configured=True,
            reachable=True,
            status="reachable",
            detail="TCP handshake to external proxy succeeded (upstream egress not evaluated)",
            proxy_url=parsed.normalized_url,
            latency_ms=elapsed_ms,
        )
    except socket.gaierror:
        return ProxyCheckResult(
            configured=True,
            reachable=False,
            status="dns_failed",
            detail="Unable to resolve proxy hostname",
            proxy_url=parsed.normalized_url,
        )
    except TimeoutError:
        return ProxyCheckResult(
            configured=True,
            reachable=False,
            status="timeout",
            detail="Timed out connecting to external proxy",
            proxy_url=parsed.normalized_url,
        )
    except ConnectionRefusedError:
        return ProxyCheckResult(
            configured=True,
            reachable=False,
            status="refused",
            detail="Connection refused by external proxy endpoint",
            proxy_url=parsed.normalized_url,
        )
    except OSError as exc:
        return ProxyCheckResult(
            configured=True,
            reachable=False,
            status="error",
            detail=f"Proxy TCP check failed ({type(exc).__name__})",
            proxy_url=parsed.normalized_url,
        )


def build_proxy_env(
    proxy_url: str | None,
    *,
    no_proxy: Sequence[str] = DEFAULT_NO_PROXY,
    base_env: Mapping[str, str] | None = None,
    clear_ambient: bool = False,
) -> dict[str, str]:
    """Build a child process environment with optional explicit proxy variables."""
    env = dict(base_env) if base_env is not None else {}
    if proxy_url is None:
        if clear_ambient:
            for key in PROXY_ENV_KEYS:
                env.pop(key, None)
        return env

    parsed = validate_proxy_url(proxy_url)
    clean_bypass = [item.strip() for item in no_proxy if isinstance(item, str) and item.strip()]
    bypass_value = ",".join(dict.fromkeys(clean_bypass))
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = parsed.normalized_url
    if bypass_value:
        env["NO_PROXY"] = bypass_value
        env["no_proxy"] = bypass_value
    else:
        env.pop("NO_PROXY", None)
        env.pop("no_proxy", None)
    return env
