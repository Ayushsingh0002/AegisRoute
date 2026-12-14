"""Optional, vendor-neutral external proxy integration (HTTP, HTTPS, SOCKS5/SOCKS5H).

AegisRoute runs completely direct by default with no proxy configured. Developers
working behind a corporate proxy, SSH dynamic tunnel, or local proxy may optionally
configure a standard proxy URL for agent execution or diagnostic checks.
"""

from aegis.proxy.client import (
    DEFAULT_NO_PROXY,
    ExternalProxyError,
    ParsedProxy,
    ProxyCheckResult,
    build_proxy_env,
    check_proxy_reachable,
    validate_proxy_url,
)

__all__ = [
    "DEFAULT_NO_PROXY",
    "ExternalProxyError",
    "ParsedProxy",
    "ProxyCheckResult",
    "build_proxy_env",
    "check_proxy_reachable",
    "validate_proxy_url",
]
