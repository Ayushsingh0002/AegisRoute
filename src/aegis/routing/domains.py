"""Small domain grammar; no DNS lookups or public-suffix downloads."""

import ipaddress
import re


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a string domain")
    value = value.strip().removesuffix(".").lower()
    if not value or any(char in value for char in "/:@*?\\,\n\r"):
        raise ValueError("expected a domain name, without URL, port or wildcard")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not domain names")
    try:
        normalized = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("invalid IDNA domain") from None
    labels = normalized.split(".")
    if len(labels) < 2 or len(normalized) > 253:
        raise ValueError("expected a fully qualified domain name")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("invalid domain label")
    return normalized


def normalize_pattern(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("expected a string pattern")
    prefix = "*." if value.startswith("*.") else "." if value.startswith(".") else ""
    return prefix + normalize_domain(value[len(prefix):])


def matches(pattern: str, domain: str) -> bool:
    if pattern.startswith("*."):
        return domain.endswith("." + pattern[2:])
    if pattern.startswith("."):
        base = pattern[1:]
        return domain == base or domain.endswith("." + base)
    return domain == pattern


def overlaps(left: str, right: str) -> bool:
    """Exact intersection test for exact, suffix and subdomains-only patterns."""
    lbase, rbase = left.lstrip("*."), right.lstrip("*.")
    if not left.startswith((".", "*.")):
        return matches(right, left)
    if not right.startswith((".", "*.")):
        return matches(left, right)
    return lbase == rbase or lbase.endswith("." + rbase) or rbase.endswith("." + lbase)

