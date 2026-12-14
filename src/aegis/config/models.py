import ipaddress
from enum import StrEnum
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from aegis.routing.domains import normalize_domain, normalize_pattern


class Action(StrEnum):
    DIRECT = "DIRECT"
    PROXY = "PROXY"
    BLOCK = "BLOCK"
    SYSTEM = "SYSTEM"

    @classmethod
    def _missing_(cls, value):
        if value == "DEFAULT":
            return cls.SYSTEM
        return None


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


Pattern = Annotated[str, BeforeValidator(normalize_pattern)]
Domain = Annotated[str, BeforeValidator(normalize_domain)]
Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]


def loopback_url(value: str) -> str:
    parsed = urlsplit(value)
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except ValueError:
        raise ValueError("expected a numeric loopback HTTP URL") from None
    if (not address.is_loopback or parsed.scheme != "http" or port is None or port < 1
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("expected a numeric loopback HTTP URL with port and no credentials")
    return value.rstrip("/")


def public_endpoint(value: str) -> str:
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("invalid HTTPS endpoint") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or port not in (None, 443)
            or parsed.query or parsed.fragment):
        raise ValueError("expected HTTPS endpoint without credentials, query or fragment")
    normalize_domain(parsed.hostname)
    return value


class Rule(StrictModel):
    id: Identifier
    domains: list[Pattern] = Field(default_factory=list)
    groups: list[Identifier] = Field(default_factory=list)
    action: Action
    priority: int = Field(default=0, strict=True)
    reason: str = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def nonempty(self):
        if not self.domains and not self.groups:
            raise ValueError("rule needs domains or groups")
        return self


class Provider(StrictModel):
    id: Identifier
    require_proxy: bool = Field(default=False, strict=True)
    domains: list[Pattern] = Field(min_length=1)
    action: Action
    priority: int = Field(default=100, strict=True)
    reason: str = Field(min_length=1, max_length=1000)
    probe_domains: list[Domain] = Field(default_factory=list, max_length=8)

    @model_validator(mode="after")
    def protection(self):
        from aegis.routing.domains import matches
        if self.require_proxy and self.action != Action.PROXY:
            raise ValueError("require_proxy provider must use PROXY")
        if any(not any(matches(p, d) for p in self.domains) for d in self.probe_domains):
            raise ValueError("probe domain must be covered by provider domains")
        return self


class ExternalProxySettings(StrictModel):
    """Optional external proxy configuration (HTTP, HTTPS, SOCKS5/SOCKS5H).

    AegisRoute runs completely direct by default when url is None.
    """

    url: str | None = None
    no_proxy: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "::1"])
    require_reachable: bool = Field(default=False, strict=True)

    @field_validator("url")
    @classmethod
    def valid_proxy_url(cls, value):
        if value is None:
            return None
        from aegis.proxy.client import validate_proxy_url
        return validate_proxy_url(value).normalized_url

    @field_validator("no_proxy")
    @classmethod
    def valid_no_proxy(cls, value):
        cleaned = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip() or any(ord(c) < 32 for c in entry):
                raise ValueError("no_proxy entries must be non-empty strings without control characters")
            cleaned.append(entry.strip())
        return cleaned


class DiagnosticsSettings(StrictModel):
    http_proxy_url: str | None = None
    timeout: float = Field(default=3, gt=0, le=3)
    online_deadline: float = Field(default=30, gt=0, le=30)
    ipv4_endpoint: str = "https://api.ipify.org/"
    ipv6_endpoint: str = "https://api6.ipify.org/"

    @field_validator("http_proxy_url")
    @classmethod
    def local_proxy(cls, value):
        return loopback_url(value) if value is not None else None

    @field_validator("ipv4_endpoint", "ipv6_endpoint")
    @classmethod
    def endpoint(cls, value):
        return public_endpoint(value)


class Policy(StrictModel):
    schema_version: Literal[1]
    default_action: Action = Action.SYSTEM
    provider_files: list[str] = Field(default_factory=list)
    domain_groups: dict[Identifier, list[Pattern]] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)
    proxy: ExternalProxySettings = Field(default_factory=ExternalProxySettings)
    diagnostics: DiagnosticsSettings = Field(default_factory=DiagnosticsSettings)

    @field_validator("schema_version", mode="before")
    @classmethod
    def integer_version(cls, value):
        if type(value) is not int:
            raise ValueError("schema_version must be an integer")
        return value
