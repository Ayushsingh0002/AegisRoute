"""Validated YAML agent profiles for multi-agent orchestration."""
from __future__ import annotations

from pathlib import Path
import re
from typing import Literal

from pydantic import Field, field_validator, model_validator

from aegis.config.loader import ConfigError, read_model
from aegis.config.models import Identifier, StrictModel
from aegis.proxy.client import DEFAULT_NO_PROXY, validate_proxy_url

ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
SECRET_ENV_HINT = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|COOKIE|CREDENTIAL)", re.I)


class OrchestrationError(ValueError):
    """Raised when an orchestration profile, handoff, or launch request is invalid."""


class AgentProfile(StrictModel):
    """Declarative execution profile for a local AI coding agent."""

    command: list[str] = Field(min_length=1, max_length=32)
    provider: str | None = Field(default=None, max_length=64)
    workspace: str = Field(default=".", min_length=1, max_length=1000)
    proxy_url: str | None = None
    no_proxy: list[str] = Field(default_factory=lambda: list(DEFAULT_NO_PROXY))
    require_proxy: bool = Field(default=False, strict=True)
    handoff_budget: int = Field(default=12_000, ge=256, le=100_000, strict=True)
    description: str = Field(default="", max_length=500)
    env: dict[str, str] = Field(default_factory=dict)

    @field_validator("command")
    @classmethod
    def valid_command(cls, value: list[str]) -> list[str]:
        cleaned = []
        for token in value:
            if not isinstance(token, str) or not token.strip() or any(ord(c) < 32 for c in token):
                raise ValueError("command entries must be non-empty strings without control characters")
            cleaned.append(token)
        return cleaned

    @field_validator("proxy_url")
    @classmethod
    def valid_proxy(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_proxy_url(value).normalized_url

    @field_validator("env")
    @classmethod
    def safe_env(cls, value: dict[str, str]) -> dict[str, str]:
        for key, val in value.items():
            if not ENV_KEY_RE.fullmatch(key):
                raise ValueError(f"invalid environment variable name: {key!r}")
            if SECRET_ENV_HINT.search(key):
                raise ValueError("secret-looking env keys must not be stored in agents YAML")
            if not isinstance(val, str) or len(val) > 4096 or any(ord(c) < 32 for c in val):
                raise ValueError("invalid environment variable value")
        return value

    @model_validator(mode="after")
    def require_proxy_consistency(self):
        # require_proxy may still be satisfied by a policy-level or CLI proxy override at runtime,
        # so do not force proxy_url to be hardcoded inside the profile itself.
        return self


class AgentsConfig(StrictModel):
    schema_version: Literal[1] = 1
    profiles: dict[Identifier, AgentProfile] = Field(default_factory=dict)


def load_agents_config(path: Path) -> AgentsConfig:
    try:
        return read_model(path.resolve(), AgentsConfig)
    except ConfigError as exc:
        raise OrchestrationError(str(exc)) from None
