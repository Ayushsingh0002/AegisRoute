"""Fail-fast YAML loading. Diagnostics never echo untrusted input values."""

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from aegis.config.models import Action, Policy, Provider
from aegis.routing.domains import overlaps


class ConfigError(ValueError):
    pass


class UniqueLoader(yaml.SafeLoader):
    pass


def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        try:
            duplicate = key in result
        except TypeError:
            raise ConfigError(f"line {key_node.start_mark.line + 1}: invalid mapping key") from None
        if duplicate or key == "<<":
            raise ConfigError(f"line {key_node.start_mark.line + 1}: duplicate key or YAML merge")
        result[key] = loader.construct_object(value_node)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def read_model(path: Path, model):
    try:
        if path.stat().st_size > 1_048_576:
            raise ConfigError("configuration exceeds 1 MiB")
        # Reject aliases: prevents recursive input and expansion hazards.
        content = path.read_text(encoding="utf-8-sig")
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(content)):
            raise ConfigError("YAML aliases are not supported")
        return model.model_validate(yaml.load(content, Loader=UniqueLoader))
    except ValidationError as error:
        fields = "; ".join(".".join(map(str, item["loc"])) + " (" + item["type"] + ")"
                           for item in error.errors(include_input=False, include_context=False))
        raise ConfigError(f"{path}: {fields}") from None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        position = f"line {mark.line + 1}, column {mark.column + 1}" if mark else "invalid YAML"
        raise ConfigError(f"{path}: {position}") from None
    except (OSError, UnicodeError) as error:
        raise ConfigError(f"{path}: cannot read config ({type(error).__name__})") from None
    except ConfigError as error:
        raise ConfigError(f"{path}: {error}") from None


@dataclass(frozen=True)
class CompiledRule:
    id: str
    domains: tuple[str, ...]
    action: Action
    priority: int
    reason: str
    source_file: str
    provider_id: str | None = None
    require_proxy: bool = False


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    rules: tuple[CompiledRule, ...]
    providers: dict[str, Provider]
    source_file: str


def load_policy(path: Path) -> LoadedPolicy:
    path = path.resolve()
    policy = read_model(path, Policy)
    rules = []
    providers = {}
    seen = set()
    for filename in policy.provider_files:
        source = (path.parent / filename).resolve()
        provider = read_model(source, Provider)
        if provider.id in seen:
            raise ConfigError(f"{source}: id: duplicate rule/provider ID")
        seen.add(provider.id)
        providers[provider.id] = provider
        rules.append(CompiledRule(provider.id, tuple(dict.fromkeys(provider.domains)), provider.action,
                                  provider.priority, provider.reason, str(source), provider.id,
                                  provider.require_proxy))
    for rule in policy.rules:
        if rule.id in seen:
            raise ConfigError(f"{path}: rules.id: duplicate rule/provider ID")
        seen.add(rule.id)
        patterns = list(rule.domains)
        for group in rule.groups:
            if group not in policy.domain_groups or not policy.domain_groups[group]:
                raise ConfigError(f"{path}: rules.groups: unknown or empty domain group")
            patterns.extend(policy.domain_groups[group])
        rules.append(CompiledRule(rule.id, tuple(dict.fromkeys(patterns)), rule.action,
                                  rule.priority, rule.reason, str(path)))
    for protected in (r for r in rules if r.require_proxy):
        for rule in rules:
            if rule.action in (Action.DIRECT, Action.SYSTEM) and any(
                overlaps(a, b) for a in protected.domains for b in rule.domains
            ):
                raise ConfigError(f"{rule.source_file}: rules.action: DIRECT/SYSTEM intersects require_proxy profile")
    rules.sort(key=lambda rule: -rule.priority)  # Stable sort preserves load order.
    return LoadedPolicy(policy, tuple(rules), providers, str(path))

