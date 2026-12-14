from pydantic import BaseModel

from aegis.config.loader import LoadedPolicy
from aegis.config.models import Action
from aegis.routing.domains import matches, normalize_domain


class RoutingDecision(BaseModel):
    domain: str
    action: Action
    rule_id: str | None
    matched_pattern: str | None
    priority: int | None
    reason: str
    source_file: str


def explain(config: LoadedPolicy, domain: str) -> RoutingDecision:
    domain = normalize_domain(domain)
    for rule in config.rules:
        for pattern in rule.domains:
            if matches(pattern, domain):
                return RoutingDecision(domain=domain, action=rule.action, rule_id=rule.id,
                                       matched_pattern=pattern, priority=rule.priority,
                                       reason=rule.reason, source_file=rule.source_file)
    return RoutingDecision(domain=domain, action=config.policy.default_action, rule_id=None,
                           matched_pattern=None, priority=None, reason="Default policy",
                           source_file=config.source_file)

