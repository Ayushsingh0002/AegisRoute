import pytest

from aegis.config.loader import ConfigError, load_policy
from aegis.routing.domains import matches, normalize_domain, normalize_pattern, overlaps
from aegis.routing.engine import explain
from conftest import provider, rule


@pytest.mark.parametrize("pattern,domain,expected", [
    ("example.com", "example.com", True), ("example.com", "api.example.com", False),
    (".example.com", "example.com", True), (".example.com", "a.b.example.com", True),
    ("*.example.com", "example.com", False), ("*.example.com", "a.b.example.com", True),
    (".example.com", "notexample.com", False), (".example.com", "example.com.evil.test", False),
    ("*.example.com", "example-com.test", False),
])
def test_boundary_matching(pattern, domain, expected):
    assert matches(pattern, domain) is expected


@pytest.mark.parametrize("domain,expected", [("API.Example.COM.", "api.example.com"),
                                             ("münchen.example", "xn--mnchen-3ya.example")])
def test_normalization(domain, expected):
    assert normalize_domain(domain) == expected


@pytest.mark.parametrize("domain", ["https://example.com", "example.com:443", "127.0.0.1", "::1", "localhost",
                                    "a..example.com", "-a.example.com", "a_.example.com", "*.example.com",
                                    "example.com/path", "x,example.com", "a" * 64 + ".com", 123, None])
def test_reject_invalid_domain(domain):
    with pytest.raises(ValueError):
        normalize_domain(domain)


@pytest.mark.parametrize("pattern", ["foo*.example.com", "*", "**.example.com", "*.com/path", None])
def test_reject_unsupported_patterns(pattern):
    with pytest.raises(ValueError):
        normalize_pattern(pattern)


@pytest.mark.parametrize("left,right,expected", [
    ("example.com", "*.example.com", False), ("example.com", ".example.com", True),
    ("*.example.com", ".sub.example.com", True), (".example.com", ".else.test", False),
    ("api.example.com", "*.example.com", True), ("*.example.com", "*.example.com", True),
])
def test_domain_intersections(left, right, expected):
    assert overlaps(left, right) is expected
    assert overlaps(right, left) is expected


def test_priority_and_tie_stability(policy_factory):
    policy = policy_factory([rule("broad", [".example.com"], "PROXY", 10),
                             rule("first", ["api.example.com"], "BLOCK", 20),
                             rule("second", ["api.example.com"], "DIRECT", 20)])
    decision = explain(policy, "API.EXAMPLE.COM.")
    assert (decision.action, decision.rule_id, decision.priority) == ("BLOCK", "first", 20)
    assert decision.matched_pattern == "api.example.com"
    assert decision.source_file == policy.source_file
    assert decision.reason == "Explicit test policy"
    assert explain(policy, "www.example.com").action == "PROXY"


@pytest.mark.parametrize("action", ["DIRECT", "PROXY", "BLOCK", "SYSTEM", "DEFAULT"])
def test_actions_and_defaults(policy_factory, action):
    policy = policy_factory([rule("specific", ["api.example.com"], action)], default_action=action)
    assert explain(policy, "api.example.com").action == ("SYSTEM" if action == "DEFAULT" else action)
    default = explain(policy, "other.test")
    assert default.rule_id is None and default.source_file == policy.source_file
    assert default.action == ("SYSTEM" if action == "DEFAULT" else action)


def test_provider_order_and_provenance(policy_factory):
    policy = policy_factory([rule("local", [".example.com"], "BLOCK", 100)],
                            [provider("first", domains=[".example.com"], probe_domains=[], require_proxy=False),
                             provider("second", domains=[".example.com"], probe_domains=[], require_proxy=False)])
    decision = explain(policy, "api.example.com")
    assert decision.rule_id == "first"
    assert decision.source_file.endswith("provider-0.yaml")


def test_groups_and_deduplication(policy_factory):
    policy = policy_factory([rule("group-rule", ["example.com"], "DIRECT", groups=["docs"])],
                            domain_groups={"docs": ["example.com", "*.docs.example.com"]})
    assert policy.rules[0].domains == ("example.com", "*.docs.example.com")
    assert explain(policy, "nested.docs.example.com").rule_id == "group-rule"


@pytest.mark.parametrize("action", ["DIRECT", "SYSTEM", "DEFAULT"])
def test_protected_overlap_rejected_regardless_of_priority(policy_factory, action):
    with pytest.raises(ConfigError, match="intersects require_proxy"):
        policy_factory([rule("unsafe", ["v1.api.example.com"], action, -100)], [provider()])


def test_protected_block_override_and_default_system(policy_factory):
    policy = policy_factory([rule("block", ["v1.api.example.com"], "BLOCK", 1000)], [provider()])
    assert explain(policy, "v1.api.example.com").action == "BLOCK"
    assert explain(policy, "else.test").action == "SYSTEM"


@pytest.mark.parametrize("options", [
    {"schema_version": 2}, {"unexpected": "secret-fixture-value"},
    {"domain_groups": {"empty": []}, "rules": [rule("r", [], "DIRECT", groups=["empty"])]},
    {"rules": [rule("r", [], "DIRECT", groups=["missing"])]},
    {"rules": [rule("r", ["example.com"], "DIRECT"), rule("r", ["else.test"], "PROXY")]},
    {"rules": [rule("r", [123], "DIRECT")]},
])
def test_schema_failures_are_safe(policy_factory, options):
    with pytest.raises(ConfigError) as error:
        policy_factory(**options)
    assert "secret-fixture-value" not in str(error.value)
    assert "policy.yaml" in str(error.value)


@pytest.mark.parametrize("content", ["schema_version: 1\nschema_version: 1\n", "schema_version: [broken",
                                       "schema_version: 1\na: &a [*a]\n",
                                       "schema_version: 1\nfoo: secret-fixture-value\n"])
def test_yaml_errors_do_not_echo_values(tmp_path, content):
    path = tmp_path / "invalid.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError) as error:
        load_policy(path)
    assert "secret-fixture-value" not in str(error.value)
    assert str(path) in str(error.value)


@pytest.mark.parametrize("extra", [{"action": "DIRECT"}, {"probe_domains": ["outside.test"]}])
def test_invalid_provider(policy_factory, extra):
    with pytest.raises(ConfigError):
        policy_factory(providers=[provider(**extra)])


def test_duplicate_provider_local_id(policy_factory):
    with pytest.raises(ConfigError, match="duplicate"):
        policy_factory([rule("example-api", ["else.test"], "BLOCK")], [provider()])

