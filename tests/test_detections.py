import pytest

from lab import generate, kusto, runner
from lab.rules import ROOT, load_rules

RULES = load_rules()
MINE = [name for name, rule in RULES.items() if not runner.is_unfinished(name, rule)]

# Each edit removes the part of the rule that handles the near-miss. If the benign data still stays
# quiet after that, the near-miss is not testing anything.
WEAKENED = {
    "brute_force_success": ("FailureThreshold = 10", "FailureThreshold = 5"),
    "impossible_travel": ('["203.0.113.10/32", "203.0.113.50/32"]', '["203.0.113.10/32"]'),
    "mfa_fatigue": ("Window = 10m", "Window = 90m"),
    "legacy_auth_signin": ('"svc-scanner@pennine.example", "203.0.113.10"', '"", ""'),
    "privileged_role_assignment": ('| where tostring(InitiatedBy.app.displayName) != "MS-PIM"', ""),
    "oauth_app_consent": ("| where AppId !in (ApprovedApps)", ""),
    "lsass_dump": (' and ProcessCommandLine has "lsass"', ""),
    "new_local_admin": (' and TargetSid == "S-1-5-32-544"', ""),
    "security_log_cleared": ("| join kind=leftanti ImageBuild on Computer, SubjectUserName", ""),
}


def test_committed_data_matches_the_generator():
    for builder in generate.BUILDERS:
        for kind in ("attack", "benign"):
            path = ROOT / "tests" / "data" / builder.__name__ / f"{kind}.json"
            expected = generate.dump(generate.build(builder, kind))
            assert path.read_text() == expected, f"run: python -m lab generate ({path})"


@pytest.mark.emulator
@pytest.mark.parametrize("name", MINE)
def test_rule_fires_on_attack_only(emulator, name):
    result = runner.test_rule(name, RULES[name])
    assert result["result"] == "PASS", result["problem"]


@pytest.mark.emulator
@pytest.mark.parametrize("name", WEAKENED)
def test_near_miss_fires_when_the_rule_is_weakened(emulator, name):
    old, new = WEAKENED[name]
    rule = dict(RULES[name])
    assert old in rule["query"]
    rule["query"] = rule["query"].replace(old, new)
    assert "benign data fired" in runner.test_rule(name, rule)["problem"]


@pytest.mark.emulator
def test_rule_only_sees_its_query_period(emulator):
    data = runner.load_data("legacy_auth_signin", "attack")
    kusto.load(data["tables"])
    rule = RULES["legacy_auth_signin"]
    assert len(kusto.run_rule(rule, data["now"])) == 1
    assert kusto.run_rule(rule, "2026-03-02T12:00:00Z") == []


@pytest.mark.emulator
def test_missing_entity_column_is_reported(emulator):
    rule = dict(RULES["legacy_auth_signin"])
    rule["query"] += "| project-away UserPrincipalName"
    assert "does not return the entity columns" in runner.test_rule("legacy_auth_signin", rule)["problem"]


def test_unknown_column_is_rejected():
    with pytest.raises(ValueError, match="SigninLogs has no column"):
        kusto.load({"SigninLogs": [{"UserPrincipalNam": "typo"}]})
