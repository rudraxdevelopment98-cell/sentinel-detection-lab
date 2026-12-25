import copy

import pytest

from lab import rules

RULES = rules.load_rules()


@pytest.fixture
def rule():
    return copy.deepcopy(RULES["brute_force_success"])


def test_every_rule_file_is_valid():
    assert {name: problems for name, problems in rules.validate_all().items() if problems} == {}


def test_missing_field_is_reported(rule):
    del rule["severity"]
    assert rules.check_rule("x", rule) == ["missing field: severity"]


def test_misspelled_field_is_reported(rule):
    rule["entityMapping"] = []
    assert rules.check_rule("x", rule) == ["unknown field: entityMapping"]


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("id", "not-a-guid", "id is not a lowercase GUID"),
        ("relevantTechniques", ["T9999"], "unknown ATT&CK technique: T9999"),
        ("relevantTechniques", ["T1114.003"], "T1114.003 does not belong to any tactic"),
        ("tactics", ["CredentialTheft"], "unknown tactic: CredentialTheft"),
        ("severity", "Critical", "severity must be one of"),
        ("queryFrequency", "3h", "queryFrequency is longer than queryPeriod"),
        ("queryPeriod", "30d", "queryPeriod is longer than 14d"),
    ],
)
def test_bad_value_is_reported(rule, field, value, message):
    rule[field] = value
    assert any(problem.startswith(message) for problem in rules.check_rule("x", rule))


def test_duplicate_id_is_reported(tmp_path, monkeypatch):
    source = rules.rule_path("brute_force_success").read_text()
    (tmp_path / "credential_access").mkdir()
    for name in ("one", "two"):
        (tmp_path / "credential_access" / f"{name}.yaml").write_text(source)
    monkeypatch.setattr(rules, "DETECTIONS", tmp_path)
    assert "same id as one" in rules.validate_all()["two"]


def test_only_owner_rules_may_be_unfinished(rule):
    rule["query"] = ""
    assert "missing field: query" in rules.check_rule("brute_force_success", rule)
    assert not rules.is_unfinished("brute_force_success", rule)
    assert rules.is_unfinished("password_spray", rule)
