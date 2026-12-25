"""Expected behaviour of the parts in docs/MY-PARTS.md.

They are expected to fail until the owner writes them. Check real results with: pytest --runxfail -k <name>
"""

import json

import pytest

from lab import runner
from lab.incidents import CASES
from lab.rules import OWNER_RULES, ROOT, load_rules, rule_path

OWNER_CASES = ["business-email-compromise", "encoded-powershell"]
HEADINGS = [
    "Triage questions",
    "Pivots",
    "Timeline",
    "Verdict",
    "Containment",
    "Escalation note",
    "Detection improvement",
]

owner_part = pytest.mark.xfail(reason="owner part")


@owner_part
@pytest.mark.emulator
@pytest.mark.parametrize("name", sorted(OWNER_RULES))
def test_owner_rule_finds_the_attack_and_ignores_the_near_miss(emulator, name):
    result = runner.test_rule(name, load_rules()[name])
    assert result["result"] == "PASS", result["problem"]


@owner_part
@pytest.mark.parametrize("name", sorted(OWNER_RULES))
def test_owner_rule_explains_its_threshold_and_window(name):
    header = rule_path(name).read_text().split("\nid:")[0]
    reasoning = header.split("# Threshold and time window reasoning:")[1].replace("#", "")
    assert len(reasoning.split()) >= 20


def section(case, heading):
    text = (ROOT / "investigations" / case / "README.md").read_text() + "\n## "
    return text.split(f"## {heading}\n")[1].split("\n## ")[0].strip()


@owner_part
@pytest.mark.parametrize("case", OWNER_CASES)
def test_owner_investigation_is_written(case):
    for heading in HEADINGS:
        assert len(section(case, heading).split()) >= 15, f"{heading} is empty"
    assert "Q1-" in section(case, "Timeline"), "the timeline should name the rows it is based on"


@owner_part
@pytest.mark.parametrize("case", OWNER_CASES)
def test_owner_investigation_has_saved_queries(case):
    folder = ROOT / "investigations" / case
    assert len(list((folder / "queries").glob("*.kql"))) >= 3
    assert len(json.loads((folder / "results.json").read_text())) >= 4


@owner_part
@pytest.mark.parametrize("case", CASES)
def test_owner_severity_decision_is_written(case):
    text = section(case, "Severity reasoning")
    assert "TODO" not in text
    assert len(text.split()) >= 40
