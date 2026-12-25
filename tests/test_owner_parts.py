"""Expected behaviour of the parts in docs/MY-PARTS.md.

They are expected to fail until the owner writes them. Check real results with: pytest --runxfail -k <name>
"""

import pytest

from lab import runner
from lab.rules import OWNER_RULES, load_rules, rule_path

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
