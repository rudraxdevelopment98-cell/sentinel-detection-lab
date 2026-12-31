from lab import arm
from lab.rules import load_rules


def test_durations():
    assert [arm.iso_duration(value) for value in ("30m", "1h", "14d")] == ["PT30M", "PT1H", "P14D"]


def test_template_holds_the_finished_rules_disabled():
    resources = arm.template()["resources"]
    assert {r["name"] for r in resources} == {rule["id"] for rule in load_rules().values() if rule["query"]}
    assert not any(r["properties"]["enabled"] for r in resources)
    assert not any("." in technique for r in resources for technique in r["properties"]["techniques"])
