import json

import pytest

from lab import coverage, incidents, investigate
from lab.generate import dump
from lab.rules import ROOT, load_rules

FINISHED = [case for case in incidents.CASES if list((investigate.CASES / case / "queries").glob("*.kql"))]


@pytest.mark.parametrize("case", incidents.CASES)
def test_committed_case_data_matches_the_generator(case):
    assert (investigate.CASES / case / "data.json").read_text() == dump(incidents.build(case))


@pytest.mark.emulator
@pytest.mark.parametrize("case", FINISHED)
def test_report_shows_the_real_query_output(emulator, case):
    folder = investigate.CASES / case
    results = investigate.run_case(case)
    assert json.loads((folder / "results.json").read_text()) == results, f"run: python -m lab investigate {case}"
    report = (folder / "README.md").read_text()
    assert investigate.fill_report(report, results) == report


def test_unfinished_rules_are_not_counted_as_coverage():
    rules = load_rules()
    unfinished = {name for name, rule in rules.items() if not rule["query"]}
    counted = {name for names in coverage.techniques(rules).values() for name in names}
    assert not counted & unfinished


def test_committed_layer_matches_the_rules():
    saved = json.loads((ROOT / "docs" / "attack-layer.json").read_text())
    assert saved == coverage.layer(load_rules()), "run: python -m lab coverage"
