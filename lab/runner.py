import json
from operator import eq, gt, lt

from lab import kusto
from lab.rules import ROOT, is_unfinished

OPERATORS = {"gt": gt, "lt": lt, "eq": eq}


def load_data(name, kind):
    return json.loads((ROOT / "tests" / "data" / name / f"{kind}.json").read_text())


def entity_columns(rule):
    return [field["columnName"] for mapping in rule["entityMappings"] for field in mapping["fieldMappings"]]


def entities(rule, rows):
    """Return {entity type: sorted values} from the first field mapping of each entity type."""
    found = {}
    for mapping in rule["entityMappings"]:
        column = mapping["fieldMappings"][0]["columnName"]
        values = {str(row[column]) for row in rows}
        found[mapping["entityType"]] = sorted(values)
    return found


def test_rule(name, rule):
    """Run one rule on both data sets. "problem" is empty when it passed."""
    if is_unfinished(name, rule):
        return {"rule": name, "attack": "-", "benign": "-", "result": "UNFINISHED", "problem": "owner part"}

    rows = {}
    for kind in ("attack", "benign"):
        data = load_data(name, kind)
        kusto.load(data["tables"])
        try:
            rows[kind] = kusto.run_rule(rule, data["now"])
        except kusto.KustoError as error:
            return {"rule": name, "attack": "-", "benign": "-", "result": "FAIL", "problem": str(error)}

    def fires(kind):
        return OPERATORS[rule["triggerOperator"]](len(rows[kind]), rule["triggerThreshold"])

    problems = []
    missing = [column for column in entity_columns(rule) if rows["attack"] and column not in rows["attack"][0]]
    if not fires("attack"):
        problems.append("attack data did not fire")
    elif missing:
        problems.append(f"the query does not return the entity columns {missing}")
    else:
        found = entities(rule, rows["attack"])
        for entity, expected in load_data(name, "attack")["expect"].items():
            if found.get(entity) != sorted(expected):
                problems.append(f"{entity}: expected {sorted(expected)}, got {found.get(entity)}")
    if fires("benign"):
        problems.append("benign data fired")
    return {
        "rule": name,
        "attack": len(rows["attack"]),
        "benign": len(rows["benign"]),
        "result": "FAIL" if problems else "PASS",
        "problem": "; ".join(problems),
    }


test_rule.__test__ = False  # keep pytest from collecting this as a test


def format_table(rows, columns):
    lines = [columns] + [[str(row[column]) for column in columns] for row in rows]
    widths = [max(len(line[i]) for line in lines) for i in range(len(columns))]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip() for line in lines
    )
