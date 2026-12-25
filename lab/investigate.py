"""Run the saved queries of a case and put their output into its results.json and README.md."""

import json
import re

from lab import kusto
from lab.rules import ROOT, load_rules

CASES = ROOT / "investigations"
BLOCK = re.compile(r"(<!-- result: (\w+) -->\n).*?(<!-- end -->)", re.S)


def load_case(case):
    path = CASES / case / "data.json"
    if not path.exists():
        raise SystemExit(f"no such case: {case}. Cases: {', '.join(sorted(p.name for p in CASES.iterdir()))}")
    return json.loads(path.read_text())


def run_case(case):
    data = load_case(case)
    kusto.create_tables()
    kusto.load(data["tables"])
    if "rule" in data:
        alert = kusto.run_rule(load_rules()[data["rule"]], data["alert_at"])
        alert_query = f"Output of detections rule {data['rule']} at {data['alert_at']}"
    else:
        alert, alert_query = data["alert"], "Synthetic alert"
    results = [{"id": "Q0", "name": "alert", "query": alert_query, "rows": alert}]
    for number, path in enumerate(sorted((CASES / case / "queries").glob("*.kql")), start=1):
        query = path.read_text().strip()
        results.append(
            {"id": f"Q{number}", "name": path.stem, "query": query, "rows": kusto.request("query", query, data["now"])}
        )
    for result in results:
        # Every row gets an ID, so a sentence in a write-up can say exactly which row it is based on.
        result["rows"] = [{"row": f"{result['id']}-{n}", **row} for n, row in enumerate(result["rows"], start=1)]
    return results


def cell(value):
    text = value if isinstance(value, str) else json.dumps(value)
    # Kusto prints 7 decimals of a second and the log rows are whole seconds.
    text = re.sub(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.0+)?Z", r"\1 \2", text)
    return text.replace("|", "\\|").replace("\n", " ")


def markdown_table(rows):
    if not rows:
        return "No rows."
    lines = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
    return "\n".join(lines + ["| " + " | ".join(cell(value) for value in row.values()) + " |" for row in rows])


def fill_report(text, results):
    """Replace every <!-- result: name --> ... <!-- end --> block with the query and its output."""
    by_name = {result["name"]: result for result in results}

    def block(match):
        if match[2] not in by_name:
            raise SystemExit(f"the report asks for a query that does not exist: {match[2]}")
        result = by_name[match[2]]
        query = "" if result["id"] == "Q0" else f"```kql\n{result['query']}\n```\n\n"
        return f"{match[1]}\n{query}{markdown_table(result['rows'])}\n\n{match[3]}"

    return BLOCK.sub(block, text)


def write_case(case):
    results = run_case(case)
    folder = CASES / case
    (folder / "results.json").write_text(json.dumps(results, indent=1) + "\n")
    report = folder / "README.md"
    report.write_text(fill_report(report.read_text(), results))
    return results
