"""Turn the saved query results of a case into a timeline and summary where every sentence cites its rows."""

import json
import re
from pathlib import Path

import jsonschema

from lab.investigate import CASES, cell

PROMPT_VERSION = "summary_v1"
SENTENCES = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {"text": {"type": "string"}, "rows": {"type": "array", "items": {"type": "string"}}},
        "required": ["text", "rows"],
        "additionalProperties": False,
    },
}
SCHEMA = {
    "type": "object",
    "properties": {"timeline": SENTENCES, "summary": SENTENCES},
    "required": ["timeline", "summary"],
    "additionalProperties": False,
}
VERDICT = re.compile(
    r"\b(benign|harmless|malicious|legitimate|safe|false positives?|true positives?|no (further )?action|severity)\b",
    re.I,
)
TIME_COLUMNS = ("TimeGenerated", "First", "StartTime", "Time")


def load_results(case):
    path = CASES / case / "results.json"
    if not path.exists():
        raise SystemExit(f"no saved results for {case}. Run: python -m lab investigate {case}")
    return json.loads(path.read_text())


def rows_by_id(results):
    return {row["row"]: row for result in results for row in result["rows"]}


def draft_from_rules(results):
    """The version without AI: one line per row in time order, and one line per query."""
    dated = []
    for result in results:
        for row in result["rows"]:
            column = next((name for name in TIME_COLUMNS if name in row), None)
            if column:
                values = [
                    f'{k} "{cell(v)}"' for k, v in row.items() if k not in ("row", column) and v not in ("", None)
                ]
                dated.append((row[column], {"text": f"{cell(row[column])}: {', '.join(values)}", "rows": [row["row"]]}))
    summary = [
        {"text": f"{len(result['rows'])} rows in {result['name']}", "rows": [row["row"] for row in result["rows"]]}
        for result in results
        if result["rows"]
    ]
    return {"timeline": [line for _, line in sorted(dated, key=lambda item: item[0])], "summary": summary}


def build_prompt(results):
    data = [{"query": result["name"], "rows": result["rows"]} for result in results]
    # Escaping "<" keeps a log value from closing the tag and posing as part of the prompt.
    return "<query_results>\n" + json.dumps(data).replace("<", "\\u003c") + "\n</query_results>"


def draft_with_ai(results, ask):
    """ask is lab.ai.ask, or a stand-in with a saved response in the tests."""
    system = (Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.md").read_text()
    draft, cost = ask(system, build_prompt(results), SCHEMA)
    jsonschema.validate(draft, SCHEMA)
    return draft, cost


def is_checkable(word):
    """Words with a digit or inner punctuation (accounts, addresses, times, files) can be looked up in a row."""
    return bool(re.search(r"\d|\w[.@\\_]\w", word))


def check_sentence(sentence, rows, names=()):
    """Return the reason to reject the sentence, or an empty string."""
    cited = sentence["rows"]
    if not cited:
        return "no citation"
    unknown = [row_id for row_id in cited if row_id not in rows]
    if unknown:
        return f"cites rows that do not exist: {', '.join(unknown)}"
    if match := VERDICT.search(sentence["text"]):
        return f'states a verdict ("{match[0]}"), which is the analyst\'s decision'

    values = [cell(value) for row_id in cited for column, value in rows[row_id].items() if column != "row"]
    evidence = "\n".join(values).lower()
    numbers = set(evidence.split())  # separate words only, so 33 is not accepted because of 02:33:32
    names = {name.lower() for name in names} | {column.lower() for row_id in cited for column in rows[row_id]}
    for word in re.split(r"[\s\"'(),;\[\]{}]+", sentence["text"]):
        word = word.strip(".:!?").lower()
        if not is_checkable(word) or word in names:
            continue
        if word.isdigit():
            found = word in numbers or int(word) == len(set(cited))
        else:
            # Whole values only, so 192.0.2.4 is not accepted because the row holds 192.0.2.44.
            found = re.search(rf"(?<![\w.:-]){re.escape(word)}(?!\w)", evidence)
        if not found:
            return f'"{word}" is not in the cited rows'
    return ""


def check_draft(draft, results):
    """Split a draft into {"timeline": [...], "summary": [...]} that passed, and the rejected sentences."""
    rows = rows_by_id(results)
    names = {result["name"] for result in results}
    accepted, rejected = {"timeline": [], "summary": []}, []
    for part, kept in accepted.items():
        for sentence in draft[part]:
            reason = check_sentence(sentence, rows, names)
            if reason:
                rejected.append({**sentence, "reason": reason})
            else:
                kept.append(sentence)
    return accepted, rejected


def shorten(row_ids):
    """Q1-1, Q1-2, Q1-3 becomes Q1-1 to Q1-3."""
    parts = []
    for row_id in row_ids:
        query, number = row_id.split("-")
        if parts and parts[-1][0] == query and parts[-1][2] == int(number) - 1:
            parts[-1][2] = int(number)
        else:
            parts.append([query, int(number), int(number)])
    return ", ".join(f"{q}-{a}" if a == b else f"{q}-{a} to {q}-{b}" for q, a, b in parts)


def report(case, results, accepted, rejected, source):
    def bullets(sentences):
        return "\n".join(f"- {s['text']} [{shorten(s['rows'])}]" for s in sentences) or "Nothing."

    empty = [result["name"] for result in results if not result["rows"]]
    lines = [
        f"# Draft summary: {case}",
        f"{source} Row IDs refer to results.json. Synthetic data.",
        "## Summary",
        bullets(accepted["summary"]),
        "## Timeline",
        bullets(accepted["timeline"]),
    ]
    if empty:
        lines += ["## Queries that returned nothing", "\n".join(f"- {name}" for name in empty)]
    if rejected:
        lines += [
            "## Rejected sentences",
            "These did not pass the citation check. Do not use them without looking at the rows.",
            "\n".join(f"- ~~{s['text']}~~ Reason: {s['reason']}" for s in rejected),
        ]
    return "\n\n".join(lines) + "\n"


def write_summary(case, ask=None):
    """Write summary.md, or summary.ai.md and summary.ai.json if ask is given. Return the report path."""
    results = load_results(case)
    folder = CASES / case
    if ask is None:
        draft, path = draft_from_rules(results), folder / "summary.md"
        source = "Written by fixed rules, without AI."
    else:
        draft, cost = draft_with_ai(results, ask)
        path = folder / "summary.ai.md"
        source = f"**AI-written draft** (prompt {PROMPT_VERSION}, cost ${cost:.3f}). An analyst must check it."
        saved = {"prompt": PROMPT_VERSION, "cost": round(cost, 4), "draft": draft}
        (folder / "summary.ai.json").write_text(json.dumps(saved, indent=1) + "\n")
    accepted, rejected = check_draft(draft, results)
    path.write_text(report(case, results, accepted, rejected, source))
    return path, rejected
