"""Compare the summaries with a hand-made list of facts: investigations/<case>/facts.json.

A fact counts as correct when one accepted sentence contains all its "mentions" and cites every row of
one of its "rows" alternatives.
"""

import json

from lab import summarise
from lab.incidents import CASES as CASE_NAMES
from lab.investigate import CASES


def states(sentence, fact):
    text = sentence["text"].lower()
    cited = set(sentence["rows"])
    return all(word.lower() in text for word in fact["mentions"]) and any(set(rows) <= cited for rows in fact["rows"])


def score(draft, results, facts):
    accepted, rejected = summarise.check_draft(draft, results)
    sentences = accepted["timeline"] + accepted["summary"]
    correct = sum(any(states(sentence, fact) for sentence in sentences) for fact in facts)
    return {
        "correct": f"{correct}/{len(facts)}",
        "missed": len(facts) - correct,
        "unsupported": len(rejected),
        "words": sum(len(sentence["text"].split()) for sentence in sentences),
    }


def evaluate():
    table = []
    empty = {"correct": "-", "missed": "-", "unsupported": "-", "words": "-"}
    for case in CASE_NAMES:
        folder = CASES / case
        if not (folder / "facts.json").exists() or not (folder / "results.json").exists():
            table.append({"case": case, "version": "owner part, unfinished", **empty})
            continue
        facts = json.loads((folder / "facts.json").read_text())
        results = summarise.load_results(case)
        table.append({"case": case, "version": "rules", **score(summarise.draft_from_rules(results), results, facts)})
        saved = folder / "summary.ai.json"
        if saved.exists():
            draft = json.loads(saved.read_text())["draft"]
            table.append({"case": case, "version": "AI", **score(draft, results, facts)})
        else:
            table.append({"case": case, "version": "AI, not run", **empty})
    return table
