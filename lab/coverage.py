import json

from lab.rules import ATTACK, REFERENCE, ROOT, TACTICS, is_unfinished, load_rules, rule_path

ATTACK_VERSION = json.loads((REFERENCE / "attack.json").read_text())["version"]

GAPS = """\
A technique in the table means that one rule catches one way of doing it, tested against synthetic logs. It does not
mean the technique is covered.

- Only five log tables are used. There is no network, DNS, email delivery or cloud resource log, so phishing delivery,
  command and control traffic and attacks on Azure resources are not visible.
- `AADNonInteractiveUserSignInLogs` is not used. Replayed tokens often show up only there.
- `DeviceEvents` is not used, so a tool that opens LSASS from its own code is missed.
- Slow attacks are missed. The brute force, MFA and travel rules look at a day or less.
- Linux, macOS, on-premises Active Directory (Kerberos, DCSync) and lateral movement have no rules at all.
"""


def techniques(rules):
    """Return {technique: [rule names]} for the finished rules."""
    covered = {}
    for name, rule in rules.items():
        if not is_unfinished(name, rule):
            for technique in rule["relevantTechniques"]:
                covered.setdefault(technique, []).append(name)
    return dict(sorted(covered.items()))


def layer(rules):
    return {
        "name": "sentinel-detection-lab",
        "description": "Finished rules only, tested against synthetic logs",
        "domain": "enterprise-attack",
        "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "4.9.0", "layer": "4.5"},
        "techniques": [
            {"techniqueID": technique, "score": len(names), "comment": ", ".join(names)}
            for technique, names in techniques(rules).items()
        ]
        # Without this a sub-technique stays folded away under its parent and the map looks empty.
        + [
            {"techniqueID": parent, "showSubtechniques": True}
            for parent in sorted({t.split(".")[0] for t in techniques(rules) if "." in t})
        ],
        "gradient": {"colors": ["#c6dbef", "#2171b5"], "minValue": 1, "maxValue": 3},
    }


def table(rules):
    lines = ["| Technique | Tactics in the rule | Rule | Status |", "|---|---|---|---|"]
    for name, rule in sorted(rules.items(), key=lambda item: item[1]["relevantTechniques"]):
        path = rule_path(name).relative_to(ROOT)
        for technique in rule["relevantTechniques"]:
            tactics = ", ".join(t for t in rule["tactics"] if t in ATTACK[technique]["tactics"])
            status = "not finished" if is_unfinished(name, rule) else "tested"
            lines.append(f"| {technique} {ATTACK[technique]['name']} | {tactics} | [{name}](../{path}) | {status} |")
    return "\n".join(lines)


def write_all():
    rules = load_rules()
    finished = {name: rule for name, rule in rules.items() if not is_unfinished(name, rule)}
    without = sorted(TACTICS - {tactic for rule in finished.values() for tactic in rule["tactics"]})
    text = (
        "<!-- Written by `python -m lab coverage`. Edit lab/coverage.py instead. -->\n"
        "# ATT&CK coverage\n\n"
        f"{len(finished)} finished rules touch {len(techniques(rules))} of the {len(ATTACK)} techniques and "
        f"sub-techniques in ATT&CK Enterprise v{ATTACK_VERSION}, the version that Sentinel rule files support.\n\n"
        f"{table(rules)}\n\n"
        "To see this on the matrix, open [the ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), "
        "choose Open Existing Layer and upload [attack-layer.json](attack-layer.json).\n\n"
        f"## Gaps\n\nTactics with no finished rule: {', '.join(without)}.\n\n{GAPS}"
    )
    (ROOT / "docs" / "COVERAGE.md").write_text(text)
    (ROOT / "docs" / "attack-layer.json").write_text(json.dumps(layer(rules), indent=1) + "\n")
