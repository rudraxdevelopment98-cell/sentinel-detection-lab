import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent
DETECTIONS = ROOT / "detections"
REFERENCE = Path(__file__).parent / "reference"
TABLES = json.loads((REFERENCE / "tables.json").read_text())
ATTACK = json.loads((REFERENCE / "attack.json").read_text())["techniques"]

# These three are written by the repo owner (docs/MY-PARTS.md). Until their query is filled in,
# the listed fields may be empty and the test runner reports them as unfinished instead of failing.
OWNER_RULES = {"password_spray", "external_inbox_forwarding", "encoded_powershell"}
OWNER_FIELDS = {"query", "severity", "queryFrequency", "queryPeriod", "triggerThreshold"}

# Field names and limits: https://learn.microsoft.com/azure/sentinel/sentinel-analytic-rules-creation
REQUIRED = [
    "id",
    "name",
    "description",
    "severity",
    "status",
    "requiredDataConnectors",
    "queryFrequency",
    "queryPeriod",
    "triggerOperator",
    "triggerThreshold",
    "tactics",
    "relevantTechniques",
    "query",
    "entityMappings",
    "version",
    "kind",
]
OPTIONAL = [
    "tags",
    "eventGroupingSettings",
    "customDetails",
    "alertDetailsOverride",
    "incidentConfiguration",
]
SEVERITIES = {"Informational", "Low", "Medium", "High"}
TACTICS = {tactic for technique in ATTACK.values() for tactic in technique["tactics"]}
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
MINUTES = {"m": 1, "h": 60, "d": 1440}


def load_rules():
    """Return {rule name: rule}. The rule name is the file name without .yaml."""
    rules = {}
    for path in sorted(DETECTIONS.glob("*/*.yaml")):
        if path.stem in rules:
            raise ValueError(f"two rule files are called {path.name}")
        rule = yaml.safe_load(path.read_text())
        rules[path.stem] = rule
    return rules


def rule_path(name):
    return next(DETECTIONS.glob(f"*/{name}.yaml"))


def is_unfinished(name, rule):
    return name in OWNER_RULES and not (rule.get("query") or "").strip()


def to_minutes(timespan):
    match = re.fullmatch(r"(\d+)([mhd])", str(timespan))
    return int(match[1]) * MINUTES[match[2]] if match else None


def is_empty(value):
    return value is None or value == "" or value == []


def check_rule(name, rule):
    """Return a list of problems, empty if the rule is valid."""
    waived = OWNER_FIELDS if is_unfinished(name, rule) else set()
    problems = [f"missing field: {f}" for f in REQUIRED if f not in waived and is_empty(rule.get(f))]
    problems += [f"unknown field: {f}" for f in rule if f not in REQUIRED + OPTIONAL]
    if problems:
        return problems

    def require(condition, message):
        if not condition:
            problems.append(message)

    require(GUID.fullmatch(str(rule["id"])), f"id is not a lowercase GUID: {rule['id']}")
    require(rule["kind"] == "Scheduled", "kind must be Scheduled, the runner does not test NRT rules")
    require(len(rule["name"]) <= 100, "name is longer than 100 characters")
    require(len(rule["description"].strip()) <= 255, "description is longer than 255 characters")
    require(rule["description"].isascii(), "description must be ASCII")
    require(
        rule["description"].startswith(("Identifies", "This query searches for")),
        'description must start with "Identifies" or "This query searches for"',
    )
    require(re.fullmatch(r"\d+\.\d+\.\d+", str(rule["version"])), "version must look like 1.0.0")
    require(rule["triggerOperator"] in ("gt", "lt", "eq"), "triggerOperator must be gt, lt or eq")
    problems += check_attack(rule)
    problems += check_connectors(rule)
    if not waived:
        problems += check_owner_fields(rule)
    return problems


def check_attack(rule):
    problems = [f"unknown tactic: {t}" for t in rule["tactics"] if t not in TACTICS]
    for technique in rule["relevantTechniques"]:
        if technique not in ATTACK:
            problems.append(f"unknown ATT&CK technique: {technique}")
        elif not set(ATTACK[technique]["tactics"]) & set(rule["tactics"]):
            problems.append(f"{technique} does not belong to any tactic listed in the rule")
    return problems


def check_connectors(rule):
    return [
        f"no column reference for table: {table}"
        for connector in rule["requiredDataConnectors"]
        for table in connector["dataTypes"]
        if table not in TABLES
    ]


def check_owner_fields(rule):
    problems = []
    if rule["severity"] not in SEVERITIES:
        problems.append(f"severity must be one of {sorted(SEVERITIES)}")
    threshold = rule["triggerThreshold"]
    if not isinstance(threshold, int) or not 0 <= threshold <= 10000:
        problems.append("triggerThreshold must be a whole number from 0 to 10000")
    if len(rule["query"]) > 10000:
        problems.append("query is longer than 10000 characters")

    frequency, period = to_minutes(rule["queryFrequency"]), to_minutes(rule["queryPeriod"])
    if not frequency or not period:
        problems.append("queryFrequency and queryPeriod must look like 30m, 1h or 2d")
    elif frequency > period:
        problems.append("queryFrequency is longer than queryPeriod, so some logs would never be read")
    elif period > 14 * 1440:
        problems.append("queryPeriod is longer than 14d")
    elif period >= 2 * 1440 and frequency < 60:
        problems.append("queryFrequency must be 1h or more when queryPeriod is 2d or more")
    return problems


def check_header(text):
    """The comment block above the YAML must explain the rule to the next analyst."""
    header = text[: text.index("\nid:")] if "\nid:" in text else ""
    return [
        f"comment block has no '{part}' section"
        for part in ("Logic:", "False positives:", "Tuning:")
        if f"# {part}" not in header
    ]


def validate_all():
    """Return {rule name: problems} for every rule file."""
    rules = load_rules()
    results = {}
    first_use = {}
    for name, rule in rules.items():
        problems = check_rule(name, rule) + check_header(rule_path(name).read_text())
        if rule.get("id") in first_use:
            problems.append(f"same id as {first_use[rule['id']]}")
        first_use.setdefault(rule.get("id"), name)
        for kind in ("attack", "benign"):
            if not (ROOT / "tests" / "data" / name / f"{kind}.json").exists():
                problems.append(f"no test data: tests/data/{name}/{kind}.json")
        results[name] = problems
    return results
