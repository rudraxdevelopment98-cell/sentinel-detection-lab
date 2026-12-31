"""Rebuild lab/reference/ from Microsoft's table reference and MITRE's ATT&CK data.

Run by hand when either source changes: python scripts/refresh_reference.py
"""

import html
import json
import re
import urllib.request
from pathlib import Path

TABLES = ["SigninLogs", "AuditLogs", "SecurityEvent", "DeviceProcessEvents", "OfficeActivity"]
TABLE_URL = "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/"
# The Sentinel rule schema documents support for ATT&CK v16, so newer IDs would be rejected there.
ATTACK_VERSION = "16.1"
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
)
OUT = Path(__file__).parent.parent / "lab" / "reference"


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read().decode("utf-8")


def table_columns(page):
    columns = {}
    for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip() for c in re.findall(r"<td.*?>(.*?)</td>", row, re.S)]
        if len(cells) == 3 and re.fullmatch(r"\w+", cells[0]) and re.fullmatch(r"[a-z]+", cells[1]):
            columns[cells[0]] = cells[1]
    return columns


def attack_techniques(bundle):
    techniques = {}
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        technique_id = next(r["external_id"] for r in obj["external_references"] if r["source_name"] == "mitre-attack")
        # "defense-evasion" in STIX is "DefenseEvasion" in Sentinel rule files.
        tactics = [
            "".join(word.capitalize() for word in phase["phase_name"].split("-")) for phase in obj["kill_chain_phases"]
        ]
        techniques[technique_id] = {"name": obj["name"], "tactics": tactics}
    return dict(sorted(techniques.items()))


def write(name, data):
    (OUT / name).write_text(json.dumps(data, indent=1) + "\n")


if __name__ == "__main__":
    write("tables.json", {t: table_columns(fetch(TABLE_URL + t.lower())) for t in TABLES})
    write(
        "attack.json",
        {"version": ATTACK_VERSION, "techniques": attack_techniques(json.loads(fetch(ATTACK_URL)))},
    )
