"""Write the finished rules as an ARM template. Nothing here talks to Azure."""

import json

from lab.rules import is_unfinished, load_rules

# https://learn.microsoft.com/azure/templates/microsoft.securityinsights/2025-09-01/alertrules
API_VERSION = "2025-09-01"
OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal"}


def iso_duration(timespan):
    """30m, 1h and 2d become PT30M, PT1H and P2D."""
    return ("P" if timespan.endswith("d") else "PT") + timespan.upper()


def resource(rule):
    return {
        "type": "Microsoft.SecurityInsights/alertRules",
        "apiVersion": API_VERSION,
        "name": rule["id"],
        "scope": "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspace'))]",
        "kind": rule["kind"],
        "properties": {
            "displayName": rule["name"],
            "description": rule["description"],
            "severity": rule["severity"],
            # Disabled on arrival. The allow-lists in the queries still hold lab values.
            "enabled": False,
            "query": rule["query"],
            "queryFrequency": iso_duration(rule["queryFrequency"]),
            "queryPeriod": iso_duration(rule["queryPeriod"]),
            "triggerOperator": OPERATORS[rule["triggerOperator"]],
            "triggerThreshold": rule["triggerThreshold"],
            "suppressionEnabled": False,
            "suppressionDuration": "PT1H",
            "tactics": rule["tactics"],
            # The stable API version has no field for sub-techniques, so T1078.004 becomes T1078.
            "techniques": sorted({technique.split(".")[0] for technique in rule["relevantTechniques"]}),
            "entityMappings": rule["entityMappings"],
        },
    }


def template():
    rules = [rule for name, rule in load_rules().items() if not is_unfinished(name, rule)]
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {"workspace": {"type": "string", "metadata": {"description": "Log Analytics workspace name"}}},
        "resources": [resource(rule) for rule in rules],
    }


def write(path):
    data = template()
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")
    return len(data["resources"])
