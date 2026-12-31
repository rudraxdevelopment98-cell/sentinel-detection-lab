import json
import os
import urllib.error
import urllib.request

from lab.rules import TABLES


class KustoError(Exception):
    pass


def request(kind, text, now=None):
    """POST to the Kusto REST API. kind is "query" or "mgmt" (commands that start with a dot)."""
    url = os.environ.get("KUSTO_URL", "http://localhost:8080").rstrip("/")
    body = {"db": os.environ.get("KUSTO_DATABASE", "NetDefaultDB"), "csl": text}
    if now:
        # query_now replaces now() and ago(), so rules can be tested against logs with fixed dates.
        body["properties"] = {"Options": {"query_now": now}}
    headers = {"Content-Type": "application/json"}
    if os.environ.get("KUSTO_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["KUSTO_TOKEN"]
    call = urllib.request.Request(f"{url}/v1/rest/{kind}", json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(call, timeout=60) as response:
            table = json.load(response)["Tables"][0]
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")
        try:
            detail = json.loads(detail)["error"]["@message"]
        except (ValueError, KeyError, TypeError):
            pass
        raise KustoError(detail) from error
    except (urllib.error.URLError, OSError) as error:
        raise KustoError(f"cannot reach Kusto at {url}: {error}") from error
    columns = [column["ColumnName"] for column in table["Columns"]]
    return [dict(zip(columns, row, strict=True)) for row in table["Rows"]]


def is_reachable():
    try:
        request("query", "print 1")
        return True
    except KustoError:
        return False


def create_tables():
    for table, columns in TABLES.items():
        schema = ", ".join(f"['{name}']:{kind}" for name, kind in columns.items())
        request("mgmt", f".create-merge table {table} ({schema})")


def load(tables):
    """Replace the contents of all lab tables with the given rows."""
    for table, columns in TABLES.items():
        rows = tables.get(table, [])
        # Kusto drops unknown JSON keys silently, which would hide a typo in the test data.
        unknown = {key for row in rows for key in row} - set(columns)
        if unknown:
            raise ValueError(f"{table} has no column {sorted(unknown)}")
        request("mgmt", f".clear table {table} data")
        if rows:
            request("mgmt", f'.ingest inline into table {table} with (format="multijson") <|\n{json.dumps(rows)}')
    missing = set(tables) - set(TABLES)
    if missing:
        raise ValueError(f"unknown tables: {sorted(missing)}")


def run_rule(rule, now):
    """Run a rule as Sentinel would at `now`: it only sees the last queryPeriod of each table."""
    window = "\n".join(
        f"let {table} = table('{table}') | where TimeGenerated between (ago({rule['queryPeriod']}) .. now());"
        for table in TABLES
        if table in rule["query"]
    )
    return request("query", f"{window}\n{rule['query']}", now)
