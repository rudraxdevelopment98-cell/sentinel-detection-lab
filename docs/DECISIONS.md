# Decisions

Three design choices, each with a working default. The owner confirms or changes them.

## 1. How test data is stored

| Option | For | Against |
|---|---|---|
| Generate on each run | No large files in Git | A reviewer cannot read the data without running code, and a generator change alters tests silently |
| Commit JSON only | Easy to read | Hard to change: every row is edited by hand |
| **Generate, then commit the JSON (default)** | Readable, and a change shows up as a diff | About 1 MB in Git, and a test must check that both match |

Owner's decision and reason:

## 2. How strict a test pass is

| Option | For | Against |
|---|---|---|
| Any hit on attack data | Simple | A rule that returns every user also passes |
| **The exact expected accounts, hosts or addresses (default)** | Catches a rule that fires for the wrong reason | The rule must return the entity columns named in its file |
| The exact full output rows | Strictest | Every harmless change to a query breaks its test |

Owner's decision and reason:

## 3. How time windows are tested

| Option | For | Against |
|---|---|---|
| Dates relative to the current time | Works with any Kusto endpoint | The data differs on every run, so results cannot be compared or committed |
| **Fixed dates, with `query_now` set for each query (default)** | Same result every day, and `ago()` works unchanged in the rules | Relies on a Kusto request option, so the queries cannot be pasted into a portal against this data as they are |
| Fixed dates, with no `ago()` in rules | Nothing special needed | Rules would differ from the ones that run in Sentinel |

The runner also cuts each table to `queryPeriod` before the rule runs, as Sentinel does. It simulates one scheduled
run, not a series of them.

Owner's decision and reason:
