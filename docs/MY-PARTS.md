# Parts for the owner

Everything else runs without these. The tests for them are marked `xfail` with the reason "owner part".

`pytest --runxfail -k <name>` shows the real result. When a part passes, remove its `xfail` mark (or its name from the
list in `tests/test_owner_parts.py`), so that a later mistake fails the build.

`lab/incidents.py` and `lab/generate.py` hold the answers to the data. Look at them afterwards.

## 1 and 2. Three detections, with thresholds and time windows

For each file: fill in the empty fields and the comment block, including at least 20 words on why you chose the threshold
and the window. The entity column in the file must be in your output. Input is the attack and benign JSON in
`tests/data/<rule>/`. The `near_miss` line in the benign file says what must stay quiet. The query must return one row or more
on attack data, naming exactly the entities under `expect`, and none on benign data. The company owns two mail domains:
pennine.example and pennine-logistics.example.

| | Password spray | External inbox forwarding | Encoded PowerShell |
|---|---|---|---|
| File | `detections/credential_access/password_spray.yaml` | `detections/collection/external_inbox_forwarding.yaml` | `detections/execution/encoded_powershell.yaml` |
| Goal | Find the address behind a spray, not a busy office | Find mailboxes that send mail outside the company | Find encoded commands, not every script |
| Table | SigninLogs | OfficeActivity | DeviceProcessEvents |
| Output column | IPAddress | UserId | DeviceName |
| Read first | [summarize](https://learn.microsoft.com/kusto/query/summarize-operator) and [aggregation functions](https://learn.microsoft.com/kusto/query/aggregation-functions) | [parse_json](https://learn.microsoft.com/kusto/query/parse-json-function) and [mv-apply](https://learn.microsoft.com/kusto/query/mv-apply-operator) | [about_PowerShell_exe](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_powershell_exe) and [matches regex](https://learn.microsoft.com/kusto/query/matches-regex-operator) |
| Check | `python -m lab test password_spray` | `python -m lab test external_inbox_forwarding` | `python -m lab test encoded_powershell` |

After each one, run `python -m lab validate` and `python -m lab coverage`.

## 3. Two investigations

| | Business email compromise | Encoded PowerShell |
|---|---|---|
| Folder | `investigations/business-email-compromise/` | `investigations/encoded-powershell/` |
| Goal | Work the alert from first look to handover | The same, on an endpoint |
| Tables | SigninLogs, OfficeActivity | DeviceProcessEvents, SecurityEvent |
| Read first | [Inbox rule alert playbook](https://learn.microsoft.com/defender-xdr/alert-grading-playbook-inbox-manipulation-rules) | [DeviceProcessEvents columns](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Check | `pytest --runxfail -k "investigation and business"` | `pytest --runxfail -k "investigation and encoded"` |

Input: `data.json` and the alert in `README.md`. Output: the filled-in `README.md` and at least three query files.

1. Save each query as `queries/01_name.kql`, `queries/02_name.kql` and so on. Return the account or host in each one,
   because a citation can only prove what is in the row.
2. In `README.md`, write `<!-- result: 01_name -->` and `<!-- end -->` on separate lines where the output should go.
3. Run `python -m lab investigate <case>`. It runs the queries and fills in the output.
4. To include the case in the AI evaluation, add `facts.json` in the same form as the other two cases. Write the facts
   before you look at any summary.

## 4. Severity for all four cases

File: the "Severity reasoning" section in each `investigations/<case>/README.md`. Goal: one paragraph of at least 40 words
that names a severity and defends it. Input: your own reading of the evidence. The severity in a rule file is only
the starting value.

Read first: [severity levels in Sentinel](https://learn.microsoft.com/azure/sentinel/sentinel-analytic-rules-creation#severity).

Check: `pytest --runxfail -k severity`

## Also open

- The three "Owner's decision and reason" lines in [DECISIONS.md](DECISIONS.md)
- The TODO lines in [NOTES.md](NOTES.md)
