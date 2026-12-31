# OAuth consent abuse

Synthetic data. The rows below are the real output of the queries in [queries](queries), run on the emulator with
`python -m lab investigate oauth-consent-abuse`. All times are UTC. The analyst picked this up at 15:00.

## Alert

Rule: [oauth_app_consent](../../detections/credential_access/oauth_app_consent.yaml), run at 12:00.

<!-- result: alert -->

| row | TimeGenerated | UserPrincipalName | IPAddress | AppName | AppId | ConsentType | RiskyGranted | CorrelationId |
|---|---|---|---|---|---|---|---|---|
| Q0-1 | 2026-03-10 11:14:02 | f.begum@pennine.example | 203.0.113.10 | Document Viewer Pro | c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10 | Principal | ["Mail.Read", "Files.Read.All"] | 6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f |
| Q0-2 | 2026-03-10 11:41:02 | i.khan@pennine.example | 198.51.100.18 | Document Viewer Pro | c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10 | Principal | ["Mail.Read", "Files.Read.All"] | 28bbd8ef-4868-4108-895e-dfe647a7fa61 |

<!-- end -->

## Triage questions

1. Is the app known and reviewed? It is not on the approved list. The name proves nothing, since anyone can choose it.
2. What can it do? Read all mail and files the user can reach, and keep access with a refresh token (offline_access).
3. Who else consented?
4. Has the app used its access, and from where?
5. Was a password stolen too, or only consent given?

## Pivots

### 1. What was recorded about the app?

<!-- result: 01_app_events -->

```kql
// Everything the directory recorded about this app ID. The display name is chosen by the attacker, so it is not used.
AuditLogs
| where TargetResources has "c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10"
| project TimeGenerated, OperationName, Result, UserPrincipalName = tostring(InitiatedBy.user.userPrincipalName),
    IPAddress = tostring(InitiatedBy.user.ipAddress), CorrelationId
| order by TimeGenerated asc
```

| row | TimeGenerated | OperationName | Result | UserPrincipalName | IPAddress | CorrelationId |
|---|---|---|---|---|---|---|
| Q1-1 | 2026-03-10 11:14:00 | Add service principal | success | f.begum@pennine.example | 203.0.113.10 | 6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f |
| Q1-2 | 2026-03-10 11:14:01 | Add delegated permission grant | success | f.begum@pennine.example | 203.0.113.10 | 6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f |
| Q1-3 | 2026-03-10 11:14:02 | Consent to application | success | f.begum@pennine.example | 203.0.113.10 | 6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f |
| Q1-4 | 2026-03-10 11:41:01 | Add delegated permission grant | success | i.khan@pennine.example | 198.51.100.18 | 28bbd8ef-4868-4108-895e-dfe647a7fa61 |
| Q1-5 | 2026-03-10 11:41:02 | Consent to application | success | i.khan@pennine.example | 198.51.100.18 | 28bbd8ef-4868-4108-895e-dfe647a7fa61 |

<!-- end -->

"Add service principal" at 11:14 (Q1-1) means that the app was new to this tenant. Two users consented, 27 minutes apart.
Two people finding the same unknown app in half an hour suggests a link that was sent to several people.

### 2. What did the app do?

<!-- result: 02_app_activity -->

```kql
// What did the app do with the access, and from where?
OfficeActivity
| where ClientAppId == "c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10"
| summarize Events = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by UserId, Operation, ClientIP
| order by First asc
```

| row | UserId | Operation | ClientIP | Events | First | Last |
|---|---|---|---|---|---|---|
| Q2-1 | f.begum@pennine.example | MailItemsAccessed | 192.0.2.90 | 6 | 2026-03-10 11:19:34 | 2026-03-10 12:04:24 |
| Q2-2 | i.khan@pennine.example | MailItemsAccessed | 192.0.2.90 | 4 | 2026-03-10 11:46:11 | 2026-03-10 12:12:46 |
| Q2-3 | f.begum@pennine.example | FileDownloaded | 192.0.2.90 | 3 | 2026-03-10 12:20:00 | 2026-03-10 12:22:00 |

<!-- end -->

It read both mailboxes within minutes, and always from 192.0.2.90. The users themselves were on other addresses, so this
was a server acting with their permission.

### 3. Which files left?

<!-- result: 03_files_taken -->

```kql
// Which files left?
OfficeActivity
| where ClientAppId == "c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10" and Operation == "FileDownloaded"
| project TimeGenerated, UserId, Site_Url, SourceFileName, ClientIP
| order by TimeGenerated asc
```

| row | TimeGenerated | UserId | Site_Url | SourceFileName | ClientIP |
|---|---|---|---|---|---|
| Q3-1 | 2026-03-10 12:20:00 | f.begum@pennine.example | https://pennine.example/sites/Sales/ | Contract - Northgate.docx | 192.0.2.90 |
| Q3-2 | 2026-03-10 12:21:00 | f.begum@pennine.example | https://pennine.example/sites/Sales/ | Tender pricing 2026.xlsx | 192.0.2.90 |
| Q3-3 | 2026-03-10 12:22:00 | f.begum@pennine.example | https://pennine.example/sites/Sales/ | Board pack March.pdf | 192.0.2.90 |

<!-- end -->

### 4. Was a password stolen as well?

<!-- result: 04_user_signins -->

```kql
// Was a password stolen as well? Look for sign-ins by these users that are not from their usual addresses.
SigninLogs
| where UserPrincipalName in ("f.begum@pennine.example", "i.khan@pennine.example")
| summarize SignIns = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by UserPrincipalName, IPAddress, Location, ResultType
| order by UserPrincipalName asc, First asc
```

| row | UserPrincipalName | IPAddress | Location | ResultType | SignIns | First | Last |
|---|---|---|---|---|---|---|---|
| Q4-1 | f.begum@pennine.example | 198.51.100.15 | GB | 0 | 2 | 2026-03-09 08:00:51 | 2026-03-09 08:16:23 |
| Q4-2 | f.begum@pennine.example | 203.0.113.10 | GB | 0 | 2 | 2026-03-10 07:38:25 | 2026-03-10 07:57:34 |
| Q4-3 | i.khan@pennine.example | 198.51.100.18 | GB | 0 | 2 | 2026-03-09 08:25:16 | 2026-03-09 08:45:13 |
| Q4-4 | i.khan@pennine.example | 203.0.113.10 | GB | 0 | 2 | 2026-03-10 08:06:39 | 2026-03-10 08:17:48 |

<!-- end -->

All sign-ins were from the office or the users' home addresses, with no failures. i.khan consented from 198.51.100.18,
the same home address as the day before (Q4-3).

### 5. Did the app's address sign in as anyone?

<!-- result: 05_address_in_signins -->

```kql
// Did the address used by the app also sign in to any account?
SigninLogs
| where IPAddress == "192.0.2.90"
| project TimeGenerated, UserPrincipalName, ResultType
```

No rows.

<!-- end -->

No. The attacker holds tokens and not passwords. This decides the containment steps below.

## Timeline

| Time (10 March 2026) | Event | Row |
|---|---|---|
| 11:14 | f.begum consents to "Document Viewer Pro" | Q1-1 to Q1-3 |
| 11:19 | The app starts to read the mailbox of f.begum | Q2-1 |
| 11:41 | i.khan consents | Q1-4, Q1-5 |
| 11:46 | The app starts to read the mailbox of i.khan | Q2-2 |
| 12:00 | Alert raised | Q0-1, Q0-2 |
| 12:12 | Last mailbox access in the logs | Q2-2 |
| 12:20 to 12:22 | Three files downloaded from the Sales site as f.begum | Q3-1 to Q3-3 |

## Verdict

True positive. An unreviewed app received lasting access from two users, and used it within minutes from an address that
neither user has signed in from. How the users got the link is not known, because this lab has no email logs.

## Severity reasoning

TODO (owner): one paragraph.

## Containment

1. Disable sign-in for the app's service principal. This stops both users' grants at once.
2. Delete the delegated permission grants, then revoke the sessions of f.begum and i.khan.
3. Do not stop at a password reset. The app has its own refresh token and would keep its access.
4. Search for the consent link in email and Teams, remove it, and ask who else clicked.
5. Restrict user consent to verified publishers and low-risk permissions, with admin approval for the rest.

## Escalation note

> Two users, f.begum (11:14 UTC) and i.khan (11:41 UTC), gave the app "Document Viewer Pro"
> (c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10) access to mail and files on 10 March. The app read both mailboxes from 192.0.2.90
> and downloaded three files from the Sales site, including "Tender pricing 2026.xlsx". There is no sign that
> passwords were stolen. Needed from tier 2: approval to disable the service principal for the whole tenant, a search for
> the link in email, and a decision on informing Sales. Not known: which messages were read, and where the link came from.

## Detection improvement

The rule fires on consent, but does not show whether the access was used. Join the app ID to `OfficeActivity.ClientAppId`
and raise a second, higher-priority alert when a newly approved app reads mail from an address that the consenting user
has never used. Expected false positives: genuine cloud apps, which also run on their own servers, so this needs the
same approved-app list.
