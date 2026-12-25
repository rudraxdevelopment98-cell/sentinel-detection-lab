# Password spray to account takeover

Synthetic data. The rows below are the real output of the queries in [queries](queries), run on the emulator with
`python -m lab investigate password-spray-takeover`. All times are UTC. The analyst picked this up at 09:30.

## Alert

Rule: [legacy_auth_signin](../../detections/initial_access/legacy_auth_signin.yaml), run at 03:00.

<!-- result: alert -->

| row | UserPrincipalName | IPAddress | ClientAppUsed | Location | UserAgent | StartTime | EndTime | SignIns |
|---|---|---|---|---|---|---|---|---|
| Q0-1 | o.hughes@pennine.example | 192.0.2.44 | Authenticated SMTP | RO |  | 2026-03-03 02:33:32 | 2026-03-03 02:33:32 | 1 |

<!-- end -->

## Triage questions

1. Is this a known mail sender, or a person's account? A person's account.
2. Is the address or country normal for this user? No. See Q2: Great Britain the day before, Romania in the alert.
3. Is this one odd sign-in, or one success out of many attempts?
4. Did the attacker get further than SMTP, which can only send mail?
5. Was anything changed or taken?

## Pivots

### 1. What else came from this address?

<!-- result: 01_source_address -->

```kql
// Is this one odd sign-in, or part of something bigger? Everything from the address in the alert.
SigninLogs
| where IPAddress == "192.0.2.44"
| summarize Attempts = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by UserPrincipalName, IPAddress, ClientAppUsed, ResultType
| order by First asc
```

| row | UserPrincipalName | IPAddress | ClientAppUsed | ResultType | Attempts | First | Last |
|---|---|---|---|---|---|---|---|
| Q1-1 | w.green@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:05:26 | 2026-03-03 02:53:16 |
| Q1-2 | t.brown@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:07:01 | 2026-03-03 02:54:42 |
| Q1-3 | g.wright@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:08:26 | 2026-03-03 02:56:31 |
| Q1-4 | y.lopez@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:09:50 | 2026-03-03 02:58:09 |
| Q1-5 | p.novak@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:11:20 | 2026-03-03 02:59:22 |
| Q1-6 | a.patel@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:13:21 | 2026-03-03 03:01:10 |
| Q1-7 | m.oconnor@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 2 | 2026-03-03 02:14:30 | 2026-03-03 03:02:50 |
| Q1-8 | b.jones@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:16:10 | 2026-03-03 02:16:10 |
| Q1-9 | l.chen@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:18:10 | 2026-03-03 02:18:10 |
| Q1-10 | e.kowalski@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:19:15 | 2026-03-03 02:19:15 |
| Q1-11 | i.khan@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:20:57 | 2026-03-03 02:20:57 |
| Q1-12 | d.evans@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:22:42 | 2026-03-03 02:22:42 |
| Q1-13 | s.ahmed@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:24:26 | 2026-03-03 02:24:26 |
| Q1-14 | j.taylor@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:25:37 | 2026-03-03 02:25:37 |
| Q1-15 | u.eze@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:27:32 | 2026-03-03 02:27:32 |
| Q1-16 | z.hall@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:29:03 | 2026-03-03 02:29:03 |
| Q1-17 | f.begum@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:30:29 | 2026-03-03 02:30:29 |
| Q1-18 | r.clarke@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:31:55 | 2026-03-03 02:31:55 |
| Q1-19 | o.hughes@pennine.example | 192.0.2.44 | Authenticated SMTP | 0 | 1 | 2026-03-03 02:33:32 | 2026-03-03 02:33:32 |
| Q1-20 | v.singh@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:35:25 | 2026-03-03 02:35:25 |
| Q1-21 | h.ali@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:36:45 | 2026-03-03 02:36:45 |
| Q1-22 | c.murphy@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:38:43 | 2026-03-03 02:38:43 |
| Q1-23 | k.osei@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:40:09 | 2026-03-03 02:40:09 |
| Q1-24 | n.shah@pennine.example | 192.0.2.44 | Authenticated SMTP | 50126 | 1 | 2026-03-03 02:41:40 | 2026-03-03 02:41:40 |

<!-- end -->

24 accounts were tried, one or two attempts each, about 90 seconds apart. That is a password spray: few guesses per
account, so nobody is locked out. Only o.hughes was accepted (Q1-19). SMTP AUTH was used because it never asks for MFA.

### 2. What did the account do before and after?

<!-- result: 02_account_signins -->

```kql
// What did the account do before and after the alert, and from where?
SigninLogs
| where UserPrincipalName == "o.hughes@pennine.example"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ClientAppUsed, AppDisplayName, ResultType, ResultDescription
| order by TimeGenerated asc
```

| row | TimeGenerated | UserPrincipalName | IPAddress | Location | ClientAppUsed | AppDisplayName | ResultType | ResultDescription |
|---|---|---|---|---|---|---|---|---|
| Q2-1 | 2026-03-02 08:20:38 | o.hughes@pennine.example | 203.0.113.10 | GB | Browser | Office 365 Exchange Online | 0 |  |
| Q2-2 | 2026-03-02 08:23:05 | o.hughes@pennine.example | 203.0.113.10 | GB | Mobile Apps and Desktop clients | Microsoft Teams | 0 |  |
| Q2-3 | 2026-03-03 02:33:32 | o.hughes@pennine.example | 192.0.2.44 | RO | Authenticated SMTP | Office 365 Exchange Online | 0 |  |
| Q2-4 | 2026-03-03 03:05:20 | o.hughes@pennine.example | 192.0.2.61 | RO | Browser | OfficeHome | 50079 | User needs to enroll for multi-factor authentication. |
| Q2-5 | 2026-03-03 03:08:34 | o.hughes@pennine.example | 192.0.2.61 | RO | Browser | OfficeHome | 0 |  |
| Q2-6 | 2026-03-03 03:19:13 | o.hughes@pennine.example | 192.0.2.61 | RO | Browser | Office 365 SharePoint Online | 0 |  |
| Q2-7 | 2026-03-03 08:52:20 | o.hughes@pennine.example | 203.0.113.10 | GB | Browser | Office 365 Exchange Online | 500121 | Authentication failed during strong authentication request. |
| Q2-8 | 2026-03-03 08:53:10 | o.hughes@pennine.example | 203.0.113.10 | GB | Browser | Office 365 Exchange Online | 500121 | Authentication failed during strong authentication request. |
| Q2-9 | 2026-03-03 08:54:21 | o.hughes@pennine.example | 203.0.113.10 | GB | Browser | Office 365 Exchange Online | 500121 | Authentication failed during strong authentication request. |

<!-- end -->

The attacker moved to a browser on a second address, 192.0.2.61. The answer there was 50079, which means the password was
right but the account had no MFA method yet (Q2-4). Three minutes later the sign-in worked (Q2-5). At 08:52 the user came
in from the office address and failed MFA three times (Q2-7 to Q2-9).

### 3. What happened between 50079 and the successful sign-in?

<!-- result: 03_account_changes -->

```kql
// Did anyone change the account, for example its MFA methods or roles?
AuditLogs
| where tostring(InitiatedBy.user.userPrincipalName) == "o.hughes@pennine.example"
    or TargetResources has "o.hughes@pennine.example"
| project TimeGenerated, OperationName, Result, InitiatedBy = tostring(InitiatedBy.user.userPrincipalName),
    IPAddress = tostring(InitiatedBy.user.ipAddress), AdditionalDetails
| order by TimeGenerated asc
```

| row | TimeGenerated | OperationName | Result | InitiatedBy | IPAddress | AdditionalDetails |
|---|---|---|---|---|---|---|
| Q3-1 | 2026-03-03 03:07:12 | User registered security info | success | o.hughes@pennine.example | 192.0.2.61 | [{"key": "AuthenticationMethod", "value": "Authenticator App"}] |

<!-- end -->

The attacker registered their own authenticator app. That explains both the success at 03:08 and the user's failures at
08:52: the prompts go to the attacker's phone.

### 4. What was touched?

<!-- result: 04_data_touched -->

```kql
// What was read or taken from the two addresses?
OfficeActivity
| where ClientIP in ("192.0.2.44", "192.0.2.61")
| project TimeGenerated, UserId, Operation, ClientIP, Site_Url, SourceFileName
| order by TimeGenerated asc
```

| row | TimeGenerated | UserId | Operation | ClientIP | Site_Url | SourceFileName |
|---|---|---|---|---|---|---|
| Q4-1 | 2026-03-03 03:10:50 | o.hughes@pennine.example | MailItemsAccessed | 192.0.2.61 |  |  |
| Q4-2 | 2026-03-03 03:12:16 | o.hughes@pennine.example | MailItemsAccessed | 192.0.2.61 |  |  |
| Q4-3 | 2026-03-03 03:15:16 | o.hughes@pennine.example | MailItemsAccessed | 192.0.2.61 |  |  |
| Q4-4 | 2026-03-03 03:20:20 | o.hughes@pennine.example | FileDownloaded | 192.0.2.61 | https://pennine.example/sites/Finance/ | Supplier bank details.xlsx |
| Q4-5 | 2026-03-03 03:22:23 | o.hughes@pennine.example | FileDownloaded | 192.0.2.61 | https://pennine.example/sites/Finance/ | Payment run February.xlsx |
| Q4-6 | 2026-03-03 03:24:26 | o.hughes@pennine.example | FileDownloaded | 192.0.2.61 | https://pennine.example/sites/Finance/ | Payroll contacts.xlsx |
| Q4-7 | 2026-03-03 03:26:22 | o.hughes@pennine.example | FileDownloaded | 192.0.2.61 | https://pennine.example/sites/Finance/ | Budget 2026.xlsx |

<!-- end -->

Mail was read and four files left the Finance site. The first file name suggests bank details of suppliers. The log
gives names only, so the content must be confirmed with Finance.

### 5. Is anyone else affected?

<!-- result: 05_other_accounts -->

```kql
// Did any other account get past the password check from either address?
SigninLogs
| where IPAddress in ("192.0.2.44", "192.0.2.61")
| where UserPrincipalName != "o.hughes@pennine.example" and ResultType != "50126"
| project TimeGenerated, UserPrincipalName, IPAddress, ResultType
| order by TimeGenerated asc
```

No rows.

<!-- end -->

No other account got past the password check from these two addresses. This does not rule out a third address.

## Timeline

| Time (3 March 2026) | Event | Row |
|---|---|---|
| 02:05 | First password attempt from 192.0.2.44 | Q1-1 |
| 02:33 | Password of o.hughes accepted over SMTP | Q1-19 |
| 03:00 | Alert raised | Q0-1 |
| 03:05 | Browser sign-in from 192.0.2.61 is asked to set up MFA | Q2-4 |
| 03:07 | Attacker registers an authenticator app | Q3-1 |
| 03:08 | Sign-in completes | Q2-5 |
| 03:10 to 03:15 | Mail read | Q4-1 to Q4-3 |
| 03:20 to 03:26 | Four files downloaded from the Finance site | Q4-4 to Q4-7 |
| 08:52 to 08:54 | The real user fails MFA three times | Q2-7 to Q2-9 |

## Verdict

True positive. The password was guessed in a spray and the account was taken over. The MFA method registered from the
attacker's address is the strongest evidence, because a user travelling or on a VPN does not explain it together with
the 24-account pattern from Q1.

## Severity reasoning

TODO (owner): one paragraph.

## Containment

1. Block sign-in for o.hughes, then revoke all sessions. A password reset alone leaves the attacker's tokens working for a time.
2. Remove the authenticator app registered at 03:07, and check for others.
3. Reset the password. Let the user register MFA again in person or on a verified call.
4. Check the mailbox for new forwarding rules and sent mail, since the attacker had access for hours.
5. Tell Finance that supplier bank details may be known, so that any change of payment details is confirmed by phone.
6. Block legacy authentication for all users. This removes the way in, and blocking the two addresses does not.

## Escalation note

> o.hughes was taken over at 03:08 UTC on 3 March after a password spray against 24 accounts from 192.0.2.44. The account
> had no MFA method, and the attacker registered their own at 03:07 from 192.0.2.61. Mail was read and four files were
> downloaded from the Finance site, one named "Supplier bank details.xlsx". No other account was accepted from either
> address. Needed from tier 2: approval to block the account now, a mailbox rule check, and a decision on informing
> Finance and the data protection lead. Not known: what the files contain, and whether mail was sent.

## Detection improvement

The alert came at 03:00 and the takeover at 03:08, so there was time, but nothing showed the second step. Add a rule for
"User registered security info" when the same account has not used that IP address in the previous 14 days. Expected
false positives: new starters who register from home, so join on the account's creation date or on HR onboarding.
