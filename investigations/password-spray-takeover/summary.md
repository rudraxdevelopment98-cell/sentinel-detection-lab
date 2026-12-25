# Draft summary: password-spray-takeover

Written by fixed rules, without AI. Row IDs refer to results.json. Synthetic data.

## Summary

- 1 rows in alert [Q0-1]
- 24 rows in 01_source_address [Q1-1 to Q1-24]
- 9 rows in 02_account_signins [Q2-1 to Q2-9]
- 1 rows in 03_account_changes [Q3-1]
- 7 rows in 04_data_touched [Q4-1 to Q4-7]

## Timeline

- 2026-03-02 08:20:38: UserPrincipalName "o.hughes@pennine.example", IPAddress "203.0.113.10", Location "GB", ClientAppUsed "Browser", AppDisplayName "Office 365 Exchange Online", ResultType "0" [Q2-1]
- 2026-03-02 08:23:05: UserPrincipalName "o.hughes@pennine.example", IPAddress "203.0.113.10", Location "GB", ClientAppUsed "Mobile Apps and Desktop clients", AppDisplayName "Microsoft Teams", ResultType "0" [Q2-2]
- 2026-03-03 02:05:26: UserPrincipalName "w.green@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 02:53:16" [Q1-1]
- 2026-03-03 02:07:01: UserPrincipalName "t.brown@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 02:54:42" [Q1-2]
- 2026-03-03 02:08:26: UserPrincipalName "g.wright@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 02:56:31" [Q1-3]
- 2026-03-03 02:09:50: UserPrincipalName "y.lopez@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 02:58:09" [Q1-4]
- 2026-03-03 02:11:20: UserPrincipalName "p.novak@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 02:59:22" [Q1-5]
- 2026-03-03 02:13:21: UserPrincipalName "a.patel@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 03:01:10" [Q1-6]
- 2026-03-03 02:14:30: UserPrincipalName "m.oconnor@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "2", Last "2026-03-03 03:02:50" [Q1-7]
- 2026-03-03 02:16:10: UserPrincipalName "b.jones@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:16:10" [Q1-8]
- 2026-03-03 02:18:10: UserPrincipalName "l.chen@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:18:10" [Q1-9]
- 2026-03-03 02:19:15: UserPrincipalName "e.kowalski@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:19:15" [Q1-10]
- 2026-03-03 02:20:57: UserPrincipalName "i.khan@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:20:57" [Q1-11]
- 2026-03-03 02:22:42: UserPrincipalName "d.evans@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:22:42" [Q1-12]
- 2026-03-03 02:24:26: UserPrincipalName "s.ahmed@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:24:26" [Q1-13]
- 2026-03-03 02:25:37: UserPrincipalName "j.taylor@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:25:37" [Q1-14]
- 2026-03-03 02:27:32: UserPrincipalName "u.eze@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:27:32" [Q1-15]
- 2026-03-03 02:29:03: UserPrincipalName "z.hall@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:29:03" [Q1-16]
- 2026-03-03 02:30:29: UserPrincipalName "f.begum@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:30:29" [Q1-17]
- 2026-03-03 02:31:55: UserPrincipalName "r.clarke@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:31:55" [Q1-18]
- 2026-03-03 02:33:32: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", Location "RO", EndTime "2026-03-03 02:33:32", SignIns "1" [Q0-1]
- 2026-03-03 02:33:32: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "0", Attempts "1", Last "2026-03-03 02:33:32" [Q1-19]
- 2026-03-03 02:33:32: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.44", Location "RO", ClientAppUsed "Authenticated SMTP", AppDisplayName "Office 365 Exchange Online", ResultType "0" [Q2-3]
- 2026-03-03 02:35:25: UserPrincipalName "v.singh@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:35:25" [Q1-20]
- 2026-03-03 02:36:45: UserPrincipalName "h.ali@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:36:45" [Q1-21]
- 2026-03-03 02:38:43: UserPrincipalName "c.murphy@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:38:43" [Q1-22]
- 2026-03-03 02:40:09: UserPrincipalName "k.osei@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:40:09" [Q1-23]
- 2026-03-03 02:41:40: UserPrincipalName "n.shah@pennine.example", IPAddress "192.0.2.44", ClientAppUsed "Authenticated SMTP", ResultType "50126", Attempts "1", Last "2026-03-03 02:41:40" [Q1-24]
- 2026-03-03 03:05:20: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.61", Location "RO", ClientAppUsed "Browser", AppDisplayName "OfficeHome", ResultType "50079", ResultDescription "User needs to enroll for multi-factor authentication." [Q2-4]
- 2026-03-03 03:07:12: OperationName "User registered security info", Result "success", InitiatedBy "o.hughes@pennine.example", IPAddress "192.0.2.61", AdditionalDetails "[{"key": "AuthenticationMethod", "value": "Authenticator App"}]" [Q3-1]
- 2026-03-03 03:08:34: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.61", Location "RO", ClientAppUsed "Browser", AppDisplayName "OfficeHome", ResultType "0" [Q2-5]
- 2026-03-03 03:10:50: UserId "o.hughes@pennine.example", Operation "MailItemsAccessed", ClientIP "192.0.2.61" [Q4-1]
- 2026-03-03 03:12:16: UserId "o.hughes@pennine.example", Operation "MailItemsAccessed", ClientIP "192.0.2.61" [Q4-2]
- 2026-03-03 03:15:16: UserId "o.hughes@pennine.example", Operation "MailItemsAccessed", ClientIP "192.0.2.61" [Q4-3]
- 2026-03-03 03:19:13: UserPrincipalName "o.hughes@pennine.example", IPAddress "192.0.2.61", Location "RO", ClientAppUsed "Browser", AppDisplayName "Office 365 SharePoint Online", ResultType "0" [Q2-6]
- 2026-03-03 03:20:20: UserId "o.hughes@pennine.example", Operation "FileDownloaded", ClientIP "192.0.2.61", Site_Url "https://pennine.example/sites/Finance/", SourceFileName "Supplier bank details.xlsx" [Q4-4]
- 2026-03-03 03:22:23: UserId "o.hughes@pennine.example", Operation "FileDownloaded", ClientIP "192.0.2.61", Site_Url "https://pennine.example/sites/Finance/", SourceFileName "Payment run February.xlsx" [Q4-5]
- 2026-03-03 03:24:26: UserId "o.hughes@pennine.example", Operation "FileDownloaded", ClientIP "192.0.2.61", Site_Url "https://pennine.example/sites/Finance/", SourceFileName "Payroll contacts.xlsx" [Q4-6]
- 2026-03-03 03:26:22: UserId "o.hughes@pennine.example", Operation "FileDownloaded", ClientIP "192.0.2.61", Site_Url "https://pennine.example/sites/Finance/", SourceFileName "Budget 2026.xlsx" [Q4-7]
- 2026-03-03 08:52:20: UserPrincipalName "o.hughes@pennine.example", IPAddress "203.0.113.10", Location "GB", ClientAppUsed "Browser", AppDisplayName "Office 365 Exchange Online", ResultType "500121", ResultDescription "Authentication failed during strong authentication request." [Q2-7]
- 2026-03-03 08:53:10: UserPrincipalName "o.hughes@pennine.example", IPAddress "203.0.113.10", Location "GB", ClientAppUsed "Browser", AppDisplayName "Office 365 Exchange Online", ResultType "500121", ResultDescription "Authentication failed during strong authentication request." [Q2-8]
- 2026-03-03 08:54:21: UserPrincipalName "o.hughes@pennine.example", IPAddress "203.0.113.10", Location "GB", ClientAppUsed "Browser", AppDisplayName "Office 365 Exchange Online", ResultType "500121", ResultDescription "Authentication failed during strong authentication request." [Q2-9]

## Queries that returned nothing

- 05_other_accounts
