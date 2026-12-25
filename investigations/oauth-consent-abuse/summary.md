# Draft summary: oauth-consent-abuse

Written by fixed rules, without AI. Row IDs refer to results.json. Synthetic data.

## Summary

- 2 rows in alert [Q0-1 to Q0-2]
- 5 rows in 01_app_events [Q1-1 to Q1-5]
- 3 rows in 02_app_activity [Q2-1 to Q2-3]
- 3 rows in 03_files_taken [Q3-1 to Q3-3]
- 4 rows in 04_user_signins [Q4-1 to Q4-4]

## Timeline

- 2026-03-09 08:00:51: UserPrincipalName "f.begum@pennine.example", IPAddress "198.51.100.15", Location "GB", ResultType "0", SignIns "2", Last "2026-03-09 08:16:23" [Q4-1]
- 2026-03-09 08:25:16: UserPrincipalName "i.khan@pennine.example", IPAddress "198.51.100.18", Location "GB", ResultType "0", SignIns "2", Last "2026-03-09 08:45:13" [Q4-3]
- 2026-03-10 07:38:25: UserPrincipalName "f.begum@pennine.example", IPAddress "203.0.113.10", Location "GB", ResultType "0", SignIns "2", Last "2026-03-10 07:57:34" [Q4-2]
- 2026-03-10 08:06:39: UserPrincipalName "i.khan@pennine.example", IPAddress "203.0.113.10", Location "GB", ResultType "0", SignIns "2", Last "2026-03-10 08:17:48" [Q4-4]
- 2026-03-10 11:14:00: OperationName "Add service principal", Result "success", UserPrincipalName "f.begum@pennine.example", IPAddress "203.0.113.10", CorrelationId "6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f" [Q1-1]
- 2026-03-10 11:14:01: OperationName "Add delegated permission grant", Result "success", UserPrincipalName "f.begum@pennine.example", IPAddress "203.0.113.10", CorrelationId "6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f" [Q1-2]
- 2026-03-10 11:14:02: UserPrincipalName "f.begum@pennine.example", IPAddress "203.0.113.10", AppName "Document Viewer Pro", AppId "c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10", ConsentType "Principal", RiskyGranted "["Mail.Read", "Files.Read.All"]", CorrelationId "6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f" [Q0-1]
- 2026-03-10 11:14:02: OperationName "Consent to application", Result "success", UserPrincipalName "f.begum@pennine.example", IPAddress "203.0.113.10", CorrelationId "6927c7db-7d3c-4d4d-a5e4-b21a2e5d245f" [Q1-3]
- 2026-03-10 11:19:34: UserId "f.begum@pennine.example", Operation "MailItemsAccessed", ClientIP "192.0.2.90", Events "6", Last "2026-03-10 12:04:24" [Q2-1]
- 2026-03-10 11:41:01: OperationName "Add delegated permission grant", Result "success", UserPrincipalName "i.khan@pennine.example", IPAddress "198.51.100.18", CorrelationId "28bbd8ef-4868-4108-895e-dfe647a7fa61" [Q1-4]
- 2026-03-10 11:41:02: UserPrincipalName "i.khan@pennine.example", IPAddress "198.51.100.18", AppName "Document Viewer Pro", AppId "c2a1b6f4-77de-4b0f-a4c5-0e9d3b1f7a10", ConsentType "Principal", RiskyGranted "["Mail.Read", "Files.Read.All"]", CorrelationId "28bbd8ef-4868-4108-895e-dfe647a7fa61" [Q0-2]
- 2026-03-10 11:41:02: OperationName "Consent to application", Result "success", UserPrincipalName "i.khan@pennine.example", IPAddress "198.51.100.18", CorrelationId "28bbd8ef-4868-4108-895e-dfe647a7fa61" [Q1-5]
- 2026-03-10 11:46:11: UserId "i.khan@pennine.example", Operation "MailItemsAccessed", ClientIP "192.0.2.90", Events "4", Last "2026-03-10 12:12:46" [Q2-2]
- 2026-03-10 12:20:00: UserId "f.begum@pennine.example", Operation "FileDownloaded", ClientIP "192.0.2.90", Events "3", Last "2026-03-10 12:22:00" [Q2-3]
- 2026-03-10 12:20:00: UserId "f.begum@pennine.example", Site_Url "https://pennine.example/sites/Sales/", SourceFileName "Contract - Northgate.docx", ClientIP "192.0.2.90" [Q3-1]
- 2026-03-10 12:21:00: UserId "f.begum@pennine.example", Site_Url "https://pennine.example/sites/Sales/", SourceFileName "Tender pricing 2026.xlsx", ClientIP "192.0.2.90" [Q3-2]
- 2026-03-10 12:22:00: UserId "f.begum@pennine.example", Site_Url "https://pennine.example/sites/Sales/", SourceFileName "Board pack March.pdf", ClientIP "192.0.2.90" [Q3-3]

## Queries that returned nothing

- 05_address_in_signins
