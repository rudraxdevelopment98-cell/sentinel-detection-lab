# Deploying the rules to a real Sentinel workspace

Not tested by this project. The template was type-checked with the Bicep compiler, and has never been sent to Azure.
Use a test tenant and never an employer's tenant without permission.

## Before you start: cost

- Sentinel is billed by the amount of data ingested. The first 10 GB a day is free for the first 31 days on a new
  workspace ([billing](https://learn.microsoft.com/azure/sentinel/billing)). After that, it costs money for as long as
  data arrives, whether or not a rule fires.
- Office 365 audit logs are free to ingest. Sign-in logs, raw Defender tables and Windows security events are not.
- Sending `SigninLogs` to Sentinel needs a Microsoft Entra ID P1 or P2 licence. `DeviceProcessEvents` needs Defender for
  Endpoint devices and the Defender XDR connector.
- Create a budget with an email alert before you connect any data. A daily cap on the workspace also helps, but when it is
  reached collection stops and the rules see nothing.

## 1. Prepare

You need a Log Analytics workspace with Sentinel enabled
([quickstart](https://learn.microsoft.com/azure/sentinel/quickstart-onboard)) and the **Microsoft Sentinel Contributor**
role on its resource group. New workspaces are managed in the Defender portal. Support for Sentinel in the Azure
portal ends after 31 March 2027 ([announcement](https://learn.microsoft.com/azure/sentinel/whats-new)).

Connect only the sources you want to test. A rule for a table that does not exist yet can be refused by the API.

| Connector | Table | Rules |
|---|---|---|
| Microsoft Entra ID | SigninLogs, AuditLogs | sign-in, role and consent rules |
| Windows Security Events via AMA | SecurityEvent | new local admin, log cleared |
| Microsoft 365 | OfficeActivity | inbox forwarding |
| Microsoft Defender XDR | DeviceProcessEvents | LSASS dump, encoded PowerShell |

## 2. Replace the lab values

Some rules hold allow-lists with invented values. Change these first, or the exclusions do nothing:

- `impossible_travel`: `CorporateEgress`
- `legacy_auth_signin`: `KnownSenders`
- `oauth_app_consent`: `ApprovedApps`
- `security_log_cleared`: `ImageBuild`

## 3. Export and deploy

Write the finished rules to `build/sentinel-rules.json`. Every rule arrives disabled.

```bash
python -m lab export-arm
```

Preview the change. This creates nothing.

```bash
az deployment group what-if --resource-group <group> --template-file build/sentinel-rules.json --parameters workspace=<workspace>
```

Deploy.

```bash
az deployment group create --resource-group <group> --template-file build/sentinel-rules.json --parameters workspace=<workspace>
```

The stable API version has no field for sub-techniques, so T1078.004 shows as T1078 in the portal.

## 4. Switch on

Run each query by hand in the Logs page over the last seven days first. If it returns more than an analyst can read in a
day, tune it before you enable the rule.

## 5. Teardown

1. Disconnect the data connectors, so that nothing new is ingested.
2. Delete the analytics rules.
3. Remove Sentinel from the workspace under Settings
   ([steps](https://learn.microsoft.com/azure/sentinel/offboard)).
4. Delete the resource group, if it was made only for this test. This cannot be undone.
5. Check Cost Management two days later. Billing data arrives late.
