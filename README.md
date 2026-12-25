# sentinel-detection-lab

KQL detection rules for Microsoft Sentinel, kept in Git and tested on every push against synthetic attack and normal logs.
Two worked investigations show how an analyst would handle the alerts.

I am an IT technician in the UK with an MSc in Cyber Security, moving into a SOC analyst role. The aim of this project is to
prove that I have the knowledge, the skill with the tools and the way of thinking that the job needs. It is a personal
lab with invented data, not production experience. It was built with Claude Code:
[docs/AI-USAGE.md](docs/AI-USAGE.md) says who did what.

**Status:** unfinished. Still to be written by me: three detections (password spray, external inbox forwarding, encoded
PowerShell), two investigations (business email compromise, encoded PowerShell) and the severity decision for all four cases.
See [docs/MY-PARTS.md](docs/MY-PARTS.md).

## What is here

- [detections](detections): rules in the Azure-Sentinel YAML format, each with its logic, false positives and tuning
- [investigations](investigations): [password spray to account takeover](investigations/password-spray-takeover/README.md) and
  [OAuth consent abuse](investigations/oauth-consent-abuse/README.md)
- Playbooks for a night shift: [password spray](docs/playbook-password-spray.md), [app consent](docs/playbook-oauth-consent.md)
- [ATT&CK coverage and gaps](docs/COVERAGE.md), [deployment guide](docs/DEPLOY.md), [design decisions](docs/DECISIONS.md)

## Run it

You need Python 3.11 or newer, and Docker on an x86-64 machine. Starting the emulator accepts
[Microsoft's licence terms](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-install) for it. The image is
about 5 GB.

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
```

```bash
docker run -d --name kusto -e ACCEPT_EULA=Y -m 4G -p 127.0.0.1:8080:8080 mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

Wait about 20 seconds for it to start, then:

```bash
python -m lab test
```

```
rule                        attack  benign  result
external_inbox_forwarding   -       -       UNFINISHED
brute_force_success         1       0       PASS
lsass_dump                  2       0       PASS
mfa_fatigue                 1       0       PASS
oauth_app_consent           1       0       PASS
password_spray              -       -       UNFINISHED
security_log_cleared        1       0       PASS
encoded_powershell          -       -       UNFINISHED
impossible_travel           1       0       PASS
legacy_auth_signin          1       0       PASS
new_local_admin             1       0       PASS
privileged_role_assignment  1       0       PASS
```

The numbers are result rows. A rule passes if the attack data gives exactly the expected accounts, hosts or addresses, and the
benign data gives nothing. Each benign set holds a near-miss, such as a home worker on the company VPN for impossible travel.

`python -m lab --help` lists the other commands. `pytest` runs everything, and skips the Kusto tests if the emulator is off.

### Without Docker, or on Apple Silicon

The emulator does not support ARM. Push to a fork and let GitHub Actions run the tests, or use a
[free Azure Data Explorer cluster](https://learn.microsoft.com/azure/data-explorer/start-for-free). I have not tested the
cluster route. Use a new, empty database, because the tests replace the contents of the lab tables.

```bash
export KUSTO_URL=https://<cluster>.<region>.kusto.windows.net KUSTO_DATABASE=<empty database>
```

```bash
export KUSTO_TOKEN=$(az account get-access-token --resource "$KUSTO_URL" --query accessToken -o tsv)
```

## Case summaries

`python -m lab summarise <case>` turns saved query results into a timeline by fixed rules. With `--ai` it asks a model for a
readable draft instead, and rejects each sentence that its cited rows do not support. `python -m lab eval-summary` compares both
with a list of known facts:

```
case                       version                 correct  missed  unsupported  words
password-spray-takeover    rules                   4/8      4       0            696
password-spray-takeover    AI, not run             -        -       -            -
oauth-consent-abuse        rules                   6/7      1       0            265
oauth-consent-abuse        AI, not run             -        -       -            -
business-email-compromise  owner part, unfinished  -        -       -            -
encoded-powershell         owner part, unfinished  -        -       -            -
```

The version without AI makes no unsupported claims because it copies rows. It misses facts that need several rows put
together, and it is long. **Whether AI does better is not known yet**, because it has not been run with a real model.

## What it gets wrong

- The logs are synthetic and I control both sides. A pass means that the logic works as intended, not that the rule is
  quiet or sharp on a real tenant.
- One run of each rule is simulated. Late logs and an attack split across two runs are not tested.
- The emulator accepts some KQL that Sentinel does not. No rule here has run in Sentinel.
- Slow attacks, token replay and tools that never touch the command line are missed. See the
  [gaps](docs/COVERAGE.md#gaps).

MIT licence.
