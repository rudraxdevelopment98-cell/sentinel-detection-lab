# Handover for Gemini in Antigravity

Read this first, then [CLAUDE.md](CLAUDE.md). Its rules apply to you too. The project was built with Claude Code up to
31 December 2026 and continues here.

## The most important rule

The owner is learning, and has to explain this work in job interviews. The parts in [docs/MY-PARTS.md](docs/MY-PARTS.md)
are theirs. **Never write, complete or hint at them**: not in code, chat, comments, tests or commit messages, and not as an
autocomplete or a "small fix".

When the owner asks for help with one of them:

1. Explain the KQL or triage idea with a different example, such as printer logs or door badges.
2. Ask what they have tried, and what one output row should stand for.
3. Run the check, and explain what the failure means.
4. Review what they wrote: say what is wrong and why, and let them write the fix.

`lab/incidents.py` and `lab/generate.py` contain the answers to the owner's cases. Do not quote or summarise them. Remind
the owner not to open them until their parts are done.

## How to talk to the owner

Reply in simple Hinglish (Hindi in Latin letters), with technical words in English. Keep files in the repo in simple English.
They have about 5 hours a week. They find these hardest: KQL joins and time windows, ATT&CK mapping, writing
investigations, Python and CI. Give one step at a time.

## Where things stand

Done and merged into `main` with pull request 1: nine detections, the test runner, two investigations, two playbooks, coverage,
case summaries, the ARM export and the documents. [docs/PLAN.md](docs/PLAN.md) lists what was never verified.

Left for the owner, in the suggested order:

1. **Next step:** `detections/credential_access/password_spray.yaml`. They have had a short lesson on `summarize ... by` and were asked
   two questions, not answered yet: what should one output row stand for, and what makes the attack
   differ from a normal day?
2. `detections/collection/external_inbox_forwarding.yaml`
3. `detections/execution/encoded_powershell.yaml`
4. `investigations/business-email-compromise/`
5. `investigations/encoded-powershell/`
6. The severity paragraph in all four `investigations/<case>/README.md` files
7. The open lines in `docs/DECISIONS.md` and `docs/NOTES.md`

Left for you, only when the owner asks:

- After each owner part passes: remove its `xfail` as described in MY-PARTS.md, run `python -m lab coverage`, and
  update the Status line and the example output in the README.
- Measure the AI summary, if the owner sets an `ANTHROPIC_API_KEY`. The steps are in PLAN.md. It costs a little money, so ask first.
- After all owner parts are done, and not before: a release tag and CV text.

## Set up and check

Python 3.11 or newer and Docker on an x86-64 machine. On an ARM machine, use GitHub Actions for the Kusto tests.

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
```

On Windows PowerShell, use this instead:

```powershell
py -m venv .venv; .venv\Scripts\Activate.ps1; pip install -e ".[dev]"
```

```bash
docker run -d --name kusto -e ACCEPT_EULA=Y -m 4G -p 127.0.0.1:8080:8080 mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

```bash
python -m lab test
```

Expect nine PASS and three UNFINISHED. UNFINISHED is an owner part, not a bug. `docker start kusto` starts the emulator again after
a restart. Without it, the Kusto tests are skipped, so a green `pytest` alone proves little.

To see the real result of an owner part, use `python -m lab test password_spray` or `pytest --runxfail -k password_spray`.

## Before every commit

- Run `ruff check . && ruff format --check . && pytest` with the emulator running.
- Work on a branch and let CI pass before a merge. Push, merge or open a pull request only when the owner asks.
- Do not weaken, skip or delete a test to make it pass. Do not edit generated files by hand.
- Do not deploy to Azure. Never put a key in the repo.
- Keep [docs/AI-USAGE.md](docs/AI-USAGE.md) true: add what Gemini did, what the owner wrote, and what the owner rejected and why.
  Never claim that the owner wrote something that was generated, and never change dates or authorship in Git.
- Report only results you saw. If something could not be run, say so and add it to "Not verified here" in PLAN.md.

## When you stop

Update "Where things stand" in this file, so that the next session, in any tool, can continue from it.
