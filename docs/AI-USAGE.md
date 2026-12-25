# How AI was used

## Building the project

Claude Code, directed by the owner's written brief, produced everything in the repo so far: the Python code, nine detections, the
synthetic data, two investigations, the playbooks, the tests and the documents.

Written or changed by the owner so far: the brief, and the answers in [NOTES.md](NOTES.md). The parts reserved for the
owner are in [MY-PARTS.md](MY-PARTS.md) and are not finished.

Rejected by the owner, and why: nothing recorded yet.

## How the output was checked

- Column names, rule fields, ATT&CK IDs and the ARM format were taken from Microsoft and MITRE sources, not from memory.
- Every finished rule runs on the Kusto emulator, on each push, against attack and near-miss data.
- Each rule is also weakened on purpose, to prove that its near-miss would fire. This found a real mistake: the first
  VPN near-miss was under the distance limit of the impossible travel rule, so it tested nothing.
- Query output in the investigations is inserted by a command, and a test compares it with a fresh run.

What this does not check: the logs, the rules and the tests have the same author. Passing means that they agree with
each other, not that the rules work on real logs.

## AI inside the tool

`python -m lab summarise <case> --ai` sends the saved query results of one case to the Anthropic API and gets back a
draft. It is off by default and no alert depends on it. The data here is synthetic. Do not send real logs
without your organisation's approval.

- Prompt: [summary_v1.md](../lab/prompts/summary_v1.md). A changed prompt gets a new version number.
- Limits: 120 seconds, no retries, and a stop before the call if it could cost more than $0.25.
- Each sentence must cite rows. The checker looks up every account, address, time, file name and number in those rows,
  and rejects verdicts. Rejected sentences are listed in the report.
- The checker cannot see a wrong verb, a wrong order of events or a number written as a word.

**Not measured yet.** No API key was available when this was built, so there is no real model output in the repo. The
model answers in `tests/fixtures` are written by hand to test the checker. `python -m lab eval-summary` shows "AI, not run"
until someone runs `summarise --ai`.
