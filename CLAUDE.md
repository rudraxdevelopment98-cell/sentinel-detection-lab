# sentinel-detection-lab

KQL analytics rules for Microsoft Sentinel, tested against synthetic logs. Progress is in docs/PLAN.md.

## Commands

- Setup: `pip install -e '.[dev]'`, add `ai` to the extras for the optional AI summary
- Emulator: `docker run -d --name kusto -e ACCEPT_EULA=Y -m 4G -p 127.0.0.1:8080:8080 mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest`
- Rules: `python -m lab validate`, `python -m lab test [rule ...]`
- Checks before a commit: `ruff check . && ruff format --check . && pytest`
- Generated files, never edited by hand: `python -m lab generate` (test and case data), `python -m lab coverage`,
  `python -m lab investigate <case>`, `python -m lab summarise <case>`

## Layout

- `detections/<tactic>/<rule>.yaml`: Sentinel rule schema. The file name is the rule name everywhere else.
- `tests/data/<rule>/{attack,benign}.json`: written by `lab/generate.py`. `now` is the time the rule runs at.
- `lab/`: Python. `lab/reference/` is built from Microsoft and MITRE sources by `scripts/refresh_reference.py`.
- `investigations/<case>/`: data, queries, saved results and the write-up
- `docs/`: PLAN, NOTES, DECISIONS, MY-PARTS, COVERAGE, DEPLOY, AI-USAGE and the playbooks

## Rules for working here

- The parts in docs/MY-PARTS.md belong to the owner. Do not write, complete or hint at them anywhere, including in
  comments, docs, tests and commit messages. If asked for help, explain the concept with a different example.
- One milestone at a time: code, tests, run, commit, push.
- Check official documentation before relying on an API, a table column or a permission name.
- Something that could not be run goes under "Not verified here" in docs/PLAN.md. Never mark it as passing.
- No invented results. Every number in the README comes from a command in the README.
- Synthetic data is called synthetic. No secrets in the repo.
- Plain functions first. No class, option or dependency until something needs it. Comments say why.
- No banner comments, emoji or marketing words. No new documents beyond the ones listed above and GEMINI.md (handover).
- AI only drafts summaries. It is off by default, and rules decide every alert.
- Keep docs/AI-USAGE.md true. Never claim that the owner wrote something that was generated.
- Do not deploy anything to Azure.
