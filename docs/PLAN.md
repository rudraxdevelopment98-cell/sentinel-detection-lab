# Plan

- [x] 1. Scaffold: layout, rule schema validator, CI
- [x] 2. Log generator: seeded synthetic rows, column names checked against Microsoft's table reference
- [x] 3. Test runner: `python -m lab test` on the Kusto emulator
- [x] 4. Detections: nine of twelve written, three are owner parts
- [x] 5. Coverage: Navigator layer and docs/COVERAGE.md
- [x] 6. Investigations: two written, two are owner parts
- [x] 7. Playbooks for the first two investigations
- [x] 8. Deployment guide
- [x] AI component: summary draft, citation checker, evaluation
- [ ] Clean clone test of the README

Owner parts are tracked in [MY-PARTS.md](MY-PARTS.md).

## Not verified here

- **AI summary with a real model.** No API key was available. The checker, cost limit and refusal handling are tested with
  hand-written answers. Next step: set `ANTHROPIC_API_KEY`, run `python -m lab summarise <case> --ai` for each case and
  then `python -m lab eval-summary`, and put the result in the README.
- **A real Sentinel workspace.** The rules ran on the Kusto emulator only. The ARM template was type-checked with Bicep
  and never deployed. The commands in DEPLOY.md were not run.
- **A free Azure Data Explorer cluster.** The README steps follow the documentation and were not run.
- **Real logs.** Column names come from Microsoft's reference. The values are written to look like real events, and small
  differences in real tenants are likely, above all in the nested fields of `AuditLogs`.
- **The Navigator layer** follows the 4.5 format description. It was not opened in the Navigator website.
- **Apple Silicon.** Microsoft says that the emulator does not support ARM processors.
