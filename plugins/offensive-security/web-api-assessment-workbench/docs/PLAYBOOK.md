# Web & API Assessment Playbook

1. Import traffic or API descriptions (`python3 -m cops web-api inventory --input <file> --format har|openapi|graphql|websocket`).
2. Verify all captured credentials are redacted into `cred://...` references.
3. Run bounded replay or domain assessments (`access-control`, `injection`, `file-handling`, `backend-boundaries`, `workflows`) against explicit `--allowed-hosts` and `--allowed-identities`.
4. Confirm negative controls, retest remediated variants with `--retest`, and verify artifact/transaction cleanup.
