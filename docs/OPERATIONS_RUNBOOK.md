# Operations runbook

## Daily health check (after 06:00 UTC replay)
1. **Check local services and timer:**
   ```bash
   systemctl --user is-active \
     cymbal-demoverse-control-center.service \
     cymbal-noise-engine.service \
     cymbal-case-lifecycle.timer
   systemctl --user list-timers cymbal-case-lifecycle.timer --no-pager
   ```
2. **Check SOAR playbook health (target: 0 Cymbal failures):**
   ```bash
   source config/env
   export PYTHONPATH="$PYTHONPATH:$(pwd)/soar"
   ~/.venvs/secops_sdk/bin/python3 soar/ops/failing_playbooks.py 2
   ```
3. **Verify Okta once-per-case gating and conditional intake:**
   ```bash
   ~/.venvs/secops_sdk/bin/python3 soar/ops/check_once.py "$(date -u +%Y-%m-%d)T06:00:00Z"
   ```
4. **Review Case Lifecycle Manager log:**
   ```bash
   tail -n 40 /tmp/cymbal_case_lifecycle.log
   ```

## Manual replay via Control Center API
```bash
curl -s -X POST http://localhost:8787/api/replay \
  -H 'Content-Type: application/json' \
  -d '{"use_cases": ["EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"], "cycle": "cycle_01", "mode": "events_and_entities", "compress_idle_gaps": true}'
```

## Running Pipe SQL queries
Always invoke with `-I` (isolated mode) when running from a directory that may contain a `calendar/` folder so Python's stdlib `calendar` is not shadowed:
```bash
~/.venvs/logjammer/bin/python3 -I queries/pipesql/run_query.py queries/pipesql/okta_auth_anomalies.sql
~/.venvs/logjammer/bin/python3 -I queries/pipesql/run_query.py queries/pipesql/ai_runtime_shadow_ai.sql
```

## Known operational quirks and fixes
- **`gcloud storage` parallel SSL error (`[SSL] PEM lib`):** Multi-file `gcloud storage cp`/`rsync` can fail intermittently under OpenSSL concurrency. Always upload sequentially via `./scripts/sync_to_gcs.sh`.
- **SOAR nested-block save cascades new workflow IDs:** Saving any shared nested block (`NESTED`) assigns new `identifier` values to the block and to every parent playbook that embeds it. Always re-fetch `get_playbook_menu_cards()` after saving a nested block before editing parent playbooks; otherwise SecOps returns `HTTP 400: You cannot save this playbook. Please refresh the screen and try again.`
- **SOAR `ForEach` loop cloning:** Every step inside a `ForEach` loop carries a top-level `startLoopStepIdentifier` field in addition to `EndLoopStepIdentifier` inside `parameters`. Both must be remapped when cloning a block containing loops.
- **Hourly vs live rules:** Multi-event YARA-L rules with `over 1h` windows run as `HOURLY_CUSTOMIZABLE` (top of the hour), whereas `over 15m` / `over 30m` rules run as `LIVE_CUSTOMIZABLE` (~5–10 minutes after ingestion).
- **SOAR case-level reaction triggers:** Playbooks triggered by `CASE_TAG_ADDED` (such as `Cymbal AI Case Closure and Classification`) attach actions at the case level (`AlertIdentifier: null`), so inspect them via `list_case_wall_records(case_id)` rather than alert-level workflow cards.
- **Do not use `Tools / Lock Playbook` for cross-alert gating:** It blocks indefinitely in mixed cases whenever an earlier alert has a paused or failed playbook. Use case-scoped `Tools / Get Context Value` + `Set Context Value` / `Append to Context Value` instead.
