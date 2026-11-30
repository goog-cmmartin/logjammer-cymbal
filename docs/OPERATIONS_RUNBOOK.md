# Operations runbook

## Daily health check (Cloud Run + Cloud Scheduler)
1. **Check Cloud Scheduler jobs (`cymbal-daily-replay`, `cymbal-case-lifecycle`, `cymbal-noise-tick`):**
   ```bash
   source config/env
   gcloud scheduler jobs list --project="${CYMBAL_PROJECT_ID}" --location="${CYMBAL_CLOUD_RUN_REGION:-us-central1}" \
     --format='table(name.basename(),schedule,state,lastAttemptTime,scheduleTime,status.code)'
   ```
2. **Check Cloud Run request logs and errors:**
   ```bash
   source config/env
   gcloud logging read \
     'resource.type="cloud_run_revision" AND resource.labels.service_name="cymbal-demoverse-control-center" AND (httpRequest.status>=400 OR severity>=ERROR)' \
     --project="${CYMBAL_PROJECT_ID}" --freshness=24h --limit=20
   ```
3. **Check SOAR playbook health (target: 0 Cymbal failures):**
   ```bash
   source config/env
   export PYTHONPATH="$PYTHONPATH:$(pwd)/soar"
   ~/.venvs/secops_sdk/bin/python3 soar/ops/failing_playbooks.py 14
   ```
4. **Verify Okta once-per-case gating and conditional intake:**
   ```bash
   ~/.venvs/secops_sdk/bin/python3 soar/ops/check_once.py "$(date -u +%Y-%m-%d)T06:00:00Z"
   ```

## Accessing the private Control Center UI and API
The Cloud Run service deploys with `--no-allow-unauthenticated`. Open it locally via the authenticated proxy:
```bash
source config/env
gcloud run services proxy cymbal-demoverse-control-center \
  --project="${CYMBAL_PROJECT_ID}" \
  --region="${CYMBAL_CLOUD_RUN_REGION:-us-central1}" \
  --port=8787
```

Trigger a single-use-case replay or dry-run wave/lifecycle check via the proxy:
```bash
# On-demand single use case replay
curl -s -X POST http://localhost:8787/api/replay \
  -H 'Content-Type: application/json' \
  -d '{"use_cases": ["EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"], "cycle": "cycle_01", "mode": "events_and_entities", "compress_idle_gaps": true}'

# Dry-run current 3-hour wave
curl -s -X POST http://localhost:8787/api/cron/wave-replay \
  -H 'Content-Type: application/json' -d '{"dry_run": true}'

# Dry-run rolling 24h ADK case lifecycle
curl -s -X POST http://localhost:8787/api/cron/case-lifecycle \
  -H 'Content-Type: application/json' -d '{"apply": false}'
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
