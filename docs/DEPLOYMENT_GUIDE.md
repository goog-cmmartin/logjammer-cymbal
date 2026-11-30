# Deployment guide

Follow these steps in order to deploy Cymbal Demoverse 2026 onto a Google SecOps tenant.

## Prerequisites
- Google Cloud project with Chronicle / Google SecOps enabled and Application Default Credentials (`gcloud auth application-default login`).
- Python 3.11+ virtual environments:
  - `~/.venvs/logjammer` (Chronicle ingestion, `google-auth`, Control Center, Noise Engine)
  - `~/.venvs/secops_sdk` (`secops_engine_sdk` for SOAR playbook and case lifecycle management)
- Target GCS bucket for use-case replay storage.
- Four SOAR environments created in SecOps: `Cymbal Group HQ`, `Cymbal Bank`, `Cymbal Fintech`, `Cymbal Labs`.
- NIST case stages configured in SecOps: `Triage`, `Analysis`, `Contain`, `Eradicate`, `Recover`, `Review`, `Close`.

## 1. Configure environment variables
```bash
cp config/env.example config/env
# Edit config/env with your project ID, project number, customer ID, region, and GCS bucket
source config/env
```

## 2. Upload the use-case catalog to GCS
Use the sequential uploader (avoids a known parallel OpenSSL PEM race in `gcloud storage`):
```bash
source config/env
./scripts/sync_to_gcs.sh
```

## 3. Deploy YARA-L 2.0 detection rules
1. Verify all 97 rules pass namespace and MITRE standards:
   ```bash
   ~/.venvs/logjammer/bin/python3 generators/namespace_standard.py --check
   ~/.venvs/logjammer/bin/python3 generators/standardize_mitre_rules.py --dry-run
   ```
2. Deploy the `.yaral` files under `catalog/use_cases/*/cycle_01/rules/` to your SecOps tenant (enable + alerting on all 97 rules).

## 4. Deploy SOAR shared blocks and playbooks (order matters)
Always save nested blocks **before** parent playbooks so parent playbooks resolve live block identifiers:
1. Copy `soar/templates/fallback_instances.json.example` to `soar/templates/fallback_instances.json` and update integration instance IDs for your target tenant (`Siemplify`, `Tools`, `GoogleSecOpsAiAgents`, `GoogleThreatIntelligence`, `HTTPV2`).
2. Build shared blocks:
   ```bash
   export PYTHONPATH="$PYTHONPATH:$(pwd)/soar"
   ~/.venvs/secops_sdk/bin/python3 soar/blocks/build_intake_conditional.py
   ~/.venvs/secops_sdk/bin/python3 soar/blocks/build_threat_intel_block.py
   ```
3. Build regular playbooks (`soar/playbooks/build_*.py`), including `build_catch_all.py` and `build_ai_closure.py`.
4. Apply rollout enhancers (idempotent):
   ```bash
   ~/.venvs/secops_sdk/bin/python3 soar/rollout/rollout_once_per_case.py
   ~/.venvs/secops_sdk/bin/python3 soar/rollout/rollout_conditional_intake.py --apply
   ~/.venvs/secops_sdk/bin/python3 soar/rollout/rollout_threat_intel_block.py
   ~/.venvs/secops_sdk/bin/python3 soar/rollout/guard_catch_all_stage.py
   ```

## 5. Host the Control Center and schedulers

### Option A: Cloud Run + Cloud Scheduler (recommended for unattended hosting)
Deploys the interactive Control Center and all three scheduled jobs to private Cloud Run (`--no-allow-unauthenticated`) using a dedicated service account with least-privilege IAM (`roles/chronicle.editor`, `roles/storage.objectAdmin`, `roles/run.invoker`):
- `cymbal-daily-replay` (`0 */3 * * *` UTC -> `POST /api/cron/wave-replay`, 8 rolling waves of 3–4 use cases)
- `cymbal-noise-tick` (`*/5 * * * *` UTC -> `POST /api/noise/tick`)
- `cymbal-case-lifecycle` (`0 * * * *` UTC -> `POST /api/cron/case-lifecycle`, staggered hourly ADK closure with zero `Lab test`)
```bash
source config/env
./deploy/cloud_run/deploy.sh
```
Open the Control Center locally via authenticated Cloud Run proxy:
```bash
gcloud run services proxy cymbal-demoverse-control-center \
  --project="${CYMBAL_PROJECT_ID}" \
  --region="${CYMBAL_CLOUD_RUN_REGION:-us-central1}" \
  --port=8787
```

### Option B: Local systemd user services (development / workstation)
```bash
mkdir -p ~/.config/systemd/user
cp services/systemd/*.service services/systemd/*.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now \
  cymbal-demoverse-control-center.service \
  cymbal-noise-engine.service \
  cymbal-case-lifecycle.timer
```

## 6. Verify deployment
1. Open the Control Center UI (`http://<hostname>:8787`) and enable all 31 use cases in the `06:00 UTC` daily schedule.
2. Trigger a test replay (e.g. `EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD` or `EDGE_DEVICE_ZERO_DAY_INTRUSION`, `cycle_01`).
3. After ~10 minutes, confirm 0 Cymbal playbook failures:
   ```bash
   ~/.venvs/secops_sdk/bin/python3 soar/ops/failing_playbooks.py 1
   ```
4. Validate both Pipe SQL queries:
   ```bash
   ~/.venvs/logjammer/bin/python3 -I queries/pipesql/run_query.py queries/pipesql/okta_auth_anomalies.sql
   ~/.venvs/logjammer/bin/python3 -I queries/pipesql/run_query.py queries/pipesql/ai_runtime_shadow_ai.sql
   ```
