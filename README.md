# Cymbal Demoverse 2026

A standalone, reproducible Google SecOps demonstration environment modeled on **Cymbal Group**, a four-business-unit financial and industrial conglomerate.

## What is included
- **31 attack use cases** (`cycle_01` and `cycle_02`, **13,982 `cycle_01` events**, standalone raw `EVENTS/`, `ENTITIES/`, `rules/`, and `cycle_manifest.json`)
- **97 custom YARA-L 2.0 detection rules** covering **18 MITRE ATT&CK tactics** and **117 techniques**, 100% namespace-standardized and verified against Chronicle Default PREBUILT parsers
- **22 regular SOAR playbooks** (20 rule-specific covering 97/97 custom rules + stage-guarded `Cymbal General Triage Catch All` + reaction-triggered `Cymbal AI Case Closure and Classification`) + **8 shared nested blocks**
- **Serverless Cloud Run + Cloud Scheduler hosting (`deploy/cloud_run/`):** Private Control Center UI/API (`--no-allow-unauthenticated`, accessible via `gcloud run services proxy`), 8-wave staggered replay (`0 */3 * * *` UTC, 3–4 use cases/wave to stay inside TINA hourly quota), 5-minute Continuous Background Noise Engine (`*/5 * * * *` UTC), and hourly rolling 24-hour ADK Case Lifecycle Manager (`0 * * * *` UTC, zero `Lab test` closures)
- **2 GoogleSQL Pipe Syntax queries** (`okta_auth_anomalies.sql` and `ai_runtime_shadow_ai.sql`) validated against the SecOps Dashboard Engine
- **Canonical 4-BU entity registry** (`config/cymbal_registry_v1.json`) with 0 missing manifest hosts or service accounts

## Repository layout
| Path | Purpose |
| --- | --- |
| `config/` | Tenant environment template (`env.example`) and canonical 4-BU registry (`cymbal_registry_v1.json`) |
| `deploy/cloud_run/` | Dockerfile, Python requirements, and idempotent Cloud Run + Cloud Scheduler deployment script (`deploy.sh`) |
| `catalog/use_cases/` | All 31 use cases (`cycle_01` and `cycle_02`: `EVENTS/`, `ENTITIES/`, `rules/`, `cycle_manifest.json`) |
| `generators/` | Reproducible telemetry compilers, Pipe SQL top-ups, IP deduplication, MITRE & namespace linters |
| `soar/` | Playbook builder library (`cymbal_pb.py`), shared blocks, 22 playbooks, rollout scripts, and ops checks |
| `services/` | Control Center, Background Noise Engine, Case Lifecycle Manager, and optional local `systemd` unit templates |
| `queries/pipesql/` | Validated GoogleSQL Pipe Syntax queries and execution runner |
| `scripts/` | Operational helpers (`sync_to_gcs.sh`) |
| `docs/` | Architecture, auto-generated catalog, deployment guide, operations runbook, golden demos, and roadmap |

## Quick start
1. Copy `config/env.example` to `config/env` (gitignored) and set your target Google SecOps project, project number, customer ID, forwarder ID, region, and GCS bucket.
2. Upload the catalog sequentially to GCS:
   ```bash
   source config/env
   ./scripts/sync_to_gcs.sh
   ```
3. Deploy the private Cloud Run service and Cloud Scheduler jobs:
   ```bash
   source config/env
   ./deploy/cloud_run/deploy.sh
   ```
4. Follow [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) for rule and SOAR playbook bootstrap, and open the Control Center locally via `gcloud run services proxy`.

## Documentation index
- [Architecture](docs/ARCHITECTURE.md): 4-BU conglomerate topology, SIEM namespace to SOAR environment mapping, 8-wave replay, shared playbook blocks, and rolling 24-hour ADK case lifecycle.
- [Catalog](docs/CATALOG.md): Auto-generated inventory of all 31 use cases, 97 rules, event counts, log types, and MITRE ATT&CK coverage.
- [Deployment guide](docs/DEPLOYMENT_GUIDE.md): Step-by-step bootstrap onto a fresh Google SecOps tenant (Cloud Run + Cloud Scheduler or local systemd).
- [Operations runbook](docs/OPERATIONS_RUNBOOK.md): Cloud Run / Cloud Scheduler health checks, SOAR playbook checks, Pipe SQL execution, and known operational quirks.
- [Golden demos](docs/GOLDEN_DEMOS.md): Sales Engineer demo walkthroughs and talk tracks.
- [Roadmap](docs/ROADMAP.md): Deferred enhancements (native SOAR Job for Case Lifecycle, AOF dashboard & slow-hunt variant, etc.).
