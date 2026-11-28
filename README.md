# Cymbal Demoverse 2026

A standalone, reproducible Google SecOps demonstration environment modeled on **Cymbal Group**, a four-business-unit financial and industrial conglomerate.

## What is included
- **31 attack use cases** (`cycle_01` and `cycle_02`, **13,982 `cycle_01` events**, standalone raw `EVENTS/`, `ENTITIES/`, `rules/`, and `cycle_manifest.json`)
- **97 custom YARA-L 2.0 detection rules** covering **18 MITRE ATT&CK tactics** and **117 techniques**, 100% namespace-standardized and verified against Chronicle Default PREBUILT parsers
- **21 regular SOAR playbooks** (20 rule-specific covering 97/97 custom rules + `Cymbal General Triage Catch All`) + **8 shared nested blocks** + **`Cymbal AI Case Closure and Classification`**
- **3 runtime services:** Control Center UI/API (`:8787`), Continuous Background Noise Engine (`300s` loop), and 4-hour Hybrid AI Case Lifecycle Manager (`systemd` timer)
- **2 GoogleSQL Pipe Syntax queries** (`okta_auth_anomalies.sql` and `ai_runtime_shadow_ai.sql`) validated against the SecOps Dashboard Engine
- **Canonical 4-BU entity registry** (`config/cymbal_registry_v1.json`) with 0 missing manifest hosts or service accounts

## Repository layout
| Path | Purpose |
| --- | --- |
| `config/` | Tenant environment template (`env.example`) and canonical 4-BU registry (`cymbal_registry_v1.json`) |
| `catalog/use_cases/` | All 31 use cases (`cycle_01` and `cycle_02`: `EVENTS/`, `ENTITIES/`, `rules/`, `cycle_manifest.json`) |
| `generators/` | Reproducible telemetry compilers, Pipe SQL top-ups, IP deduplication, MITRE & namespace linters |
| `soar/` | Playbook builder library (`cymbal_pb.py`), shared blocks, 21 playbooks, rollout scripts, and ops checks |
| `services/` | Control Center, Background Noise Engine, Case Lifecycle Manager, and `systemd` unit templates |
| `queries/pipesql/` | Validated GoogleSQL Pipe Syntax queries and execution runner |
| `scripts/` | Operational helpers (`sync_to_gcs.sh`) |
| `docs/` | Architecture, auto-generated catalog, deployment guide, operations runbook, golden demos, and roadmap |

## Quick start
1. Copy `config/env.example` to `config/env` and set your target Google SecOps project, customer ID, region, and GCS bucket.
2. Upload the catalog sequentially to GCS:
   ```bash
   source config/env
   ./scripts/sync_to_gcs.sh
   ```
3. Follow [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) to deploy rules, shared SOAR blocks, playbooks, and the three local services.

## Documentation index
- [Architecture](docs/ARCHITECTURE.md): 4-BU conglomerate topology, SIEM namespace to SOAR environment mapping, shared playbook blocks, and NIST case lifecycle.
- [Catalog](docs/CATALOG.md): Auto-generated inventory of all 31 use cases, 97 rules, event counts, log types, and MITRE ATT&CK coverage.
- [Deployment guide](docs/DEPLOYMENT_GUIDE.md): Step-by-step bootstrap onto a fresh Google SecOps tenant.
- [Operations runbook](docs/OPERATIONS_RUNBOOK.md): Daily `06:00 UTC` schedule checks, health scripts, Pipe SQL execution, and known operational quirks.
- [Golden demos](docs/GOLDEN_DEMOS.md): Sales Engineer demo walkthroughs and talk tracks.
- [Roadmap](docs/ROADMAP.md): Deferred enhancements (including AOF dashboard & slow-hunt variant).
