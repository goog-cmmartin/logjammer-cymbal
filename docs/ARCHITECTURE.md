# Cymbal Demoverse 2026 architecture

## Four-business-unit conglomerate model
Cymbal Demoverse 2026 isolates all telemetry, detections, and SOAR automation into four business units so demos stay cleanly separated from any legacy tenant content (such as `Demoverse`):

| Business unit | SIEM namespace | SOAR environment | Primary cloud / identity scope |
| --- | --- | --- | --- |
| Cymbal Group HQ | `cymbal-hq` | `Cymbal Group HQ` | `cymbal-hq-corp`, Okta, Google Workspace, Tier-0 AD (`CYM-HQ-DC01`, `CYM-IT-JUMP01`) |
| Cymbal Bank | `cymbal-bank` | `Cymbal Bank` | `cymbal-bank-prod`, Chrome Enterprise DLP, Gmail/Workspace Treasury, FortiGate/PAN edge, CrowdStrike/MDE |
| Cymbal Fintech | `cymbal-fintech` | `Cymbal Fintech` | `cymbal-fintech-ai`, Vertex AI / Model Armor, GitHub Enterprise (`cymbal-dev`), AWS/GCP CI/CD |
| Cymbal Labs | `cymbal-labs` | `Cymbal Labs` | `cymbal-labs-ot`, Nozomi ICS/OT, Windows OT workstations, Linux/Ransomware endpoints |

All users, workstations, infrastructure hosts, and service accounts are defined in `config/cymbal_registry_v1.json`. Every public attacker IP is deduplicated across scenarios so cross-case entity grouping stays realistic.

## End-to-end data and automation flow
1. **Catalog & 8-Wave Staggered Replay (`services/control_center/`, `deploy/cloud_run/`):**
   - Hosted on a private Cloud Run service (`cymbal-demoverse-control-center`, `--no-allow-unauthenticated`, dedicated least-privilege service account, accessible locally via `gcloud run services proxy`).
   - Stores two independent replay cycles (`cycle_01`, `cycle_02`) per use case in GCS (`gs://<bucket>/use_cases/<UC>/<cycle>/`).
   - `cymbal-daily-replay` Cloud Scheduler job (`0 */3 * * *` UTC -> `POST /api/cron/wave-replay`) replays 3–4 use cases per 3-hour wave across 8 deterministic waves (`wave = utc_hour // 3`), covering all 31 use cases every 24 hours (~13,982 events/day) while keeping TINA investigation volume safely inside hourly quotas and placing Core Spine / top buyer swaps ahead of EMEA (`06:00 UTC`) and Americas (`12:00 UTC`) business hours.
   - `POST /api/cron/daily-replay` and the Control Center UI still support full or single-use-case on-demand replays.
2. **Continuous Background Noise (`services/noise_engine/`):**
   - `cymbal-noise-tick` Cloud Scheduler job (`*/5 * * * *` UTC -> `POST /api/noise/tick`) ingests diurnal benign telemetry across 20 event log types and 5 entity context feeds across all four namespaces with 0 false positives.
3. **SIEM Detections (`catalog/use_cases/*/cycle_01/rules/`):**
   - 97 custom YARA-L 2.0 rules, each scoped to its exact `metadata.base_labels.namespaces` value and tagged with MITRE ATT&CK tactics and techniques.
   - Paired with out-of-the-box Google SecOps Curated Detections and Chronicle Default PREBUILT parsers (no custom parser overrides required).
4. **SOAR Automation (`soar/`):**
   - **Rule-specific playbooks (20):** 100% coverage of all 97 custom rules, scoped to their target Cymbal environment(s). Every rule-specific playbook follows the same four-stage modular pipeline:
     1. **`Cymbal Block Intake and Triage Conditional`:** Checks `[Case.Stage] == Triage` before moving the case to `Analysis` (preventing stage regressions on multi-alert cases), invokes the Triage and Investigation Agent (TINA), and logs playbook start.
     2. **`Cymbal Block Threat Intelligence`:** Cloned from `GTI Enrichment`, scoped to the 4 Cymbal environments, with `autoSkipOnFailure=True` on all actions. Enriches IOCs via Google Threat Intelligence, scores/tags severity, creates Threat Actor entities, and populates widget context.
     3. **Once-per-case containment gate:** Uses case-scoped context (`Tools / Get Context Value` + `Set Context Value` / `Append to Context Value`) to ask the analyst for simulated containment approval at most once per case (or once per user on Okta account paths), suppressing repeat prompts on grouped alerts cleanly.
     4. **`Cymbal Block Close Out`:** Writes Gemini Case Summary, moves the case to NIST stage `Recover`, and tags `Cymbal Simulated Containment`.
   - **Catch-all playbook (`Cymbal General Triage Catch All`, priority 2):** Handles Curated Detections and unmapped alerts across all 4 Cymbal environments with `[Case.Stage] == Triage` stage guarding and lightweight triage (no auto-TINA), preventing legacy `SecOps Response` from attaching to Cymbal cases.
5. **NIST Case Lifecycle & Rolling 24-Hour ADK Closure (`services/case_lifecycle/` + `Cymbal AI Case Closure and Classification`):**
   - Aligned to NIST case stages (`Triage -> Analysis -> Contain -> Eradicate -> Recover -> Review -> Close`).
   - `cymbal-case-lifecycle` Cloud Scheduler job (`0 * * * *` UTC -> `POST /api/cron/case-lifecycle`, `max_cases_per_run=10`) drains cases oldest-first in staggered hourly batches across four tiers:
     - **Tier 1 — Fast FP / Review (`>= 3h`):** `Review` (low/informative) or `Suspected FP` -> tags `Ready For Closure Review` -> `Cymbal AI Case Closure and Classification` (ADK MCP + Gemini Decision 1).
     - **Tier 2 — Post-containment (`>= 4h`):** SE-worked cases in `Contain/Eradicate/Recover/Close` -> tags `Ready For Closure Review` -> AI Case Closure.
     - **Tier 3 — Rolling pre-replay AI Closure (`>= 20h`):** Unworked `Triage/Analysis` cases (4 hours before their next wave) -> tags `Ready For Closure Review` -> AI Case Closure (closes genuine attacks as `MALICIOUS`, reinforcing positive verdict history for TINA).
     - **Tier 4 — Safety net (`>= 23h`):** Any unpinned case still open at `23h+` (including AI-held `Needs Analyst Review` cases) -> moves stage to `Close` and closes directly as `MALICIOUS / Other` (never `MAINTENANCE / Lab test`, preventing Generative AI false-positive bias and guaranteeing zero overlap with the 24-hour wave replay).
     - **Safety valve:** Cases tagged `Do Not Auto Close` are never modified.
