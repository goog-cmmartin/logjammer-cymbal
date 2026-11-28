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
1. **Catalog & Replay (`services/control_center/`):**
   - Stores two independent replay cycles (`cycle_01`, `cycle_02`) per use case in GCS (`gs://<bucket>/use_cases/<UC>/<cycle>/`).
   - Replays all 31 use cases daily at `06:00 UTC` (with dynamic timestamp shifting and idle-gap compression) and provides on-demand single-use-case or category replays via `http://<host>:8787`.
2. **Continuous Background Noise (`services/noise_engine/`):**
   - Runs every 300 seconds, ingesting realistic benign telemetry across all four namespaces so UDM searches, dashboards, and Pipe SQL queries have continuous baseline activity with 0 false positives.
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
5. **NIST Case Lifecycle & Hybrid AI Closure (`services/case_lifecycle/` + `Cymbal AI Case Closure and Classification`):**
   - Aligned to NIST case stages (`Triage -> Analysis -> Contain -> Eradicate -> Recover -> Review -> Close`).
   - A 4-hour `systemd` timer evaluates open Cymbal cases:
     - **FP bucket** (`Review` or `Suspected FP`, `>= 4h`) and **Incident bucket** (`Contain/Eradicate/Recover/Close`, `>= 12h`): tags `Ready For Closure Review`, triggering `Cymbal AI Case Closure and Classification` (ADK MCP agent + `GoogleDecisions` Gemini Decision 1). Cases below the `0.75` confidence bar are safely held with `Needs Analyst Review`.
     - **Stale bucket** (`Triage/Analysis`, `>= 36h`): moves stage to `Close` and bulk-closes as `MAINTENANCE / Lab test` ahead of subsequent daily replays.
     - **Safety valve:** Cases tagged `Do Not Auto Close` are never modified.
