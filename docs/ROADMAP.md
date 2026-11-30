# Roadmap

Items intentionally deferred from the Cymbal Demoverse 2026 v1.0 package:

1. **Standalone native SOAR Integration Job for Case Lifecycle**
   - Package `services/case_lifecycle/case_lifecycle_cron.py` as a native SecOps SOAR Integration Job alongside the Cloud Run deployment for tenants that prefer zero external GCP compute.
2. **AOF (Agentic Offense / Identity Probing) dashboard and slow-hunt variant**
   - Build a dedicated SecOps Native Dashboard visualizing multi-step agentic identity probing across `cymbal-hq`.
   - Add a low-and-slow multi-day hunt variant for `AOF_AGENTIC_IDENTITY_PROBING` alongside the fast daily replay.
3. **Edge Appliance SCC v2 envelope upgrade (`ur_be436366`)**
   - Upgrade `EDGE_APPLIANCE_FOOTHOLD_REENTRY`'s `GCP_SECURITYCENTER_THREAT` leaked-key finding to the full SCC v2 `{"finding": {...}, "resource": {...}}` envelope with `sourceProperties.detectionCategory.ruleName` (matching `OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE`) so Curated Detection `ur_be436366-a529-42f3-bf31-566754fe0768` fires consistently alongside the 3 custom rules and 2 other curated rules.
4. **Chrome composite rule refinement**
   - Tune multi-stage Chrome DLP paste + upload + extension exfiltration composite correlation for lower noise under high paste volumes.
5. **GuardDuty 24-hour aggregation window tuning**
   - Review `AWS` GuardDuty replay cadence against 24-hour curated/composite aggregation windows.
6. **SecOps Engine SDK upstream PR**
   - Upstream the `google_secops.py` workflow instance and case-wall pagination helpers developed during Demoverse 2026.
7. **Honeytoken detection scenario**
   - Add a dedicated credential/file honeytoken canary use case with zero-false-positive high-fidelity alerting.
