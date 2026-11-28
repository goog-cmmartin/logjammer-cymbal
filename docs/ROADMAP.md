# Roadmap

Items intentionally deferred from the Cymbal Demoverse 2026 v1.0 package:

1. **AOF (Agentic Offense / Identity Probing) dashboard and slow-hunt variant**
   - Build a dedicated SecOps Native Dashboard visualizing multi-step agentic identity probing across `cymbal-hq`.
   - Add a low-and-slow multi-day hunt variant for `AOF_AGENTIC_IDENTITY_PROBING` alongside the fast daily replay.
2. **Edge Appliance SCC v2 envelope upgrade (`ur_be436366`)**
   - Upgrade `EDGE_APPLIANCE_FOOTHOLD_REENTRY`'s `GCP_SECURITYCENTER_THREAT` leaked-key finding to the full SCC v2 `{"finding": {...}, "resource": {...}}` envelope with `sourceProperties.detectionCategory.ruleName` (matching `OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE`) so Curated Detection `ur_be436366-a529-42f3-bf31-566754fe0768` fires consistently alongside the 3 custom rules and 2 other curated rules.
3. **Chrome composite rule refinement**
   - Tune multi-stage Chrome DLP paste + upload + extension exfiltration composite correlation for lower noise under high paste volumes.
4. **GuardDuty 24-hour aggregation window tuning**
   - Review `AWS` GuardDuty replay cadence against 24-hour curated/composite aggregation windows.
5. **SecOps Engine SDK upstream PR**
   - Upstream the `google_secops.py` workflow instance and case-wall pagination helpers developed during Demoverse 2026.
6. **Honeytoken detection scenario**
   - Add a dedicated credential/file honeytoken canary use case with zero-false-positive high-fidelity alerting.
