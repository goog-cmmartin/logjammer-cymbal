# Cymbal Demoverse 2026: Golden Demos for Sales Engineers

Author: Christopher Martin (security-engineering@cymbalgroup.com) • Audience: Google SecOps Sales Engineers • Target Tenant: your-gcp-project-id • Date: 27 November 2026

## 1. Why we rebuilt Demoverse

Cymbal Demoverse 2026 replaces fragmented legacy scenarios with a single, multi-tenant enterprise environment on your-gcp-project-id built for repeatable customer demos. Every use case shares one identity and asset registry, runs on default parsers, and triggers reliable SOAR playbooks without manual setup before a call.

Legacy Demoverse had four operational issues that broke live customer demos:

- **Disconnected telemetry:** Many legacy scenarios lacked entity context files or used mismatched IPs and hostnames across log sources, preventing cross-source entity graph joins.
- **Stale hardcoded case numbers:** Scripts pinned to specific case IDs went out of date as soon as new replays ran.
- **Failing legacy playbooks:** Older starter playbooks failed roughly 100 times per day on your-gcp-project-id due to missing fallback integration instances, Chronicle API rate limits, and cloud alerts lacking standard entity types.
- **Missing 2026 threat coverage:** Legacy scenarios did not cover AI runtime guardrails, Shadow AI browser exfiltration, agentic offensive probing, modern SaaS token theft, or IT-to-OT boundary attacks.

## 2. Meet Cymbal Group: one enterprise, four isolated business units

We modeled Cymbal Group as a global conglomerate with one corporate headquarters and three operating subsidiaries. Strict SIEM namespace to SOAR environment isolation lets Sales Engineers demonstrate multi-tenant RBAC, subsidiary-specific playbooks, and business-unit dashboards in one tenant.

Each business unit owns a deterministic IPv4 CIDR block, distinct domains, and dedicated identities from a single registry of 97 fictitious employees, 97 workstations, 15 infrastructure servers, and 10 cloud service accounts.

| Business unit | SIEM namespace | SOAR environment | Primary domains and cloud projects | Demo focus |
| --- | --- | --- | --- | --- |
| Cymbal Group HQ | cymbal-hq | Cymbal Group HQ | cymbalgroup.com, corp.cymbalgroup.com, cymbal-hq-corp | Okta identity, RAT, Tier-0 AD, ransomware recovery denial, SaaS |
| Cymbal Bank | cymbal-bank | Cymbal Bank | bank.cymbalgroup.com, cymbal-bank-prod | Executive BEC wire fraud, Chrome DLP and Shadow AI, edge footholds, GCP cloud |
| Cymbal Fintech | cymbal-fintech | Cymbal Fintech | cymbal.dev, cymbal-fintech-ai | Model Armor, AI agent hijack, OAuth supply chain, agentic probing, AWS, GitHub |
| Cymbal Labs | cymbal-labs | Cymbal Labs | ot.labs.cymbalgroup.com | IT-to-OT Purdue Level 1 PLC defense, double-extortion ransomware |

Four global Data Tables are live on your-gcp-project-id to power blast-radius context and Agentic Chat lookups: cymbal\_asset\_criticality (110 rows, including Tier-0 CYM-HQ-DC01 and Purdue Level 1 CYM-LAB-PLC01 marked critical with auto\_isolate\_allowed set to false), cymbal\_identity\_directory, cymbal\_sanctioned\_controls, and cymbal\_subnet\_directory. All telemetry parses with 100 percent Default PREBUILT parser compatibility and zero custom parser extensions.

## 3. The 2026 threat catalog: 31 use cases and 97 custom rules

The catalog covers 31 attack scenarios across eight threat categories, stored in gs://your-cymbal-demoverse-2026-bucket with two rotation cycles (cycle\_01 and cycle\_02). All 97 custom YARA-L 2.0 rules follow one naming standard (cymbal\_unit\_domain\_source\_behaviour), filter explicitly to their business unit namespace, and map to MITRE ATT&CK v19.1.

The table below shows how the 31 use cases distribute across categories.

| Threat category | Use cases | Example scenarios |
| --- | --- | --- |
| Identity and Social Engineering | 7 | Okta help desk vishing, MFA push fatigue, password spray, M365 takeover, agentic probing |
| Edge Footholds and Multi-Cloud Control Plane | 6 | Edge appliance foothold, zero-day firewall intrusion, AWS GuardDuty, GCP posture, CDIR |
| AI Runtime and Shadow AI Security | 4 | Model Armor prompt injection, Chrome Shadow AI extensions, PROMPTFLUX, AI agent hijack |
| Endpoint, RMM and Access-Broker Intrusion | 4 | 22-second RAT broker handoff, Mandiant Frontline LOLBins, CrowdStrike macro dropper, Linux |
| Ransomware Recovery Denial and Compute Abuse | 3 | ESXi and Backup Vault destruction, double-extortion chain, GCE cryptomining |
| Supply Chain, OAuth and Code Repository Abuse | 3 | OAuth supply chain token abuse, GitHub audit destruction, cloud data exfiltration |
| IT-to-OT Industrial and Insider Exfiltration | 3 | IT-to-OT PLC Modbus flood, departing employee data theft |
| Executive BEC and Financial Wire Fraud | 1 | 14.85 million dollar SWIFT wire fraud and Alert Center evasion |

Across all 97 deployed rules, the native MITRE ATT&CK Rules Dashboard lights up 18 tactics (all 15 Enterprise tactics plus 3 ICS tactics) and 117 techniques. Logs are engineered to trigger both custom rules and Google SecOps Curated Detections (GuardDuty, SCC, GTI, Rubeus, ESXi, Workspace, GitHub, and composite detections) at the same time.

## 4. The Golden Demo Core Spine (30-minute express flow)

The Core Spine runs in Cymbal Group HQ and shows why no single point tool catches a modern identity-to-endpoint intrusion. All signals below replay daily at 06:00 UTC and share real entity links across Okta, Sysmon, and Windows Defender.

- **Malware-free identity intrusion (Okta):** IT administrator cruz.f@cymbalgroup.com is social-engineered into executing user.mfa.factor.reset\_all and a password reset for hao.j@cymbalgroup.com. Twenty-five seconds later, an attacker activates a rogue FIDO2 WebAuthn passkey from external IP 80.66.88.146.
- **Parallel session theft (Okta):** In the same window, a second administrator (dani.h@cymbalgroup.com) experiences a session cookie hijack across two IPs followed by persistent Okta API token creation, alongside MFA push fatigue.
- **22-second broker-to-RMM handoff (RAT):** An initial access broker executes Ammyy Admin from hao.j's Downloads folder on CYM-HQ-ADM-004. Twenty-two seconds later, an operator deploys LogMeIn Rescue on CYM-HQ-ADM-005.
- **Tier-0 Domain Controller pivot (RAT):** The LogMeIn Rescue service pivots onto CYM-HQ-DC01 (where Entra Connect runs) and launches Rubeus.exe tgtdeleg to abuse Kerberos ticket delegation, firing both custom rules and Curated Detections.

## 5. Interchangeable buyer swaps (60-minute tailored demos)

Sales Engineers can swap in any of four specialized tracks depending on the customer audience without changing tenants.

| Buyer persona | Environments | Use cases to highlight | Key talking points |
| --- | --- | --- | --- |
| AI Security and Risk | Cymbal Fintech, Cymbal Bank | MODEL\_ARMOR, CEP\_GUS, PROMPTFLUX | Prompt-injection blocks on strict templates vs. inspect-only matches; Shadow AI clipboard pastes and unsanctioned extensions; live Pipe SQL query across both namespaces |
| Financial Services and Board | Cymbal Bank | EXECUTIVE\_BEC\_FINANCIAL\_WIRE\_FRAUD, EDGE\_APPLIANCE\_FOOTHOLD\_REENTRY | 14.85 million dollar unauthorized SWIFT wire settlement change, Gmail forwarding, and dormant service account key re-entry |
| Ransomware and OT | Cymbal Group HQ, Cymbal Labs | RANSOMWARE\_RECOVERY\_DENIAL, OT\_LATERAL\_MOVEMENT | ESXi VM kill and GCP Backup Vault deletion; Purdue Level 1 PLC (CYM-LAB-PLC01) held for human approval via cymbal\_asset\_criticality |
| Cloud and Non-Human Identity | Cymbal Fintech | OAUTH\_SUPPLY\_CHAIN\_TOKEN\_ABUSE, AI\_AGENT\_IDENTITY\_HIJACK, AOF\_AGENTIC\_IDENTITY\_PROBING | GitHub OAuth repo dumping, cross-project BigQuery extraction by a hijacked Vertex AI service account, and metronomic agentic password spraying |

## 6. Reliable SOAR and Gemini TINA: 21 playbooks, zero failures

The tenant now runs 21 regular Cymbal SOAR playbooks (20 priority-1 rule-specific playbooks covering all 97 custom rules plus 1 priority-2 catch-all triage playbook) and 6 shared nested blocks (Intake and Triage, Identity Containment, Cloud Identity Containment, Endpoint Containment, Network Block, and Close Out).

Every rule-specific playbook follows one safe demo design:

- **Real SecOps actions:** Case tagging, Assessment stage transition, the Gemini Triage and Investigation Agent (TINA), and Gemini case summary run for real.
- **Simulated external containment:** Product actions across Okta, Entra ID, Google Workspace, Microsoft Defender, Palo Alto NGFW, FortiGate, and GCP IAM run in simulated mode behind an explicit human approval question.
- **Curated detection catch-all:** Cymbal General Triage Catch All runs at priority 2 across all four Cymbal environments, preempting legacy SecOps Response (priority 3) while leaving the legacy Demoverse environment untouched. It uses lightweight intake without calling TINA automatically to preserve daily Gemini security tokens.

In the 26 November daily replay, all 21 Cymbal playbooks ran with zero failures, and the catch-all completed 86 of 86 curated detection runs. On Cymbal Okta Identity Attack Response, a once-per-case gating prototype prevented duplicate approval prompts across grouped alerts on two consecutive daily runs (two spray alerts created one second apart produced one prompt and one skip insight).

## 7. How to run an agnostic, repeatable demo (SE field guide)

Because SOAR groups related alerts dynamically and daily replays rotate case IDs, the most reliable way to present is a use-case-agnostic investigation flow rather than memorizing case numbers.

- **Use the selection rule:** Open Cases on your-gcp-project-id, filter to any Cymbal environment, and pick a fresh case that has an alert showing a Cymbal Response playbook paused at approval. Use that single case for Overview, Visual Entity Graph, TINA Investigation, and Approval.
- **Respect replay timing:** The daily 06:00 UTC replay ingests all 31 use cases. Allow up to 70 minutes after 06:00 UTC for all windowed rules to land in SOAR.
- **Do not reuse an approved case:** Answering an approval question executes simulated containment and consumes the prompt for that case. Pick a fresh paused case for each customer call.
- **Describe TINA accurately:** Tell customers that TINA's steps adapt to the alert type. Identity alerts run alert filter, case metadata, threat intel, related alerts, and UDM searches; endpoint alerts add command line and process tree analysis. Point out that TINA's initial alert filter often scores stealthy alerts as low risk (for example, 2.5 out of 10 on Okta vishing) while the full investigation still reaches TRUE POSITIVE at HIGH confidence.

Two live-validated GoogleSQL Pipe Syntax queries are ready to paste into Native Dashboards or Search during demos: one covering Okta password spray, MFA push fatigue, and multi-ASN sign-ins in cymbal-hq, and one combining Model Armor blocks in cymbal-fintech with Chrome Enterprise Shadow AI pastes and uploads in cymbal-bank.

## 8. Under the hood: keeping the tenant realistic 24/7

Attack alerts only look credible when surrounded by normal enterprise traffic. Two always-on services keep your-gcp-project-id populated without manual intervention:

- **Continuous Background Noise Engine:** Running since 15 November across 20 event log types and 5 entity context feeds on a 24-hour diurnal curve. As of 26 November it has completed 3,549 five-minute ticks, ingested 267,880 benign events, and hydrated 18,000 entity context records with zero false-positive detections.
- **Control Center and daily replay pipeline:** A web console and API orchestrates the 06:00 UTC daily replay of all 31 use cases (12,321 events per day) directly from GCS, with automated timestamp shifting across all log formats (JSON, Sysmon, CEF, CrowdStrike epoch, DHCP CSV, and syslog).

## 9. Current state and roadmap

The core platform is live and stable for SE use today. Keep three current caveats in mind when planning a demo, alongside the upcoming roadmap:

> **Note:** All 31 use cases are now active in the daily 06:00 UTC schedule (first verified on 27 November 2026 with 12,321 events ingested, 0 errors, and 0 Cymbal playbook failures).

- **Known minor gaps:** One Chrome composite rule (cymbal\_bank\_dlp\_composite\_paste\_egress\_after\_upload\_declined) is silent; one CrowdStrike alert in Cymbal Bank ties at priority 1 with a legacy Marketplace Zscaler starter playbook on your-gcp-project-id (not present on clean instances); Okta password spray (6 failures) and Chrome AI paste counts (4 events) are functional but thin for dashboard demos.
- **Next engineering milestones:** Verify the new case-scoped per-user gate on Okta and roll once-per-case gating plus conditional stage transitions across all Cymbal playbooks; add automated case-lifecycle staging and closure with proper closure reasons; top up Okta spray and Chrome paste volumes for richer Pipe SQL demos; and deduplicate shared attacker IPs across older use cases.
