#!/usr/bin/env python3
"""Rebuild OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE with realistic telemetry (421 events/cycle).

Preserves all 3 custom YARA-L rules, all 7 mapped Curated Detections, and ENTITIES/.
Replaces the thin 14-event logs with 140 WORKSPACE_ACTIVITY, 160 GITHUB,
120 GCP_CLOUDAUDIT, and 1 GCP_SECURITYCENTER_THREAT events per cycle, using
dedicated routable attacker IPs (193.142.147.34 for cycle_01, 193.142.147.71
for cycle_02).
"""

import hashlib
import json
import os
import random
from datetime import datetime, timedelta, timezone

BASE_DIR = "."
REGISTRY_PATH = os.path.join(BASE_DIR, "cymbal_registry_v1_prototype.json")
DIST_UC_DIR = os.path.join(BASE_DIR, "dist", "use_cases", "OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE")

PROJECT_ID = "cymbal-fintech-ai"
PROJECT_NUMBER = "482910384712"
CICD_SA = "sa-cicd-deployer@cymbal-fintech-ai.iam.gserviceaccount.com"
BENIGN_SA = "sa-vertex-agent-prod@cymbal-fintech-ai.iam.gserviceaccount.com"

CYCLES = {
    "cycle_01": {
        "salt": "EB918D",
        "base_time": datetime(2026, 11, 8, 14, 50, 0, tzinfo=timezone.utc),
        "attacker_ip": "193.142.147.34",
        "victim": {
            "uid": "kalani.s",
            "email": "kalani.s@cymbal.dev",
            "github_handle": "kalani-s-cymbal",
            "actor_id": 56137961,
            "profile_id": "110098955921753207942",
            "workstation": "CYM-FIN-MBP-017",
            "ip": "10.120.10.26",
        },
        "key_id": "991827364501a2b3c4d5",
        "finding_id": "2634450f1ede3945a92db718ba193695",
        "seed": 20261108,
    },
    "cycle_02": {
        "salt": "8EA65B",
        "base_time": datetime(2026, 11, 15, 14, 50, 0, tzinfo=timezone.utc),
        "attacker_ip": "193.142.147.71",
        "victim": {
            "uid": "kim.t",
            "email": "kim.t@cymbal.dev",
            "github_handle": "kim-t-cymbal",
            "actor_id": 56137988,
            "profile_id": "110098955921753207988",
            "workstation": "CYM-FIN-MBP-018",
            "ip": "10.120.10.27",
        },
        "key_id": "774109283612c9d8e7f6",
        "finding_id": "71b8290a4cfe1823b74da902cf84102e",
        "seed": 20261115,
    },
}


def load_fintech_users():
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    users = []
    for uid, u in reg.get("users", {}).items():
        email = u.get("email", "")
        if email.endswith("@cymbal.dev"):
            users.append((uid, email))
    return sorted(users)


def h16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def doc_id_b64(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:22]


def build_workspace_events(cfg: dict, fintech_users: list[tuple[str, str]], rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 14:50:00Z
    attack_t0 = base + timedelta(minutes=20)  # 15:10:00Z
    salt = cfg["salt"]
    salt_lower = salt.lower()
    v = cfg["victim"]
    attacker_ip = cfg["attacker_ip"]
    client_id = f"749201837465-{salt_lower}.apps.googleusercontent.com"
    app_name = f"Thunderbird CI/CD Artifact Sync {salt}"
    doc_title = f"Cymbal_Fintech_CICD_Pipeline_Secrets_{salt}.yaml"

    records: list[tuple[datetime, dict]] = []

    def ws_ev(dt: datetime, app: str, email: str, prof: str, ip: str, events: list[dict], uq_seed: str) -> dict:
        uq = str(int(hashlib.sha256(uq_seed.encode("utf-8")).hexdigest()[:13], 16))
        return {
            "kind": "admin#reports#activity",
            "id": {
                "time": dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "uniqueQualifier": uq,
                "applicationName": app,
                "customerId": "C0cymbal01",
            },
            "actor": {"callerType": "USER", "email": email, "profileId": prof},
            "ipAddress": ip,
            "events": events,
        }

    # --- 5 attack-chain WORKSPACE_ACTIVITY events ---
    records.append((
        attack_t0,
        ws_ev(attack_t0, "login", v["email"], v["profile_id"], v["ip"], [{
            "type": "login", "name": "login_success",
            "parameters": [
                {"name": "login_type", "value": "saml"},
                {"name": "is_suspicious", "boolValue": False},
            ],
        }], f"atk-login-{salt}"),
    ))
    t_auth = attack_t0 + timedelta(seconds=15)
    records.append((
        t_auth,
        ws_ev(t_auth, "token", v["email"], v["profile_id"], v["ip"], [{
            "type": "authorize", "name": "authorize",
            "parameters": [
                {"name": "client_id", "value": client_id},
                {"name": "app_name", "value": app_name},
                {"name": "client_type", "value": "WEB"},
                {"name": "scope_data", "multiMessageValue": [
                    {"parameter": [
                        {"name": "scope_name", "value": "https://mail.google.com/"},
                        {"name": "product_bucket", "value": "GMAIL"},
                    ]},
                    {"parameter": [
                        {"name": "scope_name", "value": "https://www.googleapis.com/auth/drive"},
                        {"name": "product_bucket", "value": "DRIVE"},
                    ]},
                ]},
                {"name": "scope", "multiValue": [
                    "https://mail.google.com/",
                    "https://www.googleapis.com/auth/drive",
                    "https://www.googleapis.com/auth/cloud-platform",
                ]},
            ],
        }], f"atk-oauth-{salt}"),
    ))
    t_view1 = attack_t0 + timedelta(seconds=28)
    records.append((
        t_view1,
        ws_ev(t_view1, "drive", v["email"], v["profile_id"], attacker_ip, [{
            "type": "access", "name": "view",
            "parameters": [
                {"name": "primary_event", "boolValue": True},
                {"name": "owner_is_shared_drive", "boolValue": False},
                {"name": "owner", "value": v["email"]},
                {"name": "doc_id", "value": f"1SupplyChainDoc{salt}9918273"},
                {"name": "doc_type", "value": "unknown"},
                {"name": "doc_title", "value": doc_title},
                {"name": "visibility", "value": "private"},
                {"name": "originating_app_id", "value": client_id},
            ],
        }], f"atk-view1-{salt}"),
    ))
    t_dl = attack_t0 + timedelta(seconds=35)
    records.append((
        t_dl,
        ws_ev(t_dl, "drive", v["email"], v["profile_id"], attacker_ip, [{
            "type": "access", "name": "download",
            "parameters": [
                {"name": "primary_event", "boolValue": True},
                {"name": "owner_is_shared_drive", "boolValue": False},
                {"name": "owner", "value": v["email"]},
                {"name": "doc_id", "value": f"1SupplyChainDoc{salt}9918273"},
                {"name": "doc_type", "value": "unknown"},
                {"name": "doc_title", "value": doc_title},
                {"name": "visibility", "value": "private"},
                {"name": "originating_app_id", "value": client_id},
            ],
        }], f"atk-dl-{salt}"),
    ))
    t_view2 = attack_t0 + timedelta(seconds=42)
    records.append((
        t_view2,
        ws_ev(t_view2, "drive", v["email"], v["profile_id"], attacker_ip, [{
            "type": "access", "name": "view",
            "parameters": [
                {"name": "primary_event", "boolValue": True},
                {"name": "owner_is_shared_drive", "boolValue": False},
                {"name": "owner", "value": v["email"]},
                {"name": "doc_id", "value": f"1FintechRunbook{salt}44102"},
                {"name": "doc_type", "value": "document"},
                {"name": "doc_title", "value": "Fintech_Release_Deploy_Runbook_Q4.gdoc"},
                {"name": "visibility", "value": "people_within_domain_with_link"},
                {"name": "originating_app_id", "value": client_id},
            ],
        }], f"atk-view2-{salt}"),
    ))

    # --- 135 benign Cymbal Fintech Workspace events ---
    benign_users = [(u, e) for u, e in fintech_users if e != v["email"]]
    benign_docs = [
        ("Payments_API_v4_Design_Doc.gdoc", "document"),
        ("Q4_Fintech_Sprint_Roadmap.gsheet", "spreadsheet"),
        ("Vertex_Dispute_Triage_Eval_Notes.gdoc", "document"),
        ("Card_Vault_Latency_SLO_Review.gslides", "presentation"),
        ("Onboarding_Checklist_Engineering.gdoc", "document"),
        ("PCI_DSS_Quarterly_Evidence_Index.gsheet", "spreadsheet"),
    ]
    benign_count = 140 - len(records)
    for i in range(benign_count):
        offset_s = int((i / benign_count) * 1980) + rng.randint(0, 8)
        dt = base + timedelta(seconds=offset_s)
        uid, email = benign_users[i % len(benign_users)]
        prof = f"1100989559217532{10000 + (i % len(benign_users))}"
        ip = f"203.0.113.{40 + (i % 26)}"
        mod = i % 5
        if mod == 0:
            ev = ws_ev(dt, "login", email, prof, ip, [{
                "type": "login", "name": "login_success",
                "parameters": [
                    {"name": "login_type", "value": "saml"},
                    {"name": "is_suspicious", "boolValue": False},
                ],
            }], f"ben-ws-{salt}-{i}")
        elif mod in (1, 2, 3):
            title, dtype = benign_docs[i % len(benign_docs)]
            act = "view" if mod != 3 else "edit"
            ev = ws_ev(dt, "drive", email, prof, ip, [{
                "type": "access", "name": act,
                "parameters": [
                    {"name": "primary_event", "boolValue": True},
                    {"name": "owner_is_shared_drive", "boolValue": True},
                    {"name": "owner", "value": email},
                    {"name": "doc_id", "value": f"1BenignFinDoc{salt}{i:04d}"},
                    {"name": "doc_type", "value": dtype},
                    {"name": "doc_title", "value": title},
                    {"name": "visibility", "value": "people_within_domain_with_link"},
                ],
            }], f"ben-ws-{salt}-{i}")
        else:
            ev = ws_ev(dt, "calendar", email, prof, ip, [{
                "type": "event_change", "name": "change_event",
                "parameters": [
                    {"name": "event_title", "value": "Fintech Engineering Standup"},
                    {"name": "calendar_id", "value": email},
                ],
            }], f"ben-ws-{salt}-{i}")
        records.append((dt, ev))

    records.sort(key=lambda x: x[0])
    return [json.dumps(ev, separators=(",", ":")) for _, ev in records]


def build_github_events(cfg: dict, fintech_users: list[tuple[str, str]], rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 14:50:00Z
    attack_t0 = base + timedelta(minutes=20)  # 15:10:00Z
    salt = cfg["salt"]
    salt_lower = salt.lower()
    v = cfg["victim"]
    attacker_ip = cfg["attacker_ip"]
    token_id = 8840101 if cfg["salt"] == "EB918D" else 8840202

    records: list[tuple[int, dict]] = []

    def gh_base(dt: datetime, action: str, actor: str, actor_id: int, ip: str, cc: str, email: str, ua: str, tag: str) -> dict:
        ts_ms = int(dt.timestamp() * 1000)
        return {
            "action": action,
            "_document_id": doc_id_b64(f"gh-{salt}-{tag}"),
            "actor": actor,
            "actor_id": actor_id,
            "actor_ip": ip,
            "actor_location": {"country_code": cc},
            "org": "cymbal-dev",
            "org_id": 166444767,
            "business": "cymbal-fintech",
            "business_id": 144168,
            "user_agent": ua,
            "external_identity_username": email,
            "external_identity_nameid": email,
            "@timestamp": ts_ms,
        }

    # --- 10 attack-chain GITHUB events (15:10:55Z - 15:12:08Z) ---
    # 1. oauth_access_token.create
    t1 = attack_t0 + timedelta(seconds=55)
    e1 = gh_base(t1, "oauth_access_token.create", v["github_handle"], v["actor_id"], attacker_ip, "NL", v["email"], "git-repodumper/2.4.1", "atk-1")
    e1.update({"programmatic_access_type": "OAuth access token", "token_id": token_id, "scopes": ["repo", "read:org", "admin:org"]})
    records.append((e1["@timestamp"], e1))

    # 2. secret_scanning_push_protection.bypass
    t2 = attack_t0 + timedelta(seconds=70)
    e2 = gh_base(t2, "secret_scanning_push_protection.bypass", v["github_handle"], v["actor_id"], attacker_ip, "NL", v["email"], "git-repodumper/2.4.1", "atk-2")
    e2.update({
        "repo": "cymbal-dev/payment-tokenizer-core",
        "repository": "cymbal-dev/payment-tokenizer-core",
        "repository_public": False,
        "bypass_reason": "used_in_tests",
        "programmatic_access_type": "OAuth access token",
        "token_id": token_id,
    })
    records.append((e2["@timestamp"], e2))

    # 3. org.invite_member (external vendor bot)
    t3 = attack_t0 + timedelta(seconds=85)
    e3 = gh_base(t3, "org.invite_member", v["github_handle"], v["actor_id"], attacker_ip, "NL", v["email"], "git-repodumper/2.4.1", "atk-3")
    e3.update({
        "user": f"vendor-ci-bot-{salt_lower}",
        "email": f"vendor-sync-{salt_lower}@my-own-personal-domain.com",
        "invitee_email": f"vendor-sync-{salt_lower}@my-own-personal-domain.com",
        "operation_type": "create",
        "programmatic_access_type": "OAuth access token",
        "token_id": token_id,
    })
    records.append((e3["@timestamp"], e3))

    # 4-6. 3x git.clone with git-repodumper/2.4.1
    for idx, repo in enumerate([
        "cymbal-dev/payment-tokenizer-core",
        "cymbal-dev/instant-settlement-ledger",
        "cymbal-dev/card-vault-enclave",
    ]):
        dt = attack_t0 + timedelta(seconds=100 + idx * 10)
        ev = gh_base(dt, "git.clone", v["github_handle"], v["actor_id"], attacker_ip, "NL", v["email"], "git-repodumper/2.4.1", f"atk-clone-{idx}")
        ev.update({
            "transport_protocol": 1,
            "transport_protocol_name": "http",
            "repo": repo,
            "repository": repo,
            "repository_public": False,
            "programmatic_access_type": "OAuth access token",
            "token_id": token_id,
        })
        records.append((ev["@timestamp"], ev))

    # 7-10. 4 supporting attack repo/actions events from attacker IP
    for idx, (act, repo, ua) in enumerate([
        ("git.fetch", "cymbal-dev/payment-tokenizer-core", "git-repodumper/2.4.1"),
        ("git.fetch", "cymbal-dev/instant-settlement-ledger", "git-repodumper/2.4.1"),
        ("repo.access", "cymbal-dev/card-vault-enclave", "python-requests/2.32.3"),
        ("workflows.completed_workflow_run", "cymbal-dev/payment-tokenizer-core", "git-repodumper/2.4.1"),
    ]):
        dt = attack_t0 + timedelta(seconds=126 + idx * 4)
        ev = gh_base(dt, act, v["github_handle"], v["actor_id"], attacker_ip, "NL", v["email"], ua, f"atk-sup-{idx}")
        ev.update({
            "repo": repo,
            "repository": repo,
            "repository_public": False,
            "programmatic_access_type": "OAuth access token",
            "token_id": token_id,
        })
        records.append((ev["@timestamp"], ev))

    # --- 150 benign GitHub engineering events ---
    benign_users = [(u, e) for u, e in fintech_users if e != v["email"]]
    benign_repos = [
        "cymbal-dev/fintech-web-portal",
        "cymbal-dev/dispute-triage-agent",
        "cymbal-dev/ledger-reporting-ui",
        "cymbal-dev/sdk-payments-go",
        "cymbal-dev/terraform-fintech-infra",
        "cymbal-dev/fx-pricing-service",
    ]
    benign_actions = [
        ("git.fetch", "git/2.45.2"),
        ("git.push", "git/2.45.2"),
        ("pull_request.create", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Chrome/130.0.0.0"),
        ("pull_request_review.submit", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Chrome/130.0.0.0"),
        ("workflows.completed_workflow_run", "GitHub-Actions/2.319.1"),
    ]
    benign_count = 160 - len(records)
    for i in range(benign_count):
        offset_s = int((i / benign_count) * 1980) + rng.randint(0, 7)
        dt = base + timedelta(seconds=offset_s)
        uid, email = benign_users[i % len(benign_users)]
        gh_handle = uid.replace(".", "-") + "-cymbal"
        aid = 56138000 + (i % len(benign_users))
        ip = f"203.0.113.{40 + (i % 26)}"
        act, ua = benign_actions[i % len(benign_actions)]
        repo = benign_repos[i % len(benign_repos)]
        ev = gh_base(dt, act, gh_handle, aid, ip, "US", email, ua, f"ben-gh-{i}")
        ev.update({
            "transport_protocol": 1,
            "transport_protocol_name": "http",
            "repo": repo,
            "repository": repo,
            "repository_public": False,
        })
        records.append((ev["@timestamp"], ev))

    records.sort(key=lambda x: x[0])
    return [json.dumps(ev, separators=(",", ":")) for _, ev in records]


def build_cloudaudit_events(cfg: dict, fintech_users: list[tuple[str, str]], rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 14:50:00Z
    attack_t0 = base + timedelta(minutes=20)  # 15:10:00Z
    salt = cfg["salt"]
    salt_lower = salt.lower()
    attacker_ip = cfg["attacker_ip"]
    sa_key_full = f"//iam.googleapis.com/projects/{PROJECT_ID}/serviceAccounts/{CICD_SA}/keys/{cfg['key_id']}"
    sec1 = f"projects/{PROJECT_ID}/secrets/stripe-settlement-hmac-key-{salt_lower}"
    sec2 = f"projects/{PROJECT_ID}/secrets/vertex-partner-oauth-client-secret-{salt_lower}"

    records: list[tuple[datetime, dict]] = []

    def ca_ev(
        dt: datetime,
        princ: str,
        princ_subj: str,
        ip: str,
        ua: str,
        svc: str,
        method: str,
        res_name: str,
        perm: str,
        req_obj: dict,
        log_suffix: str,
        op_id: str,
        sa_key: str | None = None,
        tag: str = "",
    ) -> dict:
        ts = dt.strftime("%Y-%m-%dT%H:%M:%S.319482710Z")
        rts = (dt + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.319482710Z")
        auth = {"principalEmail": princ, "principalSubject": princ_subj}
        if sa_key:
            auth["serviceAccountKeyName"] = sa_key
        return {
            "insertId": h16(f"ca-{salt}-{tag}-{ts}"),
            "logName": f"projects/{PROJECT_ID}/logs/cloudaudit.googleapis.com%2F{log_suffix}",
            "operation": {"first": True, "id": op_id, "last": True, "producer": svc},
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": auth,
                "authorizationInfo": [{"granted": True, "permission": perm, "resource": res_name}],
                "methodName": method,
                "request": req_obj,
                "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": ua},
                "resourceName": res_name,
                "serviceName": svc,
                "status": {"code": 0},
            },
            "receiveTimestamp": rts,
            "resource": {"labels": {"project_id": PROJECT_ID}, "type": "audited_resource"},
            "severity": "NOTICE",
            "timestamp": ts,
        }

    # --- 8 attack-chain GCP_CLOUDAUDIT events (15:12:15Z - 15:12:42Z) ---
    ua_atk = "python-requests/2.32.3,gzip(gfe)"
    atk_specs = [
        (135, "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets",
         f"projects/{PROJECT_ID}", "secretmanager.secrets.list",
         {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.ListSecretsRequest", "parent": f"projects/{PROJECT_ID}"},
         "data_access", f"op-listsecrets-{salt_lower}"),
        (140, "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.GetSecret",
         sec1, "secretmanager.secrets.get",
         {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.GetSecretRequest", "name": sec1},
         "activity", f"op-getsecret-1-{salt_lower}"),
        (143, "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
         f"{sec1}/versions/latest", "secretmanager.versions.access",
         {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest", "name": f"{sec1}/versions/latest"},
         "data_access", f"op-accesssecret-1-{salt_lower}"),
        (148, "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.GetSecret",
         sec2, "secretmanager.secrets.get",
         {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.GetSecretRequest", "name": sec2},
         "activity", f"op-getsecret-2-{salt_lower}"),
        (151, "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
         f"{sec2}/versions/latest", "secretmanager.versions.access",
         {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest", "name": f"{sec2}/versions/latest"},
         "data_access", f"op-accesssecret-2-{salt_lower}"),
        (155, "cloudresourcemanager.googleapis.com", "google.cloud.resourcemanager.v1.Projects.GetIamPolicy",
         f"projects/{PROJECT_ID}", "resourcemanager.projects.getIamPolicy",
         {"resource": PROJECT_ID}, "data_access", f"op-getiam-{salt_lower}"),
        (159, "artifactregistry.googleapis.com", "google.devtools.artifactregistry.v1.ArtifactRegistry.ListRepositories",
         f"projects/{PROJECT_ID}/locations/us-central1", "artifactregistry.repositories.list",
         {"parent": f"projects/{PROJECT_ID}/locations/us-central1"}, "data_access", f"op-listrepos-{salt_lower}"),
        (162, "storage.googleapis.com", "storage.buckets.list",
         f"projects/{PROJECT_ID}", "storage.buckets.list",
         {"project": PROJECT_ID}, "data_access", f"op-listbuckets-{salt_lower}"),
    ]
    for idx, (offset_s, svc, method, res_name, perm, req_obj, lsuf, op_id) in enumerate(atk_specs):
        dt = attack_t0 + timedelta(seconds=offset_s)
        ev = ca_ev(
            dt, CICD_SA, f"serviceAccount:{CICD_SA}", attacker_ip, ua_atk,
            svc, method, res_name, perm, req_obj, lsuf, op_id,
            sa_key=sa_key_full, tag=f"atk-{idx}",
        )
        records.append((dt, ev))

    # --- 112 benign GCP_CLOUDAUDIT events ---
    benign_users = [e for _, e in fintech_users if e != cfg["victim"]["email"]]
    benign_ops = [
        ("storage.googleapis.com", "storage.objects.get",
         f"projects/_/buckets/cymbal-fintech-models/objects/dispute_classifier_v3.bin",
         "storage.objects.get", {"bucket": "cymbal-fintech-models", "object": "dispute_classifier_v3.bin"}),
        ("artifactregistry.googleapis.com", "google.devtools.artifactregistry.v1.ArtifactRegistry.ListPackages",
         f"projects/{PROJECT_ID}/locations/us-central1/repositories/fintech-services",
         "artifactregistry.packages.list", {"parent": f"projects/{PROJECT_ID}/locations/us-central1/repositories/fintech-services"}),
        ("run.googleapis.com", "google.cloud.run.v1.Services.GetService",
         f"projects/{PROJECT_ID}/locations/us-central1/services/dispute-triage-api",
         "run.services.get", {"name": f"projects/{PROJECT_ID}/locations/us-central1/services/dispute-triage-api"}),
        ("monitoring.googleapis.com", "google.monitoring.v3.MetricService.ListTimeSeries",
         f"projects/{PROJECT_ID}", "monitoring.timeSeries.list", {"name": f"projects/{PROJECT_ID}"}),
        ("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.ListSinks",
         f"projects/{PROJECT_ID}", "logging.sinks.list", {"parent": f"projects/{PROJECT_ID}"}),
        ("cloudresourcemanager.googleapis.com", "google.cloud.resourcemanager.v1.Projects.GetProject",
         f"projects/{PROJECT_ID}", "resourcemanager.projects.get", {"projectId": PROJECT_ID}),
    ]
    benign_count = 120 - len(atk_specs)
    for i in range(benign_count):
        offset_s = int((i / benign_count) * 1980) + rng.randint(0, 8)
        dt = base + timedelta(seconds=offset_s)
        svc, method, res_name, perm, req_obj = benign_ops[i % len(benign_ops)]
        if i % 3 == 0:
            princ = BENIGN_SA
            subj = f"serviceAccount:{BENIGN_SA}"
            ip = "10.120.20.41"
            ua = "google-cloud-sdk gcloud/498.0.0"
        else:
            princ = benign_users[i % len(benign_users)]
            subj = f"user:{princ}"
            ip = f"203.0.113.{40 + (i % 26)}"
            ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) CloudConsole/1.0"
        ev = ca_ev(
            dt, princ, subj, ip, ua, svc, method, res_name, perm, req_obj,
            "data_access", f"op-ben-{salt_lower}-{i:03d}", sa_key=None, tag=f"ben-{i}",
        )
        records.append((dt, ev))

    records.sort(key=lambda x: x[0])
    return [json.dumps(ev, separators=(",", ":")) for _, ev in records]


def build_scc_events(cfg: dict) -> list[str]:
    attack_t0 = cfg["base_time"] + timedelta(minutes=20)
    t_scc = (attack_t0 + timedelta(seconds=165)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    salt_lower = cfg["salt"].lower()
    fid = cfg["finding_id"]
    attacker_ip = cfg["attacker_ip"]
    sec1 = f"projects/{PROJECT_ID}/secrets/stripe-settlement-hmac-key-{salt_lower}"
    sec2 = f"projects/{PROJECT_ID}/secrets/vertex-partner-oauth-client-secret-{salt_lower}"
    ev = {
        "finding": {
            "name": f"organizations/65929162616/sources/3910284756102938475/findings/{fid}",
            "parent": "organizations/65929162616/sources/3910284756102938475",
            "resourceName": f"//cloudresourcemanager.googleapis.com/projects/{PROJECT_ID}",
            "state": "ACTIVE",
            "category": "Initial Access: Leaked Service Account Key Used",
            "externalUri": (
                "https://console.cloud.google.com/security/command-center/findingsv2;"
                f"name=organizations%2F65929162616%2Fsources%2F3910284756102938475%2Ffindings%2F{fid}"
                f"?project={PROJECT_ID}"
            ),
            "sourceProperties": {
                "detectionCategory": {
                    "ruleName": "leaked_service_account_key_used",
                    "subRuleName": "leaked_service_account_key_used",
                },
                "properties": {
                    "principalEmail": CICD_SA,
                    "callerIp": attacker_ip,
                    "project_id": PROJECT_ID,
                    "targetResources": [sec1, sec2],
                },
            },
            "securityMarks": {
                "name": f"organizations/65929162616/sources/3910284756102938475/findings/{fid}/securityMarks"
            },
            "eventTime": t_scc,
            "createTime": t_scc,
            "severity": "CRITICAL",
            "canonicalName": f"projects/{PROJECT_NUMBER}/sources/3910284756102938475/findings/{fid}",
            "findingClass": "THREAT",
            "access": {
                "principalEmail": CICD_SA,
                "callerIp": attacker_ip,
                "userAgent": "python-requests/2.32.3,gzip(gfe)",
                "serviceName": "secretmanager.googleapis.com",
                "methodName": "google.cloud.secretmanager.v1.SecretManagerService.GetSecret",
            },
        },
        "resource": {
            "name": f"//cloudresourcemanager.googleapis.com/projects/{PROJECT_NUMBER}",
            "project": f"//cloudresourcemanager.googleapis.com/projects/{PROJECT_NUMBER}",
            "projectDisplayName": PROJECT_ID,
            "parent": "//cloudresourcemanager.googleapis.com/organizations/65929162616",
            "parentDisplayName": "cymbalgroup.com",
            "type": "google.cloud.resourcemanager.Project",
            "displayName": PROJECT_ID,
            "folders": [],
        },
    }
    return [json.dumps(ev, separators=(",", ":"))]


def main():
    fintech_users = load_fintech_users()
    for cycle_name, cfg in CYCLES.items():
        rng = random.Random(cfg["seed"])
        cycle_dir = os.path.join(DIST_UC_DIR, cycle_name)
        events_dir = os.path.join(cycle_dir, "EVENTS")
        os.makedirs(events_dir, exist_ok=True)

        ws_lines = build_workspace_events(cfg, fintech_users, rng)
        gh_lines = build_github_events(cfg, fintech_users, rng)
        ca_lines = build_cloudaudit_events(cfg, fintech_users, rng)
        scc_lines = build_scc_events(cfg)

        for fname, lines in [
            ("WORKSPACE_ACTIVITY.log", ws_lines),
            ("GITHUB.log", gh_lines),
            ("GCP_CLOUDAUDIT.log", ca_lines),
            ("GCP_SECURITYCENTER_THREAT.log", scc_lines),
        ]:
            with open(os.path.join(events_dir, fname), "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        manifest_path = os.path.join(cycle_dir, "cycle_manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        manifest["vendor_attacker_ip"] = cfg["attacker_ip"]
        manifest["attacker_ip"] = cfg["attacker_ip"]
        manifest["counts"]["WORKSPACE_ACTIVITY"] = len(ws_lines)
        manifest["counts"]["GITHUB"] = len(gh_lines)
        manifest["counts"]["GCP_CLOUDAUDIT"] = len(ca_lines)
        manifest["counts"]["GCP_SECURITYCENTER_THREAT"] = len(scc_lines)
        manifest["event_counts"] = {
            "WORKSPACE_ACTIVITY": len(ws_lines),
            "GITHUB": len(gh_lines),
            "GCP_CLOUDAUDIT": len(ca_lines),
            "GCP_SECURITYCENTER_THREAT": len(scc_lines),
        }
        manifest["total_events"] = len(ws_lines) + len(gh_lines) + len(ca_lines) + len(scc_lines)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
            f.write("\n")

        print(
            f"{cycle_name}: WORKSPACE_ACTIVITY={len(ws_lines)}, GITHUB={len(gh_lines)}, "
            f"GCP_CLOUDAUDIT={len(ca_lines)}, GCP_SECURITYCENTER_THREAT={len(scc_lines)}, "
            f"total={manifest['total_events']}, attacker_ip={cfg['attacker_ip']}"
        )


if __name__ == "__main__":
    main()
