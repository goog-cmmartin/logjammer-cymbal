#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 11 (GITHUB) against Cymbal Group v1 entities."""

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
LEGACY_LOG_PATH = "./content/LogStory/usecases/GITHUB/EVENTS/GITHUB.log"

ATTACKER_PAT_IP_C1 = "198.51.100.142"
ATTACKER_PAT_IP_C2 = "203.0.113.189"


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def det_github_actor_id(handle: str) -> int:
    val = int(hashlib.sha256(f"gh_actor_id:{handle}".encode("utf-8")).hexdigest()[:8], 16)
    return 50000000 + (val % 39000000)


def det_doc_id(seed_str: str) -> str:
    raw = hashlib.sha256(f"gh_doc:{seed_str}".encode("utf-8")).digest()[:16]
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def build_workspace_user_record(u: dict, all_users: dict, ts_iso: str, is_admin: bool = False) -> dict:
    uid = u["uid"]
    ws_id = det_workspace_numeric_id(uid)
    etag_hash = hashlib.sha256(f"etag:{uid}:{ts_iso}".encode("utf-8")).hexdigest()[:28]
    mgr_uid = u.get("manager")
    mgr_email = all_users[mgr_uid]["email"] if mgr_uid and mgr_uid in all_users else "alex.a@cymbalgroup.com"
    return {
        "kind": "admin#directory#user",
        "id": ws_id,
        "etag": f'"{etag_hash}/cymbal_dir_v1"',
        "primaryEmail": u["email"],
        "name": {
            "givenName": u["given_name"],
            "familyName": u["surname_initial"],
            "fullName": u["display_name"],
        },
        "isAdmin": is_admin,
        "isDelegatedAdmin": False,
        "lastLoginTime": ts_iso,
        "creationTime": "2025-03-14T16:20:00.000Z",
        "agreedToTerms": True,
        "suspended": False,
        "archived": False,
        "changePasswordAtNextLogin": False,
        "ipWhitelisted": False,
        "languages": [{"languageCode": "en", "preference": "preferred"}],
        "customerId": "C0cymbal01",
        "orgUnitPath": f"/Cymbal Fintech/{u['department']}",
        "isMailboxSetup": True,
        "isEnrolledIn2Sv": True,
        "isEnforcedIn2Sv": True,
        "includeInGlobalAddressList": True,
        "emails": [
            {"address": u["email"], "primary": True},
            {"address": u["corporate_alias"], "primary": False},
        ],
        "externalIds": [
            {"value": u["github_handle"], "type": "custom", "customType": "github_handle"},
            {"value": str(det_github_actor_id(u["github_handle"])), "type": "custom", "customType": "github_actor_id"},
        ],
        "posixAccounts": [{"username": uid, "primary": True}],
        "organizations": [
            {
                "name": "Cymbal Fintech",
                "title": u["title"],
                "customType": "",
                "department": u["department"],
                "domain": "cymbal.dev",
                "location": u["office"],
                "primary": True,
            }
        ],
        "addresses": [{"type": "work", "formatted": "San Francisco, CA", "country": "US", "primary": True}],
        "relations": [{"value": mgr_email, "type": "manager"}],
    }


def build_udm_entities(active_users: list, active_ws: list, ts_iso: str) -> list:
    ns = "cymbal-fintech"
    records = []

    for w in active_ws:
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "CrowdStrike",
                    "product_name": "Falcon Asset Inventory",
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "asset": {
                        "hostname": w["hostname"],
                        "asset_id": f"CrowdStrike:{w['asset_uuid']}",
                        "ip": [w["ip"]],
                        "mac": [w["mac"]],
                        "platform_software": {
                            "platform": "MAC" if "macOS" in w["os"] else "LINUX",
                            "platform_version": w["os"],
                        },
                    },
                    "domain": {"name": w["fqdn"]},
                },
            }
        )

    for u in active_users:
        gh_handle = u.get("github_handle")
        gh_id = str(det_github_actor_id(gh_handle)) if gh_handle else u["okta_id"]
        aliases = [u["uid"]]
        if gh_handle:
            aliases.append(gh_handle)
            aliases.append(gh_id)
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "USER",
                    "vendor_name": "Google",
                    "product_name": "Google Workspace Directory",
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "user": {
                        "userid": u["uid"],
                        "user_display_name": u["display_name"],
                        "first_name": u["given_name"],
                        "last_name": u["surname_initial"],
                        "email_addresses": [u["email"], u["corporate_alias"]],
                        "attribute": {
                            "labels": [
                                {"key": "github_handle", "value": gh_handle or ""},
                                {"key": "github_actor_id", "value": gh_id},
                            ]
                        },
                        "title": u["title"],
                        "department": [u["department"]],
                        "product_object_id": u["okta_id"],
                    }
                },
            }
        )
    return records


def build_yaral_rules() -> dict:
    r1 = """rule demoverse_github_pat_granted_followed_by_mass_private_repo_clones {
  meta:
    author = "Google Cloud Security (Demoverse v1 Remapped)"
    description = "Detects when a Cymbal Fintech developer grants access to a fine-grained GitHub Personal Access Token prior to cloning more than 5 non-public Cymbal Fintech repositories in cymbal-dev within 30 minutes."
    type = "alert"
    severity = "High"
    priority = "High"
    platform = "GitHub"
    data_source = "github"
    mitre_attack_tactic = "Collection"
    mitre_attack_technique = "Data from Information Repositories: Code Repositories"
    mitre_attack_url = "https://attack.mitre.org/versions/v14/techniques/T1213/003/"

  events:
    $github_pat.metadata.log_type = "GITHUB"
    $github_pat.metadata.vendor_name = "GitHub" nocase
    $github_pat.metadata.product_name = "GITHUB" nocase
    $github_pat.metadata.product_event_type = "personal_access_token.access_granted"
    $github_pat.principal.user.user_display_name = $gh_actor

    $github_clone.metadata.log_type = "GITHUB"
    $github_clone.metadata.vendor_name = "GitHub" nocase
    $github_clone.metadata.product_name = "GITHUB" nocase
    $github_clone.metadata.product_event_type = "git.clone"
    $github_clone.principal.user.user_display_name = $gh_actor
    $github_clone.target.resource.name = $github_repo_name

    $github_pat.metadata.event_timestamp.seconds <= $github_clone.metadata.event_timestamp.seconds

  match:
    $gh_actor over 30m

  outcome:
    $risk_score = max(85)
    $mitre_attack_tactic = "Collection"
    $mitre_attack_technique = "Data from Information Repositories: Code Repositories"
    $mitre_attack_technique_id = "T1213.003"
    $github_repo_name_distinct_count = count_distinct($github_repo_name)
    $cloned_repositories = array_distinct($github_repo_name)
    $principal_ip = array_distinct($github_clone.principal.ip)
    $principal_user_userid = array_distinct($github_clone.principal.user.userid)
    $github_actor = array_distinct($github_clone.principal.user.user_display_name)

  condition:
    $github_pat and $github_clone and $github_repo_name_distinct_count > 5
}
"""

    r2 = """rule demoverse_github_secret_scanning_disabled_and_ssh_key_persistence {
  meta:
    author = "Google Cloud Security (Demoverse v1 Remapped)"
    description = "Detects when GitHub secret scanning or vulnerability alerts are disabled alongside rogue SSH deploy key creation or branch protection evaluation bypass in Cymbal Fintech (cymbal-dev)."
    type = "alert"
    severity = "High"
    priority = "High"
    platform = "GitHub"
    data_source = "github"
    mitre_attack_tactic = "Defense Evasion, Persistence"
    mitre_attack_technique = "Impair Defenses: Disable or Modify Tools"
    mitre_attack_url = "https://attack.mitre.org/versions/v14/techniques/T1562/001/"

  events:
    $disable.metadata.log_type = "GITHUB"
    $disable.metadata.vendor_name = "GitHub" nocase
    $disable.metadata.product_name = "GITHUB" nocase
    (
      $disable.metadata.product_event_type = "secret_scanning.disable" or
      $disable.metadata.product_event_type = "repository_vulnerability_alerts.disable" or
      $disable.metadata.product_event_type = "repository_branch_protection_evaluation.disable"
    )
    $disable.principal.ip = $src_ip

    $persist.metadata.log_type = "GITHUB"
    $persist.metadata.vendor_name = "GitHub" nocase
    $persist.metadata.product_name = "GITHUB" nocase
    (
      $persist.metadata.product_event_type = "public_key.create" or
      $persist.metadata.product_event_type = "repo.access" or
      $persist.metadata.product_event_type = "repo.transfer_outgoing"
    )
    $persist.principal.ip = $src_ip

  match:
    $src_ip over 30m

  outcome:
    $risk_score = max(85)
    $mitre_attack_tactic = "Defense Evasion"
    $mitre_attack_technique = "Impair Defenses: Disable or Modify Tools"
    $mitre_attack_technique_id = "T1562.001"
    $disabled_controls = array_distinct($disable.metadata.product_event_type)
    $persistence_actions = array_distinct($persist.metadata.product_event_type)
    $target_repos = array_distinct($persist.target.resource.name)
    $actors = array_distinct($disable.principal.user.user_display_name)

  condition:
    $disable and $persist
}
"""

    r3 = """rule demoverse_github_audit_stream_destroyed_and_auth_controls_disabled {
  meta:
    author = "Google Cloud Security (Demoverse v1 Remapped)"
    description = "Detects when a GitHub Enterprise audit log stream is destroyed alongside SAML SSO, two-factor authentication, or OAuth application restriction disablement in Cymbal Fintech."
    type = "alert"
    severity = "Critical"
    priority = "High"
    platform = "GitHub"
    data_source = "github"
    mitre_attack_tactic = "Defense Evasion"
    mitre_attack_technique = "Impair Defenses: Disable or Modify Cloud Logs"
    mitre_attack_url = "https://attack.mitre.org/versions/v14/techniques/T1562/008/"

  events:
    $audit_destroy.metadata.log_type = "GITHUB"
    $audit_destroy.metadata.vendor_name = "GitHub" nocase
    $audit_destroy.metadata.product_name = "GITHUB" nocase
    $audit_destroy.metadata.product_event_type = "audit_log_streaming.destroy"
    $audit_destroy.principal.user.user_display_name = $gh_actor

    $auth_tamper.metadata.log_type = "GITHUB"
    $auth_tamper.metadata.vendor_name = "GitHub" nocase
    $auth_tamper.metadata.product_name = "GITHUB" nocase
    (
      $auth_tamper.metadata.product_event_type = "business.disable_saml" or
      $auth_tamper.metadata.product_event_type = "business.disable_two_factor_requirement" or
      $auth_tamper.metadata.product_event_type = "org.disable_oauth_app_restrictions" or
      $auth_tamper.metadata.product_event_type = "business.recovery_codes_downloaded"
    )
    $auth_tamper.principal.user.user_display_name = $gh_actor

  match:
    $gh_actor over 30m

  outcome:
    $risk_score = max(95)
    $mitre_attack_tactic = "Defense Evasion"
    $mitre_attack_technique = "Impair Defenses: Disable or Modify Cloud Logs"
    $mitre_attack_technique_id = "T1562.008"
    $principal_ip = array_distinct($audit_destroy.principal.ip)
    $github_actor = array_distinct($audit_destroy.principal.user.user_display_name)
    $tampered_settings = array_distinct($auth_tamper.metadata.product_event_type)

  condition:
    $audit_destroy and $auth_tamper
}
"""
    return {
        "demoverse_github_pat_granted_followed_by_mass_private_repo_clones.yaral": r1,
        "demoverse_github_secret_scanning_disabled_and_ssh_key_persistence.yaral": r2,
        "demoverse_github_audit_stream_destroyed_and_auth_controls_disabled.yaral": r3,
    }


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"GITHUB:{cycle_name}:{fmt_iso_z(base_dt)}".encode("utf-8")).hexdigest()[:6].upper()
    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "GITHUB", cycle_name)
    ent_dir = os.path.join(out_dir, "ENTITIES")
    ev_dir = os.path.join(out_dir, "EVENTS")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    users = reg["users"]
    workstations = reg["workstations"]

    if cycle_idx == 1:
        victim_dev = users["yuri.l"]
        victim_admin = users["hao.l"]
        attacker_ext_ip = ATTACKER_PAT_IP_C1
    else:
        victim_dev = users["alex.c"]
        victim_admin = users["ira.m"]
        attacker_ext_ip = ATTACKER_PAT_IP_C2

    peer_devs = [users["amal.d"], users["ariel.e"], users["bola.f"]]
    mgr_users = [users["taylor.j"], users["dani.k"], users["alex.a"]]

    active_users = [victim_dev, victim_admin] + peer_devs + mgr_users
    active_ws = [
        workstations[u["primary_workstation"]]
        for u in [victim_dev, victim_admin] + peer_devs
        if u.get("primary_workstation") in workstations
    ]

    entity_ts_iso = fmt_iso_z(base_dt - timedelta(hours=2))

    # Write WORKSPACE_USERS.log and UDM_ENTITY_CONTEXT.jsonl
    ws_user_lines = []
    for u in active_users:
        is_adm = u["uid"] in ("hao.l", "ira.m", "dani.k", "taylor.j", "alex.a")
        ws_user_lines.append(json.dumps(build_workspace_user_record(u, users, entity_ts_iso, is_admin=is_adm)))
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_user_lines) + "\n")

    udm_records = build_udm_entities(active_users, active_ws, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r) + "\n")

    dev_gh = victim_dev["github_handle"]
    dev_gh_id = det_github_actor_id(dev_gh)
    dev_ws = workstations[victim_dev["primary_workstation"]]
    dev_ip = dev_ws["ip"]

    adm_gh = victim_admin["github_handle"]
    adm_gh_id = det_github_actor_id(adm_gh)
    adm_ws = workstations[victim_admin["primary_workstation"]]
    adm_ip = adm_ws["ip"]

    org_main = "cymbal-dev"
    org_main_id = 166444767
    org_sandbox = "cymbal-dev-sandbox"
    org_sandbox_id = 166558485
    biz_name = "cymbal-fintech"
    biz_id = 144168

    private_repos = [
        ("cymbal-dev/payment-tokenizer-core", 783910307),
        ("cymbal-dev/vertex-fraud-models", 783927657),
        ("cymbal-dev/instant-settlement-ledger", 783927728),
        ("cymbal-dev/card-vault-enclave", 783927752),
        ("cymbal-dev/merchant-payout-api", 783927776),
        ("cymbal-dev/risk-scoring-pipeline", 783927835),
    ]
    sandbox_repo = ("cymbal-dev-sandbox/partner-webhook-sdk", 784430150)

    pat_token_hash = base64.b64encode(hashlib.sha256(f"pat_token:{salt}".encode("utf-8")).digest()).decode("ascii")
    pat_token_id = 3085000 + int(salt[:3], 16)
    pat_name = f"cymbal-ci-sync-{salt.lower()}"
    ssh_key_title = f"cymbal-build-runner-{salt.lower()}"
    ssh_fp_raw = base64.b64encode(hashlib.sha256(f"ssh_fp:{salt}".encode("utf-8")).digest()).decode("ascii").rstrip("=")
    ssh_fingerprint = f"SHA256:{ssh_fp_raw}"
    invitee_drop_email = f"ext-contractor-{salt.lower()}@cymbal.dev"

    ua_browser = "Mozilla/5.0 (Macintosh Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    ua_git = "git/2.46.0.cymbal.1"

    events = []

    def add_ev(offset_sec: float, payload: dict):
        ts_dt = base_dt + timedelta(seconds=offset_sec)
        ts_ms = int(ts_dt.timestamp() * 1000)
        obj = dict(payload)
        obj["@timestamp"] = ts_ms
        if obj["action"] != "git.clone":
            obj["created_at"] = ts_ms
        events.append((ts_ms, ts_dt, obj))

    # Stage 0: Clean peer baseline git.clone events from Cymbal Fintech engineers on corporate MacBooks
    for p_idx, p_user in enumerate(peer_devs):
        p_gh = p_user["github_handle"]
        p_gh_id = det_github_actor_id(p_gh)
        p_ws = workstations[p_user["primary_workstation"]]
        p_repo, _ = private_repos[p_idx]
        p_tok_hash = base64.b64encode(hashlib.sha256(f"peer_pat:{p_gh}:{salt}".encode("utf-8")).digest()).decode("ascii")
        add_ev(
            10.0 + p_idx * 18.5,
            {
                "action": "git.clone",
                "_document_id": det_doc_id(f"{salt}:peer_clone:{p_idx}"),
                "actor_location": {"country_code": "US"},
                "transport_protocol": 1,
                "transport_protocol_name": "http",
                "user_agent": ua_git,
                "actor_ip": p_ws["ip"],
                "repository": p_repo,
                "repo": p_repo,
                "repository_public": False,
                "actor": p_gh,
                "actor_id": p_gh_id,
                "org": org_main,
                "org_id": org_main_id,
                "business": biz_name,
                "business_id": biz_id,
                "user": "",
                "user_id": 0,
                "hashed_token": p_tok_hash,
                "token_id": 3081000 + p_idx,
                "external_identity_username": p_user["email"],
                "external_identity_nameid": p_user["email"],
                "external_id": p_user["okta_id"],
                "programmatic_access_type": "Fine-grained personal access token",
            },
        )

    # Stage 1: Auto-approve PAT requests enabled, PAT request created from external IP, PAT access granted, and 6 rapid private repo clones + 6 zip downloads
    add_ev(
        90.0,
        {
            "action": "auto_approve_personal_access_token_requests.enable",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "user": dev_gh,
            "user_id": dev_gh_id,
            "org": org_main,
            "org_id": org_main_id,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:auto_approve_pat"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        115.2,
        {
            "action": "personal_access_token.request_created",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": attacker_ext_ip,
            "user_agent": ua_browser,
            "user_programmatic_access_name": pat_name,
            "org": org_main,
            "org_id": org_main_id,
            "business": biz_name,
            "business_id": biz_id,
            "repository_selection": "all",
            "_document_id": det_doc_id(f"{salt}:pat_req_created"),
            "operation_type": "create",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        118.6,
        {
            "action": "personal_access_token.access_granted",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "user_programmatic_access_name": pat_name,
            "repository_selection": "all",
            "org": org_main,
            "org_id": org_main_id,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:pat_granted"),
            "operation_type": "create",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    for r_idx, (r_name, r_id) in enumerate(private_repos):
        add_ev(
            135.0 + r_idx * 9.4,
            {
                "action": "git.clone",
                "_document_id": det_doc_id(f"{salt}:mass_clone:{r_idx}"),
                "actor_location": {"country_code": "US"},
                "transport_protocol": 1,
                "transport_protocol_name": "http",
                "user_agent": ua_git,
                "actor_ip": dev_ip,
                "repository": r_name,
                "repo": r_name,
                "repository_public": False,
                "actor": dev_gh,
                "actor_id": dev_gh_id,
                "org": org_main,
                "org_id": org_main_id,
                "business": biz_name,
                "business_id": biz_id,
                "user": "",
                "user_id": 0,
                "hashed_token": pat_token_hash,
                "token_id": pat_token_id,
                "external_identity_username": victim_dev["email"],
                "external_identity_nameid": victim_dev["email"],
                "external_id": victim_dev["okta_id"],
                "programmatic_access_type": "Fine-grained personal access token",
            },
        )

    for r_idx, (r_name, r_id) in enumerate(private_repos):
        add_ev(
            210.0 + r_idx * 4.2,
            {
                "action": "repo.download_zip",
                "actor": dev_gh,
                "actor_id": dev_gh_id,
                "actor_ip": dev_ip,
                "user_agent": ua_browser,
                "visibility": "internal",
                "repo": r_name,
                "repo_id": r_id,
                "public_repo": False,
                "org": org_main,
                "org_id": org_main_id,
                "_document_id": det_doc_id(f"{salt}:zip_dl:{r_idx}"),
                "operation_type": "access",
                "business": biz_name,
                "business_id": biz_id,
                "actor_location": {"country_code": "US"},
                "actor_is_bot": False,
            },
        )

    # Stage 2: Branch protection evaluation disable, SSH deploy key persistence, repo visibility change, and outgoing repo transfer
    primary_repo_name, primary_repo_id = private_repos[0]
    add_ev(
        265.0,
        {
            "action": "repository_branch_protection_evaluation.disable",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "repo": primary_repo_name,
            "repo_id": primary_repo_id,
            "org": org_main,
            "org_id": org_main_id,
            "business_id": biz_id,
            "user": dev_gh,
            "user_id": dev_gh_id,
            "business": biz_name,
            "_document_id": det_doc_id(f"{salt}:branch_prot_disable"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        282.4,
        {
            "action": "public_key.create",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "title": ssh_key_title,
            "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPO9m+rp5gxJjVwTfuS7HaUz/qxhgN8R02SHcHicHMb0",
            "fingerprint": ssh_fingerprint,
            "read_only": "false",
            "org": org_main,
            "org_id": org_main_id,
            "repo": primary_repo_name,
            "repo_id": primary_repo_id,
            "public_repo": False,
            "_document_id": det_doc_id(f"{salt}:pubkey_create"),
            "operation_type": "create",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        304.8,
        {
            "action": "repo.access",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "visibility": "public",
            "previous_visibility": "internal",
            "repo": primary_repo_name,
            "repo_id": primary_repo_id,
            "public_repo": True,
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:repo_access_public"),
            "operation_type": "modify",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        320.1,
        {
            "action": "org.transfer_outgoing",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "repo": primary_repo_name,
            "repo_id": primary_repo_id,
            "public_repo": False,
            "visibility": "private",
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:org_transfer_out"),
            "operation_type": "transfer",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        321.0,
        {
            "action": "repo.transfer_outgoing",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "repo": primary_repo_name,
            "repo_id": primary_repo_id,
            "public_repo": False,
            "visibility": "private",
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:repo_transfer_out"),
            "operation_type": "transfer",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    # Stage 3: Compromised GitHub Enterprise Admin performs integration install, disables vulnerability alerts & secret scanning, weakens SAML/2FA/OAuth, and destroys audit log stream
    sb_repo_name, sb_repo_id = sandbox_repo
    add_ev(
        380.0,
        {
            "action": "integration_installation.create",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "visibility": "internal",
            "repo": sb_repo_name,
            "repo_id": sb_repo_id,
            "public_repo": False,
            "org": org_sandbox,
            "org_id": org_sandbox_id,
            "_document_id": det_doc_id(f"{salt}:integration_create"),
            "operation_type": "modify",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        395.0,
        {
            "action": "repository_vulnerability_alerts.disable",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "visibility": "internal",
            "repo": sb_repo_name,
            "repo_id": sb_repo_id,
            "public_repo": False,
            "org": org_sandbox,
            "org_id": org_sandbox_id,
            "_document_id": det_doc_id(f"{salt}:vuln_alerts_disable"),
            "operation_type": "modify",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        410.0,
        {
            "action": "repo.archived",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "visibility": "internal",
            "repo": sb_repo_name,
            "repo_id": sb_repo_id,
            "public_repo": False,
            "org": org_sandbox,
            "org_id": org_sandbox_id,
            "_document_id": det_doc_id(f"{salt}:repo_archived"),
            "operation_type": "modify",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        430.0,
        {
            "action": "org.invite_member",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "email": invitee_drop_email,
            "invitee_email": invitee_drop_email,
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:org_invite"),
            "operation_type": "create",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        445.0,
        {
            "action": "org.block_user",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "blocked_user": peer_devs[0]["github_handle"],
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:org_block"),
            "operation_type": "create",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        452.0,
        {
            "action": "org.unblock_user",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "blocked_user": peer_devs[0]["github_handle"],
            "org": org_main,
            "org_id": org_main_id,
            "_document_id": det_doc_id(f"{salt}:org_unblock"),
            "operation_type": "remove",
            "business": biz_name,
            "business_id": biz_id,
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        470.0,
        {
            "action": "secret_scanning_alert.create",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:secret_alert_create"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        485.0,
        {
            "action": "secret_scanning.disable",
            "actor": dev_gh,
            "actor_id": dev_gh_id,
            "actor_ip": dev_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:secret_scanning_disable"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        505.0,
        {
            "action": "org.disable_oauth_app_restrictions",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "org": org_sandbox,
            "org_id": org_sandbox_id,
            "_document_id": det_doc_id(f"{salt}:disable_oauth_restr"),
            "operation_type": "remove",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        520.0,
        {
            "action": "business.remove_organization",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "org": org_sandbox,
            "org_id": org_sandbox_id,
            "_document_id": det_doc_id(f"{salt}:remove_org"),
            "operation_type": "remove",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        540.0,
        {
            "action": "business.recovery_codes_downloaded",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:recovery_codes_dl"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        555.0,
        {
            "action": "business.disable_saml",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:disable_saml"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        565.0,
        {
            "action": "business.disable_two_factor_requirement",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:disable_2fa"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        580.0,
        {
            "action": "audit_log_streaming.update",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:audit_stream_update"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        595.0,
        {
            "action": "audit_log_streaming.destroy",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:audit_stream_destroy"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    add_ev(
        610.0,
        {
            "action": "business.delete",
            "actor": adm_gh,
            "actor_id": adm_gh_id,
            "actor_ip": adm_ip,
            "user_agent": ua_browser,
            "name": biz_name,
            "business": biz_name,
            "business_id": biz_id,
            "_document_id": det_doc_id(f"{salt}:business_delete"),
            "operation_type": "modify",
            "actor_location": {"country_code": "US"},
            "actor_is_bot": False,
        },
    )

    events.sort(key=lambda x: x[0])
    gh_lines = [json.dumps(x[2], separators=(",", ":")) for x in events]
    with open(os.path.join(ev_dir, "GITHUB.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(gh_lines) + "\n")

    rules = build_yaral_rules()
    for rname, rtext in rules.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rtext)

    uc_def = {
        "name": "GITHUB",
        "display_name": "GitHub Enterprise Supply-Chain Mass Cloning & Audit Log Tampering",
        "business_unit": "cymbal-fintech",
        "soar_environment": "Cymbal Fintech",
        "siem_namespace": "cymbal-fintech",
        "cycle": cycle_name,
        "salt": salt,
        "compromised_developer_email": victim_dev["email"],
        "compromised_developer_github_handle": dev_gh,
        "compromised_developer_workstation": dev_ws["hostname"],
        "compromised_developer_ip": dev_ip,
        "compromised_admin_email": victim_admin["email"],
        "compromised_admin_github_handle": adm_gh,
        "compromised_admin_workstation": adm_ws["hostname"],
        "compromised_admin_ip": adm_ip,
        "attacker_external_ip": attacker_ext_ip,
        "pat_name": pat_name,
        "ssh_key_title": ssh_key_title,
        "invitee_drop_email": invitee_drop_email,
        "rules": list(rules.keys()),
        "playbooks": ["GitHub Enterprise - Mass Repository Exfiltration & Control Tampering"],
        "event_counts": {"GITHUB": len(gh_lines)},
        "entity_counts": {
            "WORKSPACE_USERS": len(ws_user_lines),
            "UDM_ENTITY_CONTEXT": len(udm_records),
        },
    }
    with open(os.path.join(out_dir, "UseCaseDefinition.json"), "w", encoding="utf-8") as f:
        json.dump(uc_def, f, indent=2)

    t_min_dt = events[0][1]
    t_max_dt = events[-1][1]
    time_map = {
        "use_case": "GITHUB",
        "cycle": cycle_name,
        "salt": salt,
        "earliest_event_time": fmt_iso_z(t_min_dt),
        "latest_event_time": fmt_iso_z(t_max_dt),
        "span_seconds": round((t_max_dt - t_min_dt).total_seconds(), 3),
        "compromised_developer": victim_dev["email"],
        "compromised_developer_github": dev_gh,
        "compromised_admin": victim_admin["email"],
        "compromised_admin_github": adm_gh,
    }
    with open(os.path.join(out_dir, "time_map.json"), "w", encoding="utf-8") as f:
        json.dump(time_map, f, indent=2)

    return uc_def


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)

    c1_dt = datetime(2026, 11, 4, 18, 10, 0, tzinfo=timezone.utc)
    c2_dt = datetime(2026, 11, 5, 11, 25, 0, tzinfo=timezone.utc)

    c1 = compile_cycle(reg, 1, c1_dt)
    c2 = compile_cycle(reg, 2, c2_dt)

    print("=== Compiled Use Case 11: GITHUB ===")
    for c in (c1, c2):
        print(
            f"  {c['cycle']} (salt={c['salt']}): dev={c['compromised_developer_email']} ({c['compromised_developer_github_handle']} @ {c['compromised_developer_workstation']} / {c['compromised_developer_ip']}), "
            f"admin={c['compromised_admin_email']} ({c['compromised_admin_github_handle']} @ {c['compromised_admin_workstation']} / {c['compromised_admin_ip']}), "
            f"events={c['event_counts']}, entities={c['entity_counts']}"
        )


if __name__ == "__main__":
    main()
