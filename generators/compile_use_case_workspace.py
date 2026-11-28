#!/usr/bin/env python3
"""Compiler for Use Case 17: WORKSPACE (LogStory/usecases/WORKSPACE).

Remaps legacy mydomain.org / mydomain.com / C031ufmab Google Workspace logs
into Cymbal Group HQ (cymbalgroup.com, customerId C08cymbalhq, organization
65929162616, siem_namespace cymbal-hq) across cycle_01 and cycle_02.
"""

import datetime
import hashlib
import json
import os
import re

BASE_DIR = "."
RAW_DIR = os.path.join(BASE_DIR, "scratch/content/LogStory/usecases/WORKSPACE")
PROTO_DIR = os.path.join(BASE_DIR, "scratch/prototype")
REG_PATH = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
DIST_UC_DIR = os.path.join(PROTO_DIR, "dist/use_cases/WORKSPACE")
SNAP_PATH = os.path.join(PROTO_DIR, "dist/entity_context/udm_entity_snapshot.jsonl")

ORG_ID = "65929162616"
CUSTOMER_ID = "C08cymbalhq"
PRIMARY_DOMAIN = "cymbalgroup.com"
CORP_ALIAS_DOMAIN = "corp.cymbalgroup.com"
ATTACKER_IP_1 = "209.107.216.4"
ATTACKER_IP_2 = "198.51.100.142"
ATTACKER_IP_3 = "192.0.2.214"


def shift_iso_ts(ts_str: str, base_date: str = "2026-11-08") -> str:
    # Keep time-of-day and fractional seconds while moving 2023 dates to Nov 2026
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2}(?:\.\d+)?)Z$", ts_str)
    if not m:
        return ts_str
    return f"{base_date}T{m.group(4)}Z"


def ws_profile_id(u: dict) -> str:
    rid = u["ad_sid"].split("-")[-1]
    return f"108{rid}{ORG_ID}"


def build_rules() -> dict[str, str]:
    r1 = """rule demoverse_workspace_auth_downgrade_and_out_of_domain_forwarding {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Correlates Google Workspace phishing or suspicious login alerts and 2SV disablement or out-of-domain email forwarding with strong authentication disablement or OAuth application allowlist removal in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Persistence, Defense Evasion, Credential Access"
    mitre_attack_technique = "T1556, T1114.003"
    use_case = "WORKSPACE"
    soar_environment = "Cymbal Group HQ"

  events:
    $initial_compromise.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    (
      $initial_compromise.metadata.log_type = "WORKSPACE_ALERTS" or
      (
        $initial_compromise.metadata.log_type = "WORKSPACE_ACTIVITY" and
        (
          $initial_compromise.metadata.product_event_type = "2sv_disable" or
          $initial_compromise.metadata.product_event_type = "email_forwarding_out_of_domain" or
          $initial_compromise.metadata.product_event_type = "login_success"
        )
      )
    )

    $policy_downgrade.metadata.base_labels.namespaces = $ns
    (
      (
        $policy_downgrade.metadata.log_type = "WORKSPACE_ACTIVITY" and
        (
          $policy_downgrade.metadata.product_event_type = "ALLOW_STRONG_AUTHENTICATION" or
          $policy_downgrade.metadata.product_event_type = "ENFORCE_STRONG_AUTHENTICATION" or
          $policy_downgrade.metadata.product_event_type = "CHANGE_APPLICATION_SETTING" or
          $policy_downgrade.metadata.product_event_type = "AUTHORIZE_API_CLIENT_ACCESS"
        )
      ) or
      (
        $policy_downgrade.metadata.log_type = "GCP_CLOUDAUDIT" and
        $policy_downgrade.target.application = "admin.googleapis.com" and
        $policy_downgrade.metadata.product_event_type = "google.admin.AdminService.enforceStrongAuthentication"
      )
    )

  match:
    $ns over 2h

  outcome:
    $risk_score = max(90)
    $compromised_admins = array_distinct($policy_downgrade.principal.user.email_addresses)
    $source_ips = array_distinct($policy_downgrade.principal.ip)
    $downgraded_events = array_distinct($policy_downgrade.metadata.product_event_type)

  condition:
    $initial_compromise and $policy_downgrade
}
"""

    r2 = """rule demoverse_workspace_admin_role_escalation_and_domain_trust {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Detects a compromised Google Workspace administrator granting _SEED_ADMIN_ROLE or _SERVICE_ADMIN_ROLE privileges alongside adding external trusted domains, modifying SAML2 service providers, or initiating a Workspace data transfer in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Privilege Escalation, Persistence"
    mitre_attack_technique = "T1098.003, T1484.002"
    use_case = "WORKSPACE"
    soar_environment = "Cymbal Group HQ"

  events:
    $role_grant.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $role_grant.metadata.log_type = "WORKSPACE_ACTIVITY"
    (
      $role_grant.metadata.product_event_type = "ASSIGN_ROLE" or
      $role_grant.metadata.product_event_type = "CREATE_ROLE" or
      $role_grant.metadata.product_event_type = "ADD_GROUP_MEMBER" or
      $role_grant.metadata.product_event_type = "CREATE_USER"
    )
    $role_grant.principal.user.email_addresses = $admin_email

    $federation_tamper.metadata.base_labels.namespaces = $ns
    $federation_tamper.metadata.log_type = "WORKSPACE_ACTIVITY"
    (
      $federation_tamper.metadata.product_event_type = "ADD_TRUSTED_DOMAINS" or
      $federation_tamper.metadata.product_event_type = "CREATE_SAML2_SERVICE_PROVIDER_CONFIG" or
      $federation_tamper.metadata.product_event_type = "DELETE_SAML2_SERVICE_PROVIDER_CONFIG" or
      $federation_tamper.metadata.product_event_type = "CREATE_DATA_TRANSFER_REQUEST"
    )
    $federation_tamper.principal.user.email_addresses = $admin_email

  match:
    $ns, $admin_email over 2h

  outcome:
    $risk_score = max(95)
    $actor_email = array_distinct($admin_email)
    $source_ips = array_distinct($role_grant.principal.ip)
    $admin_actions = array_distinct($federation_tamper.metadata.product_event_type)

  condition:
    $role_grant and $federation_tamper
}
"""

    r3 = """rule demoverse_workspace_drive_label_removal_and_external_exfiltration {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Correlates Google Drive Sensitive classification label removal or external sharing with mass Drive document copy/download/deletion or Chrome Enterprise dangerous download bypass in Cymbal Group HQ."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion, Exfiltration, Impact"
    mitre_attack_technique = "T1567.002, T1485"
    use_case = "WORKSPACE"
    soar_environment = "Cymbal Group HQ"

  events:
    $exposure.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    (
      (
        $exposure.metadata.log_type = "WORKSPACE_ACTIVITY" and
        (
          $exposure.metadata.product_event_type = "label_removed" or
          $exposure.metadata.product_event_type = "change_user_access" or
          $exposure.metadata.product_event_type = "change_document_visibility" or
          $exposure.metadata.product_event_type = "change_document_access_scope"
        )
      ) or
      (
        $exposure.metadata.log_type = "CHROME_MANAGEMENT" and
        $exposure.metadata.product_event_type = "dangerousDownloadEvent"
      )
    )

    $exfil_or_delete.metadata.base_labels.namespaces = $ns
    $exfil_or_delete.metadata.log_type = "WORKSPACE_ACTIVITY"
    (
      $exfil_or_delete.metadata.product_event_type = "download" or
      $exfil_or_delete.metadata.product_event_type = "source_copy" or
      $exfil_or_delete.metadata.product_event_type = "email_as_attachment" or
      $exfil_or_delete.metadata.product_event_type = "delete" or
      $exfil_or_delete.metadata.product_event_type = "attachment_download"
    )

  match:
    $ns over 2h

  outcome:
    $risk_score = max(85)
    $actors = array_distinct($exfil_or_delete.principal.user.email_addresses)
    $target_files = array_distinct($exfil_or_delete.target.resource.name)
    $exfil_actions = array_distinct($exfil_or_delete.metadata.product_event_type)

  condition:
    $exposure and $exfil_or_delete
}
"""
    return {
        "demoverse_workspace_auth_downgrade_and_out_of_domain_forwarding.yaral": r1,
        "demoverse_workspace_admin_role_escalation_and_domain_trust.yaral": r2,
        "demoverse_workspace_drive_label_removal_and_external_exfiltration.yaral": r3,
    }


def compile_cycle(
    cycle_name: str,
    cycle_idx: int,
    reg: dict,
    raw_chrome: str,
    raw_ca: str,
    raw_ws_act: list[str],
    raw_ws_alerts: list[str],
    udm_snap_lines: list[str],
) -> dict:
    salt = hashlib.sha256(f"WORKSPACE:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()
    base_date = "2026-11-08" if cycle_idx == 1 else "2026-11-14"

    # Cohort of 10 Cymbal Group HQ users (3 IT admins + 7 HR/Legal users)
    cohort_uids = [
        "izumi.l",
        "jie.m",
        "kai.n",
        "raha.d",
        "rosario.e",
        "sasha.f",
        "tal.g",
        "taylor.h",
        "tristan.j",
        "yuri.k",
    ]
    users_by_uid = {uid: reg["users"][uid] for uid in cohort_uids}
    ws_by_uid = {uid: reg["workstations"][reg["users"][uid]["primary_workstation"]] for uid in cohort_uids}

    if cycle_idx == 1:
        role_uids = {
            "admin": "izumi.l",
            "sec_admin": "jie.m",
            "victim1": "raha.d",
            "victim2": "rosario.e",
            "collab1": "sasha.f",
            "collab2": "tal.g",
            "collab3": "taylor.h",
            "collab4": "tristan.j",
        }
    else:
        role_uids = {
            "admin": "jie.m",
            "sec_admin": "kai.n",
            "victim1": "rosario.e",
            "victim2": "sasha.f",
            "collab1": "tal.g",
            "collab2": "taylor.h",
            "collab3": "tristan.j",
            "collab4": "yuri.k",
        }

    role_users = {k: users_by_uid[uid] for k, uid in role_uids.items()}
    admin_u = role_users["admin"]
    sec_u = role_users["sec_admin"]
    v1_u = role_users["victim1"]
    v2_u = role_users["victim2"]
    c1_u = role_users["collab1"]
    c2_u = role_users["collab2"]
    c3_u = role_users["collab3"]
    c4_u = role_users["collab4"]
    admin_ws = ws_by_uid[role_uids["admin"]]

    exfil_ext_email = f"exfil-operator-{salt_lower}@my-own-personal-domain.com"
    drop_ext_email = f"drop-collector-{salt_lower}@myownpersonaldomain.com"
    phish_sender_email = "auth-verify@my-own-personal-domain.com"
    trusted_ext_domain = "my-own-personal-domain.com"
    oauth_ext_domain = "myownpersonaldomain.com"
    chrome_payload_name = f"cymbal_payroll_bonus_update_{salt_lower}.hta"
    chrome_payload_url = f"https://cdn-drop.my-own-personal-domain.com/{chrome_payload_name}"

    doc_board_deck = f"Cymbal_Board_Audit_Committee_Deck_Q4_{salt}.pptx"
    doc_ma_valuation = f"Project_Northstar_MA_Target_Valuation_{salt}.xlsx"
    doc_exec_comp = f"Cymbal_HQ_Executive_Compensation_Ledger_2026_{salt}.xlsx"
    doc_merger_base = f"Cymbal_Merger_Regulatory_Filing_Draft_{salt}"

    # Map all 26 legacy emails to canonical Cymbal Group HQ or external attacker emails
    email_map = {
        "admin@mydomain.com": admin_u["email"],
        "admin@mydomain.org": admin_u["email"],
        "marta@mydomain.org": admin_u["email"],
        "anna.cisa@mydomain.com": admin_u["email"],
        "intern@mydomain.org": sec_u["email"],
        "martu@mydomain.org": sec_u["email"],
        "cristina.beltran@mydomain.com": sec_u["email"],
        "tatas@mydomain.org": v1_u["email"],
        "tahres@mydomain.org": v1_u["email"],
        "becky.live@mydomain.com": v1_u["email"],
        "tasat@mydomain.org": v2_u["email"],
        "socrates@mydomain.org": v2_u["email"],
        "carina.ley@mydomain.com": v2_u["email"],
        "david@mydomain.com": c1_u["email"],
        "hasan@mydomain.org": c1_u["email"],
        "marc@mydomain.com": c1_u["email"],
        "marta.barra@mydomain.com": c1_u["email"],
        "ruth@mydomain.com": c2_u["email"],
        "tarik@mydomain.org": c2_u["email"],
        "john@mydomain.com": c2_u["email"],
        "albert@mydomain.com": c3_u["email"],
        "joshua.dolors@mydomain.com": c3_u["email"],
        "alina.levine@mydomain.com": c3_u["email"],
        "jon.sanchez@mydomain.com": c4_u["email"],
        "sensitive@mydomain.org": c4_u["email"],
        "admins@mydomain.com": f"admins@{PRIMARY_DOMAIN}",
        "taylor@externaldomain.com": exfil_ext_email,
        "alina.levine@gmail.com": exfil_ext_email,
        "myfakeuser@gmail.com": drop_ext_email,
        "renaq111@gmail.com": phish_sender_email,
    }

    user_by_email = {u["email"]: u for u in users_by_uid.values()}

    out_dir = os.path.join(DIST_UC_DIR, cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    # 1. EVENTS/CHROME_MANAGEMENT.log
    cm_obj = json.loads(raw_chrome)
    cm_epoch = 1794132859.644 if cycle_idx == 1 else 1794651259.644
    cm_obj["time"] = f"{cm_epoch:.3f}"
    cm_obj["device_name"] = admin_ws["hostname"]
    cm_obj["device_user"] = admin_u["uid"]
    cm_obj["profile_user"] = admin_u["email"]
    cm_obj["url"] = chrome_payload_url
    cm_obj["content_name"] = chrome_payload_name
    cm_obj["device_id"] = admin_ws["asset_uuid"]
    cm_obj["directory_device_id"] = admin_ws["asset_uuid"]
    cm_obj["os_platform"] = "Windows"
    cm_obj["os_version"] = "11.0.26100"
    cm_obj["browser_version"] = "142.0.7390.54"
    cm_obj["user_agent"] = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
    )
    with open(os.path.join(ev_dir, "CHROME_MANAGEMENT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(cm_obj, separators=(",", ":")) + "\n")

    # 2. EVENTS/GCP_CLOUDAUDIT.log
    ca_obj = json.loads(raw_ca)
    ca_obj["protoPayload"]["authenticationInfo"]["principalEmail"] = admin_u["email"]
    ca_obj["protoPayload"]["requestMetadata"]["callerIp"] = ATTACKER_IP_1
    ca_obj["protoPayload"]["resourceName"] = f"organizations/{ORG_ID}/securitySettings"
    ca_obj["logName"] = f"organizations/{ORG_ID}/logs/cloudaudit.googleapis.com%2Factivity"
    ca_obj["timestamp"] = shift_iso_ts(ca_obj["timestamp"], base_date)
    ca_obj["receiveTimestamp"] = shift_iso_ts(ca_obj["receiveTimestamp"], base_date)
    for ev in ca_obj["protoPayload"].get("metadata", {}).get("event", []):
        for p in ev.get("parameter", []):
            if p.get("name") == "ORG_UNIT_NAME":
                p["value"] = "Cymbal Group HQ"
    with open(os.path.join(ev_dir, "GCP_CLOUDAUDIT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(ca_obj, separators=(",", ":")) + "\n")

    # 3. EVENTS/WORKSPACE_ALERTS.log
    ws_alert_lines = []
    for line in raw_ws_alerts:
        ao = json.loads(line)
        ao["customerId"] = CUSTOMER_ID
        if "metadata" in ao:
            ao["metadata"]["customerId"] = CUSTOMER_ID
        for tk in ("createTime", "startTime", "endTime", "updateTime"):
            if tk in ao:
                ao[tk] = shift_iso_ts(ao[tk], base_date)
            if "metadata" in ao and tk in ao["metadata"]:
                ao["metadata"][tk] = shift_iso_ts(ao["metadata"][tk], base_date)
        data = ao.get("data", {})
        if "email" in data and data["email"] in email_map:
            data["email"] = email_map[data["email"]]
        if "domainId" in data and "customerPrimaryDomain" in data["domainId"]:
            data["domainId"]["customerPrimaryDomain"] = PRIMARY_DOMAIN
        if "maliciousEntity" in data and data["maliciousEntity"].get("fromHeader") in email_map:
            data["maliciousEntity"]["fromHeader"] = email_map[data["maliciousEntity"]["fromHeader"]]
        elif "maliciousEntity" in data and data["maliciousEntity"].get("fromHeader") == "":
            data["maliciousEntity"]["fromHeader"] = phish_sender_email
        if "loginDetails" in data:
            if "loginTime" in data["loginDetails"]:
                data["loginDetails"]["loginTime"] = shift_iso_ts(data["loginDetails"]["loginTime"], base_date)
            data["loginDetails"]["ipAddress"] = ATTACKER_IP_1
        for msg in data.get("messages", []):
            if msg.get("recipient") in email_map:
                msg["recipient"] = email_map[msg["recipient"]]
            for mtk in ("date", "sentTime"):
                if mtk in msg:
                    msg[mtk] = shift_iso_ts(msg[mtk], base_date)
        ws_alert_lines.append(json.dumps(ao, separators=(",", ":")))
    with open(os.path.join(ev_dir, "WORKSPACE_ALERTS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_alert_lines) + "\n")

    # 4. EVENTS/WORKSPACE_ACTIVITY.log
    ws_act_lines = []
    ip_map = {
        "79.116.179.124": ATTACKER_IP_1,
        "79.116.179.125": ATTACKER_IP_1,
        "79.154.246.114": ATTACKER_IP_2,
        "57.133.7.54": ATTACKER_IP_2,
        "79.154.254.6": ATTACKER_IP_3,
    }
    doc_title_map = {
        "my-document-in-drive": doc_board_deck,
        "sensitive-sheet": doc_ma_valuation,
        "bigquery-financial-results-export-2023": doc_exec_comp,
        "My External Doc": f"{doc_merger_base}_v1.docx",
        "My External Doc 2": f"{doc_merger_base}_v2.docx",
        "My External Doc 3": f"{doc_merger_base}_v3.docx",
        "Copy of My External Doc": f"Copy of {doc_merger_base}_v1.docx",
        "Copy of My External Doc 2": f"Copy of {doc_merger_base}_v2.docx",
        "Copy of My External Doc 3": f"Copy of {doc_merger_base}_v3.docx",
        "My External Doc 7": f"{doc_merger_base}_Exhibit_A.docx",
        "My External Doc 8": f"{doc_merger_base}_Exhibit_B.docx",
        "My External Doc 9": f"{doc_merger_base}_Exhibit_C.docx",
        "NewForm": f"Cymbal_HQ_Executive_Offsite_Attestation_{salt}",
    }

    for line in raw_ws_act:
        o = json.loads(line)
        o["id"]["customerId"] = CUSTOMER_ID
        o["id"]["time"] = shift_iso_ts(o["id"]["time"], base_date)
        if o.get("ipAddress") in ip_map:
            o["ipAddress"] = ip_map[o["ipAddress"]]
        elif not o.get("ipAddress"):
            o["ipAddress"] = ATTACKER_IP_1

        actor = o.get("actor", {})
        raw_actor_email = actor.get("email", "")
        if raw_actor_email in email_map:
            mapped_actor_email = email_map[raw_actor_email]
        else:
            # Lines 14, 16, 17, 18 had empty actor.email and profileId 105353206017972753368 (intern@mydomain.org)
            mapped_actor_email = sec_u["email"]
        actor["email"] = mapped_actor_email
        if mapped_actor_email in user_by_email:
            actor["profileId"] = ws_profile_id(user_by_email[mapped_actor_email])

        for ev in o.get("events", []):
            for p in ev.get("parameters", []):
                pname = p.get("name", "")
                if "value" in p:
                    val = p["value"]
                    if val in email_map:
                        p["value"] = email_map[val]
                    elif val in doc_title_map:
                        p["value"] = doc_title_map[val]
                    elif pname == "DOMAIN_NAME" and val == "example.com":
                        p["value"] = trusted_ext_domain
                    elif pname == "DOMAIN_NAME" and val == "domain.com":
                        p["value"] = oauth_ext_domain
                    elif pname == "ORG_UNIT_NAME" and val == "Finance":
                        p["value"] = "People and Legal"
                    elif pname == "NEW_VALUE" and val == "/Finance":
                        p["value"] = "/Cymbal Group HQ/People and Legal"
                    elif pname == "NEW_VALUE" and val == "2023-08-14":
                        p["value"] = f"{base_date}"
                if "multiValue" in p:
                    new_mv = []
                    for mv in p["multiValue"]:
                        if mv in email_map:
                            new_mv.append(email_map[mv])
                        elif mv in doc_title_map:
                            new_mv.append(doc_title_map[mv])
                        else:
                            new_mv.append(mv)
                    p["multiValue"] = new_mv
        ws_act_lines.append(json.dumps(o, separators=(",", ":")))

    with open(os.path.join(ev_dir, "WORKSPACE_ACTIVITY.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_act_lines) + "\n")

    # 5. ENTITIES/WORKSPACE_USERS.log and ENTITIES/WINDOWS_AD.log
    ws_user_lines = []
    ad_lines = []
    cohort_emails = set()
    cohort_hosts = set()
    for uid in cohort_uids:
        u = users_by_uid[uid]
        w = ws_by_uid[uid]
        mgr_email = (
            reg["users"][u["manager"]]["email"]
            if u.get("manager") in reg["users"]
            else "alex.a@cymbalgroup.com"
        )
        cohort_emails.add(u["email"])
        cohort_hosts.add(w["hostname"])
        is_it_admin = uid in ("izumi.l", "jie.m", "kai.n")
        ws_user_lines.append(
            json.dumps(
                {
                    "kind": "admin#directory#user",
                    "id": ws_profile_id(u),
                    "customerId": CUSTOMER_ID,
                    "primaryEmail": u["email"],
                    "name": {
                        "givenName": u["given_name"],
                        "familyName": u["surname_initial"],
                        "fullName": u["display_name"],
                    },
                    "isAdmin": is_it_admin,
                    "isDelegatedAdmin": is_it_admin,
                    "creationTime": "2024-01-15T09:00:00.000Z",
                    "lastLoginTime": f"{base_date}T09:05:00.000Z",
                    "Suspended": False,
                    "orgUnitPath": f"/Cymbal Group HQ/{u['department']}",
                    "organizations": [
                        {
                            "title": u["title"],
                            "primary": True,
                            "department": u["department"],
                            "description": "Cymbal Group HQ",
                        }
                    ],
                    "relations": [{"value": mgr_email, "type": "manager"}],
                    "emails": [
                        {"address": u["email"], "primary": True},
                        {"address": u["corporate_alias"]},
                    ],
                },
                separators=(",", ":"),
            )
        )

        sid_val = u["ad_sid"]
        dom_sid = "-".join(sid_val.split("-")[:-1])
        user_guid_hex = hashlib.sha256(f"ad_user_guid:{u['uid']}".encode("utf-8")).hexdigest()[:32]
        user_guid = f"{user_guid_hex[:8]}-{user_guid_hex[8:12]}-{user_guid_hex[12:16]}-{user_guid_hex[16:20]}-{user_guid_hex[20:32]}"
        comp_rid = 2000 + int(w["hostname"].split("-")[-1])
        comp_sid = f"{dom_sid}-{comp_rid}"

        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "user",
                    "ObjectGUID": user_guid,
                    "SamAccountName": u["ad_samaccountname"],
                    "sAMAccountName": u["ad_samaccountname"],
                    "UserPrincipalName": u["email"],
                    "userPrincipalName": u["email"],
                    "GivenName": u["given_name"],
                    "Surname": u["surname_initial"],
                    "DisplayName": f"CYMBAL\\{u['uid']}",
                    "Name": u["display_name"],
                    "EmailAddress": u["email"],
                    "mail": u["email"],
                    "Department": u["department"],
                    "Title": u["title"],
                    "Company": "Cymbal Group HQ",
                    "Office": u["office"],
                    "Enabled": True,
                    "objectCategory": "CN=Person,CN=Schema,CN=Configuration,DC=corp,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={u['display_name']},OU={u['department']},DC=corp,DC=cymbalgroup,DC=com",
                    "Manager": "CN=Alex A.,OU=Executive,DC=corp,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": dom_sid,
                            "Value": dom_sid,
                        },
                        "Value": sid_val,
                    },
                },
                separators=(",", ":"),
            )
        )
        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "computer",
                    "ObjectGUID": w["asset_uuid"],
                    "DNSHostName": w["fqdn"],
                    "Name": w["hostname"],
                    "CN": w["hostname"],
                    "cn": w["hostname"],
                    "SamAccountName": f"{w['hostname']}$",
                    "UserPrincipalName": None,
                    "Enabled": True,
                    "IPv4Address": w["ip"],
                    "OperatingSystem": w["os"],
                    "OperatingSystemVersion": "11.0.26100",
                    "objectCategory": "CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={w['hostname']},OU=Workstations,DC=corp,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": dom_sid,
                            "Value": dom_sid,
                        },
                        "Value": comp_sid,
                    },
                },
                separators=(",", ":"),
            )
        )

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_user_lines) + "\n")
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 6. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_out = []
    for line in udm_snap_lines:
        obj = json.loads(line)
        ent = obj.get("entity", {})
        if "user" in ent:
            emails = set(ent["user"].get("email_addresses", []))
            uid_val = ent["user"].get("userid", "")
            if emails & cohort_emails or uid_val in cohort_uids:
                udm_out.append(line)
        elif "asset" in ent:
            h = ent["asset"].get("hostname", "")
            if h in cohort_hosts:
                udm_out.append(line)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(udm_out) + "\n")

    # 7. Rules
    for rname, rbody in build_rules().items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    # 8. cycle_manifest.json
    manifest = {
        "use_case": "WORKSPACE",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-hq",
        "soar_environment": "Cymbal Group HQ",
        "siem_namespace": "cymbal-hq",
        "primary_domain": PRIMARY_DOMAIN,
        "customer_id": CUSTOMER_ID,
        "gcp_org_id": ORG_ID,
        "compromised_super_admin": {
            "uid": admin_u["uid"],
            "email": admin_u["email"],
            "workstation": admin_ws["hostname"],
            "workstation_ip": admin_ws["ip"],
            "profile_id": ws_profile_id(admin_u),
        },
        "secondary_delegated_admin": {
            "uid": sec_u["uid"],
            "email": sec_u["email"],
            "workstation": ws_by_uid[role_uids["sec_admin"]]["hostname"],
            "workstation_ip": ws_by_uid[role_uids["sec_admin"]]["ip"],
            "profile_id": ws_profile_id(sec_u),
        },
        "targeted_legal_director": {
            "uid": v1_u["uid"],
            "email": v1_u["email"],
            "workstation": ws_by_uid[role_uids["victim1"]]["hostname"],
            "profile_id": ws_profile_id(v1_u),
        },
        "targeted_corporate_counsel": {
            "uid": v2_u["uid"],
            "email": v2_u["email"],
            "workstation": ws_by_uid[role_uids["victim2"]]["hostname"],
            "profile_id": ws_profile_id(v2_u),
        },
        "external_exfil_account": exfil_ext_email,
        "external_forwarding_account": drop_ext_email,
        "phishing_sender": phish_sender_email,
        "chrome_bypassed_payload": chrome_payload_name,
        "exfiltrated_drive_docs": [
            doc_board_deck,
            doc_ma_valuation,
            doc_exec_comp,
            f"{doc_merger_base}_v1.docx",
            f"{doc_merger_base}_v2.docx",
            f"{doc_merger_base}_v3.docx",
        ],
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main() -> None:
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(os.path.join(RAW_DIR, "EVENTS/CHROME_MANAGEMENT.log"), "r", encoding="utf-8") as f:
        raw_chrome = f.read().strip()
    with open(os.path.join(RAW_DIR, "EVENTS/GCP_CLOUDAUDIT.log"), "r", encoding="utf-8") as f:
        raw_ca = f.read().strip()
    with open(os.path.join(RAW_DIR, "EVENTS/WORKSPACE_ACTIVITY.log"), "r", encoding="utf-8") as f:
        raw_ws_act = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/WORKSPACE_ALERTS.log"), "r", encoding="utf-8") as f:
        raw_ws_alerts = [l.strip() for l in f if l.strip()]
    with open(SNAP_PATH, "r", encoding="utf-8") as f:
        udm_snap_lines = [l.strip() for l in f if l.strip()]

    for idx, cyc in enumerate(["cycle_01", "cycle_02"], start=1):
        m = compile_cycle(cyc, idx, reg, raw_chrome, raw_ca, raw_ws_act, raw_ws_alerts, udm_snap_lines)
        print(
            f"[+] Compiled WORKSPACE/{cyc} (salt={m['salt']}, "
            f"admin={m['compromised_super_admin']['email']}, "
            f"sec={m['secondary_delegated_admin']['email']}, "
            f"victim1={m['targeted_legal_director']['email']})"
        )


if __name__ == "__main__":
    main()
