#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 13 (OKTA) against Cymbal Group HQ v1 entities."""

import copy
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
LEGACY_OKTA_LOG = "./content/LogStory/usecases/OKTA/EVENTS/OKTA.log"


def fmt_iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fmt_iso_sec(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def ad_dn_dc_parts(ad_domain: str) -> str:
    return ",".join(f"DC={part}" for part in ad_domain.split("."))


def split_display_name(u: dict) -> tuple:
    parts = u["display_name"].split(" ", 1)
    first = parts[0]
    last = parts[1].rstrip(".") if len(parts) > 1 else u["surname_initial"]
    return first, last


def build_okta_user_context_record(
    u: dict,
    all_users: dict,
    business_units: dict,
    last_login_iso: str,
    last_updated_iso: str,
    idx: int,
) -> dict:
    bu_cfg = business_units[u["business_unit"]]
    hq_loc = bu_cfg["hq_location"]
    first_name, last_name = split_display_name(u)
    emp_num = str(1050 + idx)
    phone_hash = int(hashlib.sha256(f"phone:{u['uid']}".encode("utf-8")).hexdigest()[:6], 16) % 900000 + 100000
    mobile_phone = f"6313{phone_hash:06d}"
    type_hash = hashlib.sha256(f"oktatype:{u['uid']}".encode("utf-8")).hexdigest()[:12]

    profile = {
        "city": hq_loc["city"],
        "company": bu_cfg["display_name"],
        "costCenter": "17048",
        "countryCode": hq_loc["country"],
        "country": "United States of America",
        "displayName": u["display_name"],
        "email": u["email"],
        "employeeNumber": emp_num,
        "HireDate": "02/10/2025",
        "firstName": first_name,
        "lastName": last_name,
        "location": u["office"],
        "login": u["uid"],
        "mobilePhone": mobile_phone,
        "secondEmail": u.get("corporate_alias") if u.get("corporate_alias") != u["email"] else None,
        "title": u["title"],
        "department": u["department"],
        "zipCode": "10001",
    }

    mgr_uid = u.get("manager")
    if mgr_uid and mgr_uid in all_users:
        mgr_u = all_users[mgr_uid]
        profile["manager"] = mgr_u["uid"]
        profile["managerEmail"] = mgr_u["email"]
        profile["managerId"] = mgr_u["okta_id"]

    return {
        "activated": "2025-02-10T21:21:38.000Z",
        "created": "2025-02-10T21:17:46.000Z",
        "id": u["okta_id"],
        "lastLogin": last_login_iso,
        "lastUpdated": last_updated_iso,
        "passwordChanged": None,
        "profile": profile,
        "status": "ACTIVE",
        "statusChanged": "2025-02-10T21:21:38.000Z",
        "type": {"id": f"o2ywhj7lb{type_hash}"},
    }


def build_workspace_user_record(u: dict, all_users: dict, business_units: dict, ts_iso: str, is_admin: bool = False) -> dict:
    uid = u["uid"]
    bu_cfg = business_units[u["business_unit"]]
    ws_id = det_workspace_numeric_id(uid)
    etag_hash = hashlib.sha256(f"etag:{uid}:{ts_iso}".encode("utf-8")).hexdigest()[:28]
    mgr_uid = u.get("manager")
    mgr_email = all_users[mgr_uid]["email"] if mgr_uid and mgr_uid in all_users else "alex.a@cymbalgroup.com"

    emails = [{"address": u["email"], "primary": True}]
    if u.get("corporate_alias") and u["corporate_alias"] != u["email"]:
        emails.append({"address": u["corporate_alias"], "primary": False})

    hq_loc = bu_cfg["hq_location"]
    formatted_addr = f"{hq_loc['city']}, {hq_loc['region']}"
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
        "isDelegatedAdmin": is_admin,
        "lastLoginTime": ts_iso,
        "creationTime": "2025-02-10T14:00:00.000Z",
        "agreedToTerms": True,
        "suspended": False,
        "archived": False,
        "changePasswordAtNextLogin": False,
        "ipWhitelisted": False,
        "languages": [{"languageCode": "en", "preference": "preferred"}],
        "customerId": "C0cymbal01",
        "orgUnitPath": f"/{bu_cfg['display_name']}/{u['department']}",
        "isMailboxSetup": True,
        "isEnrolledIn2Sv": True,
        "isEnforcedIn2Sv": True,
        "includeInGlobalAddressList": True,
        "emails": emails,
        "posixAccounts": [{"username": uid, "primary": True}],
        "organizations": [
            {
                "name": bu_cfg["display_name"],
                "title": u["title"],
                "customType": "",
                "department": u["department"],
                "domain": bu_cfg["primary_domain"],
                "location": u["office"],
                "primary": True,
            }
        ],
        "addresses": [
            {
                "type": "work",
                "formatted": formatted_addr,
                "country": hq_loc["country"],
                "primary": True,
            }
        ],
        "relations": [{"value": mgr_email, "type": "manager"}],
    }


def build_windows_ad_user_record(u: dict, all_users: dict, business_units: dict) -> dict:
    bu_cfg = business_units[u["business_unit"]]
    ad_domain = bu_cfg["ad_domain"]
    dc_dn = ad_dn_dc_parts(ad_domain)
    sid_val = u["ad_sid"]
    dom_sid = "-".join(sid_val.split("-")[:-1])
    mgr_uid = u.get("manager")
    if mgr_uid and mgr_uid in all_users:
        mgr_u = all_users[mgr_uid]
        mgr_bu = business_units[mgr_u["business_unit"]]
        mgr_dn = f"CN={mgr_u['display_name']},OU=Users,{ad_dn_dc_parts(mgr_bu['ad_domain'])}"
    else:
        mgr_dn = f"CN=Alex A.,OU=Executive,{ad_dn_dc_parts('corp.cymbalgroup.com')}"

    return {
        "ObjectClass": "user",
        "ObjectGUID": det_uuid(f"ad_user_guid:{u['uid']}"),
        "SamAccountName": u["ad_samaccountname"],
        "sAMAccountName": u["ad_samaccountname"],
        "UserPrincipalName": f"{u['uid']}@{ad_domain}",
        "GivenName": u["given_name"],
        "Surname": u["surname_initial"],
        "DisplayName": f"{bu_cfg['netbios_domain']}\\{u['uid']}",
        "Name": u["display_name"],
        "EmailAddress": u["email"],
        "mail": u["email"],
        "Department": u["department"],
        "Title": u["title"],
        "Company": bu_cfg["display_name"],
        "Office": u["office"],
        "Enabled": True,
        "DistinguishedName": f"CN={u['display_name']},OU={u['department']},OU=Users,{dc_dn}",
        "Manager": mgr_dn,
        "SID": {
            "BinaryLength": 28,
            "AccountDomainSid": {
                "BinaryLength": 24,
                "AccountDomainSid": dom_sid,
                "Value": dom_sid,
            },
            "Value": sid_val,
        },
    }


def build_windows_ad_computer_record(ws: dict, owner_u: dict, business_units: dict) -> dict:
    bu_cfg = business_units[ws["business_unit"]]
    ad_domain = bu_cfg["ad_domain"]
    dc_dn = ad_dn_dc_parts(ad_domain)
    owner_sid = owner_u["ad_sid"]
    dom_sid = "-".join(owner_sid.split("-")[:-1])
    comp_rid = 2100 + int(hashlib.sha256(ws["hostname"].encode("utf-8")).hexdigest()[:4], 16) % 7000
    comp_sid = f"{dom_sid}-{comp_rid}"
    return {
        "ObjectClass": "computer",
        "ObjectGUID": ws["asset_uuid"],
        "DNSHostName": ws["fqdn"],
        "Name": ws["hostname"],
        "CN": ws["hostname"],
        "SamAccountName": f"{ws['hostname']}$",
        "UserPrincipalName": None,
        "Enabled": True,
        "IPv4Address": ws["ip"],
        "OperatingSystem": ws["os"],
        "OperatingSystemVersion": "15.6 (24G84)",
        "DistinguishedName": f"CN={ws['hostname']},OU=Workstations,OU=Computers,{dc_dn}",
        "SID": {
            "BinaryLength": 28,
            "AccountDomainSid": {
                "BinaryLength": 24,
                "AccountDomainSid": dom_sid,
                "Value": dom_sid,
            },
            "Value": comp_sid,
        },
    }


def build_udm_entities(active_ws: list, active_users: list, ts_iso: str) -> list:
    ns = "cymbal-hq"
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
                            "platform": "MAC" if "macOS" in w["os"] else "WINDOWS",
                            "platform_version": w["os"],
                        },
                    },
                    "domain": {"name": w["fqdn"]},
                },
            }
        )

    for u in active_users:
        emails = [u["email"]]
        if u.get("corporate_alias") and u["corporate_alias"] != u["email"]:
            emails.append(u["corporate_alias"])
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "USER",
                    "vendor_name": "Okta",
                    "product_name": "Identity Cloud",
                    "product_entity_id": u["okta_id"],
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "user": {
                        "userid": u["uid"],
                        "user_display_name": u["display_name"],
                        "first_name": u["given_name"],
                        "last_name": u["surname_initial"],
                        "email_addresses": emails,
                        "title": u["title"],
                        "department": [u["department"]],
                        "windows_sid": u["ad_sid"],
                        "product_object_id": u["okta_id"],
                    }
                },
            }
        )
    return records


def build_yaral_rules() -> dict:
    r1 = """rule demoverse_okta_password_spray_and_credential_stuffing {
  meta:
    author = "Cymbal Group HQ Identity Detection Engineering"
    description = "Detects Okta ThreatInsight Password Spray or Login Failures alerts or multi-account INVALID_CREDENTIALS sign-in failures from a single external IP against Cymbal Group HQ users."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access"
    mitre_attack_technique = "T1110.003, T1110.004"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $e.metadata.vendor_name = "Okta"
    $e.metadata.product_name = "Okta"
    $e.metadata.base_labels.namespaces = "cymbal-hq"
    (
      (
        $e.metadata.event_type = "USER_UNCATEGORIZED" and
        $e.metadata.product_event_type = "security.threat.detected" and
        any $e.security_result.detection_fields.value = "true"
      ) or (
        $e.metadata.event_type = "USER_LOGIN" and
        $e.metadata.product_event_type = "user.session.start" and
        any $e.security_result.action = "BLOCK" and
        any $e.security_result.category_details = "INVALID_CREDENTIALS"
      )
    )
    $e.principal.ip = $src_ip
    $e.principal.user.userid = $target_user

  match:
    $src_ip over 1h

  outcome:
    $risk_score = max(if($e.metadata.product_event_type = "security.threat.detected", 88, 82))
    $attacker_ips = array_distinct($src_ip)
    $event_types = array_distinct($e.metadata.product_event_type)
    $targeted_users = array_distinct($target_user)
    $targeted_user_count = count_distinct($target_user)
    $event_count = count_distinct($e.metadata.product_log_id)

  condition:
    $e and (#target_user >= 5 or $event_count >= 3)
}
"""

    r2 = """rule demoverse_okta_mfa_push_fatigue_and_suspicious_activity_report {
  meta:
    author = "Cymbal Group HQ Identity Detection Engineering"
    description = "Detects Okta FastPass phishing blocks, repeated MFA push challenges, or end-user suspicious activity reports followed by a successful MFA push authentication for the same Cymbal Group HQ identity."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access, Initial Access"
    mitre_attack_technique = "T1621, T1566, T1078.004"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $push.metadata.vendor_name = "Okta"
    $push.metadata.product_name = "Okta"
    $push.metadata.event_type = "USER_UNCATEGORIZED"
    $push.metadata.product_event_type = "system.push.send_factor_verify_push"
    $push.target.user.email_addresses = $victim_email
    $push.metadata.product_log_id = $push_id

    $signal.metadata.vendor_name = "Okta"
    $signal.metadata.product_name = "Okta"
    (
      (
        $signal.metadata.event_type = "USER_LOGIN" and
        $signal.metadata.product_event_type = "user.authentication.auth_via_mfa" and
        any $signal.security_result.category_details = "FastPass declined phishing attempt"
      ) or (
        $signal.metadata.event_type = "USER_UNCATEGORIZED" and
        $signal.metadata.product_event_type = "user.account.report_suspicious_activity_by_enduser"
      ) or (
        $signal.metadata.event_type = "USER_UNCATEGORIZED" and
        $signal.metadata.product_event_type = "user.mfa.okta_verify.deny_push"
      )
    )
    (
      $signal.target.user.email_addresses = $victim_email or
      $signal.principal.user.email_addresses = $victim_email
    )

    $mfa_ok.metadata.vendor_name = "Okta"
    $mfa_ok.metadata.product_name = "Okta"
    $mfa_ok.metadata.event_type = "USER_LOGIN"
    $mfa_ok.metadata.product_event_type = "user.authentication.auth_via_mfa"
    any $mfa_ok.security_result.action = "ALLOW"
    $mfa_ok.target.user.email_addresses = $victim_email

  match:
    $victim_email over 1h

  outcome:
    $risk_score = max(94)
    $compromised_user = array_distinct($victim_email)
    $push_challenge_ips = array_distinct($push.principal.ip)
    $mfa_approval_ips = array_distinct($mfa_ok.principal.ip)
    $push_count = count_distinct($push_id)

  condition:
    #push_id >= 4 and $signal and $mfa_ok
}
"""

    r3 = """rule demoverse_okta_session_cookie_hijack_and_api_token_created {
  meta:
    author = "Cymbal Group HQ Identity Detection Engineering"
    description = "Detects Okta sign-on policy evaluations sharing the same dtHash device token across distinct source IPs and browsers followed by persistent Okta API token creation."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion, Persistence"
    mitre_attack_technique = "T1550.004, T1098.001"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $pol1.metadata.vendor_name = "Okta"
    $pol1.metadata.product_name = "Okta"
    $pol1.metadata.event_type = "USER_UNCATEGORIZED"
    $pol1.metadata.product_event_type = "policy.evaluate_sign_on"
    any $pol1.security_result.action = "CHALLENGE"
    $pol1.principal.user.email_addresses = $admin_email
    $pol1.principal.ip = $ip1

    $pol2.metadata.vendor_name = "Okta"
    $pol2.metadata.product_name = "Okta"
    $pol2.metadata.event_type = "USER_UNCATEGORIZED"
    $pol2.metadata.product_event_type = "policy.evaluate_sign_on"
    any $pol2.security_result.action = "ALLOW"
    $pol2.target.application = "Okta Admin Console"
    $pol2.principal.user.email_addresses = $admin_email
    $pol2.principal.ip = $ip2
    $ip1 != $ip2

    $tok.metadata.vendor_name = "Okta"
    $tok.metadata.product_name = "Okta"
    $tok.metadata.event_type = "RESOURCE_CREATION"
    $tok.metadata.product_event_type = "system.api_token.create"
    $tok.principal.user.email_addresses = $admin_email

  match:
    $admin_email over 1h

  outcome:
    $risk_score = max(96)
    $compromised_admin = array_distinct($admin_email)
    $challenge_ips = array_distinct($ip1)
    $hijacked_admin_console_ips = array_distinct($ip2)
    $token_creation_ips = array_distinct($tok.principal.ip)

  condition:
    $pol1 and $pol2 and $tok
}
"""

    r4 = """rule demoverse_okta_helpdesk_vishing_mfa_reset_and_new_factor_activate {
  meta:
    author = "Cymbal Group HQ Identity Detection Engineering"
    description = "Detects Scattered Spider / UNC3944 help desk social engineering (vishing) where an IT administrator resets all MFA factors and resets the password for a user, followed within 15 minutes by activation of a new MFA factor from an external IP."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Initial Access, Persistence, Credential Access, Defense Evasion"
    mitre_attack_technique = "T1566.004, T1556.006, T1098.005"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $mfa_reset.metadata.vendor_name = "Okta"
    $mfa_reset.metadata.product_name = "Okta"
    $mfa_reset.metadata.event_type = "USER_UNCATEGORIZED"
    $mfa_reset.metadata.product_event_type = "user.mfa.factor.reset_all"
    any $mfa_reset.security_result.action = "ALLOW"
    $mfa_reset.principal.user.email_addresses = $helpdesk_admin
    $mfa_reset.target.user.email_addresses = $victim_email

    $pwd_reset.metadata.vendor_name = "Okta"
    $pwd_reset.metadata.product_name = "Okta"
    $pwd_reset.metadata.event_type = "USER_CHANGE_PASSWORD"
    $pwd_reset.metadata.product_event_type = "user.account.reset_password"
    any $pwd_reset.security_result.action = "ALLOW"
    $pwd_reset.principal.user.email_addresses = $helpdesk_admin
    $pwd_reset.target.user.email_addresses = $victim_email

    $mfa_activate.metadata.vendor_name = "Okta"
    $mfa_activate.metadata.product_name = "Okta"
    $mfa_activate.metadata.event_type = "USER_UNCATEGORIZED"
    $mfa_activate.metadata.product_event_type = "user.mfa.factor.activate"
    any $mfa_activate.security_result.action = "ALLOW"
    $mfa_activate.target.user.email_addresses = $victim_email
    $mfa_reset.metadata.event_timestamp.seconds <= $mfa_activate.metadata.event_timestamp.seconds

  match:
    $victim_email over 15m

  outcome:
    $risk_score = max(98)
    $vished_helpdesk_admins = array_distinct($helpdesk_admin)
    $compromised_users = array_distinct($victim_email)
    $helpdesk_ips = array_distinct($mfa_reset.principal.ip)
    $attacker_enrollment_ips = array_distinct($mfa_activate.principal.ip)

  condition:
    $mfa_reset and $pwd_reset and $mfa_activate
}
"""

    return {
        "demoverse_okta_password_spray_and_credential_stuffing.yaral": r1,
        "demoverse_okta_mfa_push_fatigue_and_suspicious_activity_report.yaral": r2,
        "demoverse_okta_session_cookie_hijack_and_api_token_created.yaral": r3,
        "demoverse_okta_helpdesk_vishing_mfa_reset_and_new_factor_activate.yaral": r4,
    }


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime, raw_legacy_events: list) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"OKTA:{cycle_name}:{base_dt.isoformat()}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "OKTA", cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    users = reg["users"]
    workstations = reg["workstations"]
    business_units = reg["business_units"]

    # Rotate HQ IT Admins across cycles
    if cycle_idx == 1:
        victim_u = users["dani.h"]
        imptravel_u = users["hao.j"]
        policy_u = users["ira.k"]
        created_u = users["kai.n"]
    else:
        victim_u = users["izumi.l"]
        imptravel_u = users["jie.m"]
        policy_u = users["kai.n"]
        created_u = users["dana.g"]

    mgr_admin_u = users["cruz.f"]
    mgr_sales_u = users["kalani.p"]
    exec_mgr_u = users["amal.b"]

    spray_uids = ["kim.r", "kiran.s", "lee.t", "lucian.v", "luka.w", "mahan.z"]
    spray_users = [users[uid] for uid in spray_uids]

    active_users = [
        exec_mgr_u,
        mgr_admin_u,
        mgr_sales_u,
        victim_u,
        imptravel_u,
        policy_u,
        created_u,
    ] + spray_users

    active_ws = [workstations[u["primary_workstation"]] for u in active_users]
    policy_ws = workstations[policy_u["primary_workstation"]]

    entity_ts_iso = fmt_iso_ms(base_dt - timedelta(hours=2))
    last_login_iso = fmt_iso_sec(base_dt - timedelta(hours=3))
    last_updated_iso = fmt_iso_sec(base_dt - timedelta(days=5))

    # 1. ENTITIES/OKTA_USER_CONTEXT.log
    okta_ctx_lines = []
    for idx, u in enumerate(active_users):
        rec = build_okta_user_context_record(u, users, business_units, last_login_iso, last_updated_iso, idx)
        okta_ctx_lines.append(json.dumps(rec, separators=(",", ":")))
    with open(os.path.join(ent_dir, "OKTA_USER_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(okta_ctx_lines) + "\n")

    # 2. ENTITIES/WORKSPACE_USERS.log
    ws_lines = []
    admin_uids = {mgr_admin_u["uid"], victim_u["uid"], imptravel_u["uid"], policy_u["uid"], created_u["uid"]}
    for u in active_users:
        rec = build_workspace_user_record(u, users, business_units, entity_ts_iso, is_admin=(u["uid"] in admin_uids))
        ws_lines.append(json.dumps(rec, separators=(",", ":")))
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")

    # 3. ENTITIES/WINDOWS_AD.log
    ad_lines = []
    for u in active_users:
        ad_lines.append(json.dumps(build_windows_ad_user_record(u, users, business_units), separators=(",", ":")))
    for w, u in zip(active_ws, active_users):
        ad_lines.append(json.dumps(build_windows_ad_computer_record(w, u, business_units), separators=(",", ":")))
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 4. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(active_ws, active_users, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    # Map legacy user emails to Cymbal Group HQ users
    legacy_user_map = {
        "mark.taylor@cymbal-investments.org": victim_u,
        "lisa.cooper@cymbal-investments.org": imptravel_u,
        "walter.black@cymbal-investments.org": policy_u,
        "matthew.damon@cymbal-investments.org": created_u,
        "laura.hill@cymbal-investments.org": spray_users[0],
        "henry.james@cymbal-investments.org": spray_users[1],
        "dennis.walker@cymbal-investments.org": spray_users[2],
        "robert.martin@cymbal-investments.org": spray_users[3],
        "mary.watson@cymbal-investments.org": spray_users[4],
        "donald.white@cymbal-investments.org": spray_users[5],
    }

    # Find minimum legacy timestamp to compute relative offsets
    legacy_dts = [
        datetime.strptime(ev["published"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        for ev in raw_legacy_events
    ]
    min_legacy_dt = min(legacy_dts)

    # Salted session IDs and dtHashes for clean per-cycle isolation
    push_sess_id = f"idxhYvd3uJpSCGWKCd6_{salt}"
    hijack_sess_id = f"idxdBUPNFzBT6CbDzIJ_{salt}"
    hijack_dthash = hashlib.sha256(f"dthash:hijack:{salt}".encode("utf-8")).hexdigest()
    policy_sess_id = f"idx-9eVsqAMSiiBOM69_{salt}"
    policy_dthash = hashlib.sha256(f"dthash:policy:{salt}".encode("utf-8")).hexdigest()

    remapped_events = []
    for idx, orig_ev in enumerate(raw_legacy_events):
        ev = copy.deepcopy(orig_ev)
        orig_dt = legacy_dts[idx]
        offset_sec = (orig_dt - min_legacy_dt).total_seconds()
        new_dt = base_dt + timedelta(seconds=offset_sec)
        ev["published"] = fmt_iso_ms(new_dt)
        ev["uuid"] = det_uuid(f"okta_ev:{salt}:{idx}")

        # Remap actor if user
        actor = ev.get("actor") or {}
        actor_alt = actor.get("alternateId")
        if actor_alt in legacy_user_map:
            u = legacy_user_map[actor_alt]
            actor["alternateId"] = u["email"]
            actor["displayName"] = u["display_name"]
            actor["id"] = u["okta_id"]

        # Remap target entries
        targets = ev.get("target")
        if isinstance(targets, list):
            for t in targets:
                t_alt = t.get("alternateId")
                t_type = t.get("type")
                if t_alt in legacy_user_map:
                    u = legacy_user_map[t_alt]
                    t["alternateId"] = u["email"]
                    t["displayName"] = u["display_name"]
                    if t_type == "User":
                        t["id"] = u["okta_id"]
                    elif t_type == "AppUser":
                        t["id"] = f"0ua{u['okta_id'][3:]}"
                elif t_type == "Token":
                    t["id"] = victim_u["okta_id"]
                    t["alternateId"] = f"cymbal-hq-sync-token-{salt_lower}"
                    t["displayName"] = f"cymbal-hq-sync-token-{salt_lower}"
                elif t_type == "UDDevice":
                    t["displayName"] = policy_ws["hostname"]

        # Remap debugData strings and session IDs
        dbg = (ev.get("debugContext") or {}).get("debugData") or {}
        if "risk" in dbg and isinstance(dbg["risk"], str):
            dbg["risk"] = dbg["risk"].replace(
                "https://cymbal-it-investments-demo.com",
                f"https://sso-cymbalgroup-login-{salt_lower}.example.com",
            )
        if "redirectUri" in dbg and isinstance(dbg["redirectUri"], str):
            dbg["redirectUri"] = (
                dbg["redirectUri"]
                .replace("cymbal-investments.org", "cymbalgroup.com")
                .replace("dev-53001517-admin", "cymbal-hq-admin")
            )
        if "suspiciousActivityTimestamp" in dbg:
            dbg["suspiciousActivityTimestamp"] = fmt_iso_ms(new_dt - timedelta(minutes=15))

        auth_ctx = ev.get("authenticationContext") or {}
        ext_sess = auth_ctx.get("externalSessionId")
        if ext_sess == "idxhYvd3uJpSCGWKCd6_hV1RQ":
            auth_ctx["externalSessionId"] = push_sess_id
        elif ext_sess == "idxdBUPNFzBT6CbDzIJQHBiFg":
            auth_ctx["externalSessionId"] = hijack_sess_id
            dbg["dtHash"] = hijack_dthash
        elif ext_sess == "idx-9eVsqAMSiiBOM69nfq2AB":
            auth_ctx["externalSessionId"] = policy_sess_id
            if dbg.get("dtHash") == "4184afe6616860faaa27d93fca5d4367f040ad117efee83e824ef4bf3abcf3d1":
                dbg["dtHash"] = policy_dthash

        remapped_events.append((new_dt, ev))

    # Append 3-event Scattered Spider / UNC3944 Help Desk Vishing flow targeting imptravel_u
    vishing_dt1 = base_dt + timedelta(minutes=56, seconds=10)
    vishing_dt2 = base_dt + timedelta(minutes=56, seconds=18)
    vishing_dt3 = base_dt + timedelta(minutes=56, seconds=35)
    vishing_sess_id = f"idxVishingHelpDesk_{salt}"
    vishing_dthash_admin = hashlib.sha256(f"dthash:helpdesk:{salt}".encode("utf-8")).hexdigest()
    vishing_dthash_ext = hashlib.sha256(f"dthash:vishing_ext:{salt}".encode("utf-8")).hexdigest()

    def make_vishing_ev(
        ev_idx: int,
        dt_val: datetime,
        event_type: str,
        legacy_event_type: str,
        display_msg: str,
        actor_u: dict,
        target_list: list,
        src_ip: str,
        city: str,
        state: str,
        country: str,
        postal: str,
        lat: float,
        lon: float,
        reason: str,
        req_uri: str,
        dthash: str,
    ) -> dict:
        req_id = f"reqVishing{ev_idx}_{salt}"
        return {
            "actor": {
                "alternateId": actor_u["email"],
                "detail": None,
                "displayName": actor_u["display_name"],
                "id": actor_u["okta_id"],
                "type": "User",
            },
            "client": {
                "userAgent": {
                    "rawUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
                    "os": "Mac OS X",
                    "browser": "CHROME",
                },
                "zone": "null",
                "device": "Computer",
                "id": None,
                "ipAddress": src_ip,
                "geographicalContext": {
                    "city": city,
                    "state": state,
                    "country": country,
                    "postalCode": postal,
                    "geolocation": {"lat": lat, "lon": lon},
                },
            },
            "device": None,
            "authenticationContext": {
                "authenticationProvider": None,
                "credentialProvider": None,
                "credentialType": None,
                "issuer": None,
                "interface": None,
                "authenticationStep": 0,
                "externalSessionId": vishing_sess_id,
            },
            "displayMessage": display_msg,
            "eventType": event_type,
            "outcome": {"result": "SUCCESS", "reason": reason},
            "published": fmt_iso_ms(dt_val),
            "securityContext": {
                "asNumber": 20940,
                "asOrg": "akamai technologies inc.",
                "isp": "akamai international b.v.",
                "domain": "akamaitechnologies.com",
                "isProxy": False,
            },
            "severity": "INFO",
            "debugContext": {
                "debugData": {
                    "requestId": req_id,
                    "dtHash": dthash,
                    "requestUri": req_uri,
                    "threatSuspected": "false",
                    "url": f"{req_uri}?",
                }
            },
            "legacyEventType": legacy_event_type,
            "transaction": {"type": "WEB", "id": req_id, "detail": {}},
            "uuid": det_uuid(f"okta_vishing:{salt}:{ev_idx}"),
            "version": "0",
            "request": {
                "ipChain": [
                    {
                        "ip": src_ip,
                        "geographicalContext": {
                            "city": city,
                            "state": state,
                            "country": country,
                            "postalCode": postal,
                            "geolocation": {"lat": lat, "lon": lon},
                        },
                        "version": "V4",
                        "source": None,
                    }
                ]
            },
            "target": target_list,
        }

    vishing_target_user = {
        "id": imptravel_u["okta_id"],
        "type": "User",
        "alternateId": imptravel_u["email"],
        "displayName": imptravel_u["display_name"],
        "detailEntry": None,
    }
    vishing_ev1 = make_vishing_ev(
        1,
        vishing_dt1,
        "user.mfa.factor.reset_all",
        "core.user.factor.reset_all",
        "Reset all factors for user",
        mgr_admin_u,
        [vishing_target_user],
        "96.6.127.53",
        "New York",
        "New York",
        "United States",
        "10118",
        40.7123,
        -74.0068,
        "All MFA factors reset by IT Help Desk after voice verification",
        f"/api/v1/users/{imptravel_u['okta_id']}/lifecycle/reset_factors",
        vishing_dthash_admin,
    )
    vishing_ev2 = make_vishing_ev(
        2,
        vishing_dt2,
        "user.account.reset_password",
        "core.user_auth.password_reset",
        "Reset user password",
        mgr_admin_u,
        [vishing_target_user],
        "96.6.127.53",
        "New York",
        "New York",
        "United States",
        "10118",
        40.7123,
        -74.0068,
        "Temporary password issued by IT Help Desk",
        f"/api/v1/users/{imptravel_u['okta_id']}/lifecycle/reset_password",
        vishing_dthash_admin,
    )
    vishing_ev3 = make_vishing_ev(
        3,
        vishing_dt3,
        "user.mfa.factor.activate",
        "core.user.factor.activate",
        "Activate factor for user",
        imptravel_u,
        [
            vishing_target_user,
            {
                "id": f"uf1fido2webauthn_{salt_lower}",
                "type": "Factor",
                "alternateId": "FIDO2 (WebAuthn)",
                "displayName": "FIDO2 (WebAuthn)",
                "detailEntry": None,
            },
        ],
        "80.66.88.146",
        "Frankfurt am Main",
        "Hesse",
        "Germany",
        "60313",
        50.1187,
        8.6842,
        "User activated FIDO2 WebAuthn factor",
        f"/api/v1/users/{imptravel_u['okta_id']}/factors/uf1fido2webauthn_{salt_lower}/lifecycle/activate",
        vishing_dthash_ext,
    )
    remapped_events.extend(
        [
            (vishing_dt1, vishing_ev1),
            (vishing_dt2, vishing_ev2),
            (vishing_dt3, vishing_ev3),
        ]
    )

    remapped_events.sort(key=lambda x: x[0])
    with open(os.path.join(ev_dir, "OKTA.log"), "w", encoding="utf-8") as f:
        for _, ev in remapped_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 5. Write YARA-L rules
    rules = build_yaral_rules()
    for r_name, r_body in rules.items():
        with open(os.path.join(rules_dir, r_name), "w", encoding="utf-8") as f:
            f.write(r_body)

    manifest = {
        "use_case": "OKTA",
        "cycle": cycle_name,
        "salt": salt,
        "soar_environment": "Cymbal Group HQ",
        "siem_namespace": "cymbal-hq",
        "primary_domain": "cymbalgroup.com",
        "primary_victim": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "okta_id": victim_u["okta_id"],
            "workstation": victim_u["primary_workstation"],
        },
        "impossible_travel_victim": {
            "uid": imptravel_u["uid"],
            "email": imptravel_u["email"],
            "okta_id": imptravel_u["okta_id"],
            "workstation": imptravel_u["primary_workstation"],
        },
        "policy_challenge_actor": {
            "uid": policy_u["uid"],
            "email": policy_u["email"],
            "okta_id": policy_u["okta_id"],
            "workstation": policy_u["primary_workstation"],
        },
        "created_user": {
            "uid": created_u["uid"],
            "email": created_u["email"],
            "okta_id": created_u["okta_id"],
        },
        "spray_targets": [u["email"] for u in spray_users],
        "counts": {
            "OKTA": len(remapped_events),
            "OKTA_USER_CONTEXT": len(okta_ctx_lines),
            "WORKSPACE_USERS": len(ws_lines),
            "WINDOWS_AD": len(ad_lines),
            "UDM_ENTITY_CONTEXT": len(udm_records),
            "rules": len(rules),
        },
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(LEGACY_OKTA_LOG, "r", encoding="utf-8") as f:
        raw_legacy_events = [json.loads(line) for line in f if line.strip()]

    t_c1 = datetime(2026, 11, 5, 19, 0, 0, tzinfo=timezone.utc)
    t_c2 = datetime(2026, 11, 6, 19, 0, 0, tzinfo=timezone.utc)

    m1 = compile_cycle(reg, 1, t_c1, raw_legacy_events)
    m2 = compile_cycle(reg, 2, t_c2, raw_legacy_events)
    print(json.dumps({"cycle_01": m1, "cycle_02": m2}, indent=2))


if __name__ == "__main__":
    main()
