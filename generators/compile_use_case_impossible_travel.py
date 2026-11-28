#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 9 (IMPOSSIBLE_TRAVEL) against Cymbal Group v1 entities."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."

WIN11_OS_VERSION = "10.0.26100.2161"
US_CARRIER_B64_IP = "JgADhwAMahkAAAAAAAAAAw=="  # 2600:387:c:6a19::3 (US)
MELBOURNE_B64_IP = "cyqWtA=="  # 115.42.150.180 (Melbourne, AU)


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def cs_agent_id_for_ws(ws: dict) -> str:
    return ws["asset_uuid"].replace("-", "")


def dir_device_id_for_ws(ws: dict) -> str:
    return det_uuid(f"dir_dev:{ws['hostname']}")


def ad_dn_dc_parts(ad_domain: str) -> str:
    return ",".join(f"DC={part}" for part in ad_domain.split("."))


def build_workspace_user_record(u: dict, all_users: dict, business_units: dict, ts_iso: str) -> dict:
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
        "isAdmin": False,
        "isDelegatedAdmin": False,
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
        "OperatingSystem": "Windows 11 Enterprise",
        "OperatingSystemVersion": f"10.0 ({WIN11_OS_VERSION.split('.')[2]})",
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


def build_udm_entities(
    active_users: list,
    active_ws_pairs: list,
    business_units: dict,
    ts_iso: str,
) -> list:
    records = []
    seen_hosts = set()
    for ws, owner_u in active_ws_pairs:
        if ws["hostname"] in seen_hosts:
            continue
        seen_hosts.add(ws["hostname"])
        cs_aid = cs_agent_id_for_ws(ws)
        dir_id = dir_device_id_for_ws(ws)
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "CrowdStrike",
                    "product_name": "Falcon Asset Inventory",
                    "base_labels": {"namespaces": ["cymbal-hq"]},
                },
                "entity": {
                    "asset": {
                        "hostname": ws["hostname"],
                        "asset_id": f"CrowdStrike:{ws['asset_uuid']}",
                        "product_object_id": ws["asset_uuid"],
                        "ip": [ws["ip"]],
                        "mac": [ws["mac"]],
                        "platform_software": {
                            "platform": "WINDOWS",
                            "platform_version": f"Windows 11 Enterprise {WIN11_OS_VERSION}",
                        },
                        "attribute": {
                            "labels": [
                                {"key": "crowdstrike_agent_id", "value": cs_aid},
                                {"key": "directory_device_id", "value": dir_id},
                                {"key": "owner_uid", "value": owner_u["uid"]},
                                {"key": "business_unit", "value": ws["business_unit"]},
                            ]
                        },
                    },
                    "domain": {"name": ws["fqdn"]},
                },
            }
        )

    seen_uids = set()
    for u in active_users:
        if u["uid"] in seen_uids:
            continue
        seen_uids.add(u["uid"])
        bu_cfg = business_units[u["business_unit"]]
        netbios = bu_cfg["netbios_domain"]
        emails = [u["email"]]
        if u.get("corporate_alias") and u["corporate_alias"] != u["email"]:
            emails.append(u["corporate_alias"])
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "USER",
                    "vendor_name": "Google",
                    "product_name": "Google Workspace Directory",
                    "base_labels": {"namespaces": ["cymbal-hq"]},
                },
                "entity": {
                    "user": {
                        "userid": u["uid"],
                        "user_display_name": f"{netbios}\\{u['uid']}",
                        "email_addresses": emails,
                        "windows_sid": u["ad_sid"],
                        "product_object_id": det_workspace_numeric_id(u["uid"]),
                        "title": u["title"],
                        "department": [u["department"]],
                        "attribute": {
                            "labels": [
                                {"key": "ad_samaccountname", "value": u["ad_samaccountname"]},
                                {"key": "qualified_device_user", "value": f"{netbios}\\{u['uid']}"},
                                {"key": "cross_bu_scope", "value": u.get("cross_bu_scope", "none")},
                            ]
                        },
                    }
                },
            }
        )
    return records


def build_workspace_activity_events(
    victim_u: dict,
    victim_ws: dict,
    peer_pairs: list,
    t0: datetime,
    cycle_num: int,
    salt: str,
) -> tuple:
    events = []
    customer_id = "C0cymbal01"

    def make_ws_envelope(dt: datetime, app_name: str, u: dict, ip_str_or_b64: str, ev_list: list, seed: str) -> dict:
        uq = str(int(hashlib.sha256(f"uq:{seed}".encode("utf-8")).hexdigest()[:15], 16))
        h1 = hashlib.sha256(f"etag1:{seed}".encode("utf-8")).hexdigest()[:28]
        h2 = hashlib.sha256(f"etag2:{seed}".encode("utf-8")).hexdigest()[:24]
        return {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_z(dt),
                "uniqueQualifier": f"-{uq}",
                "applicationName": app_name,
                "customerId": customer_id,
            },
            "etag": f'"{h1}/{h2}"',
            "actor": {
                "callerType": "USER",
                "email": u["email"],
                "profileId": det_workspace_numeric_id(u["uid"]),
            },
            "ipAddress": ip_str_or_b64,
            "events": ev_list,
        }

    # 1. Baseline peer SAML logins and Drive views from Cymbal Group HQ laptops
    for idx, (p_ws, p_u) in enumerate(peer_pairs):
        dt_login = t0 + timedelta(minutes=1 + idx * 2, seconds=12)
        events.append(
            (
                dt_login,
                make_ws_envelope(
                    dt_login,
                    "saml",
                    p_u,
                    p_ws["ip"],
                    [
                        {
                            "type": "login",
                            "name": "login_success",
                            "parameters": [
                                {"name": "orgunit_path", "value": f"/Cymbal Group HQ/{p_u['department']}"},
                                {"name": "initiated_by", "value": "sp"},
                                {"name": "application_name", "value": "Cymbal Enterprise CRM"},
                                {"name": "saml_status_code", "value": "SUCCESS_URI"},
                                {"name": "device_id", "value": p_ws["asset_uuid"]},
                            ],
                        }
                    ],
                    f"peer_saml:{cycle_num}:{p_u['uid']}",
                ),
            )
        )
        dt_view = dt_login + timedelta(seconds=45)
        doc_id = f"1CymbalSalesBrief{cycle_num}{idx}x9A"
        events.append(
            (
                dt_view,
                make_ws_envelope(
                    dt_view,
                    "drive",
                    p_u,
                    p_ws["ip"],
                    [
                        {
                            "type": "access",
                            "name": "view",
                            "parameters": [
                                {"name": "primary_event", "boolValue": True},
                                {"name": "doc_id", "value": doc_id},
                                {"name": "doc_type", "value": "presentation"},
                                {"name": "doc_title", "value": f"Cymbal_Enterprise_Partnership_Overview_Q4_{idx+1}.pptx"},
                                {"name": "visibility", "value": "shared_internally"},
                                {"name": "owner", "value": p_u["email"]},
                            ],
                        }
                    ],
                    f"peer_drive:{cycle_num}:{p_u['uid']}",
                ),
            )
        )

    # 2. Victim baseline Drive view from corporate laptop CYM-HQ-LT-00x before mobile SAML login
    dt_v_corp = t0 + timedelta(minutes=8, seconds=15)
    events.append(
        (
            dt_v_corp,
            make_ws_envelope(
                dt_v_corp,
                "drive",
                victim_u,
                victim_ws["ip"],
                [
                    {
                        "type": "access",
                        "name": "view",
                        "parameters": [
                            {"name": "primary_event", "boolValue": True},
                            {"name": "doc_id", "value": f"1CymbalHQAgenda{cycle_num}A"},
                            {"name": "doc_type", "value": "document"},
                            {"name": "doc_title", "value": "Cymbal_Global_Partnerships_Weekly_Sync.docx"},
                            {"name": "visibility", "value": "shared_internally"},
                            {"name": "owner", "value": victim_u["email"]},
                        ],
                    }
                ],
                f"victim_corp_view:{cycle_num}:{salt}",
            ),
        )
    )

    # 3. Stage 1A: Legitimate US SAML SSO login (base64 IP "JgADhwAMahkAAAAAAAAAAw==" -> 2600:387:c:6a19::3)
    dt_saml_us = t0 + timedelta(minutes=10, seconds=27)
    events.append(
        (
            dt_saml_us,
            make_ws_envelope(
                dt_saml_us,
                "saml",
                victim_u,
                US_CARRIER_B64_IP,
                [
                    {
                        "type": "login",
                        "name": "login_success",
                        "parameters": [
                            {"name": "orgunit_path", "value": f"/Cymbal Group HQ/{victim_u['department']}"},
                            {"name": "initiated_by", "value": "sp"},
                            {"name": "application_name", "value": "Cymbal Enterprise CRM"},
                            {"name": "saml_status_code", "value": "SUCCESS_URI"},
                            {"name": "device_id", "value": victim_ws["asset_uuid"]},
                        ],
                    }
                ],
                f"victim_saml_us:{cycle_num}:{salt}",
            ),
        )
    )

    # 4. Stage 1B: Impossible-Travel Foreign SAML SSO login 3h 12m later (base64 IP "cyqWtA==" -> 115.42.150.180 Melbourne)
    dt_saml_au = dt_saml_us + timedelta(hours=3, minutes=12, seconds=4)
    events.append(
        (
            dt_saml_au,
            make_ws_envelope(
                dt_saml_au,
                "saml",
                victim_u,
                MELBOURNE_B64_IP,
                [
                    {
                        "type": "login",
                        "name": "login_success",
                        "parameters": [
                            {"name": "orgunit_path", "value": f"/Cymbal Group HQ/{victim_u['department']}"},
                            {"name": "initiated_by", "value": "sp"},
                            {"name": "application_name", "value": "Cymbal Enterprise CRM"},
                            {"name": "saml_status_code", "value": "SUCCESS_URI"},
                        ],
                    }
                ],
                f"victim_saml_au:{cycle_num}:{salt}",
            ),
        )
    )

    # 5. Stage 2: Unsanctioned Third-Party OAuth Token Grant from Melbourne IP
    dt_oauth = dt_saml_au + timedelta(minutes=2, seconds=18)
    oauth_app_name = f"Cymbal CRM Export Sync {salt}"
    oauth_client_id = f"9182736450-{salt.lower()}.apps.googleusercontent.com"
    events.append(
        (
            dt_oauth,
            make_ws_envelope(
                dt_oauth,
                "token",
                victim_u,
                MELBOURNE_B64_IP,
                [
                    {
                        "type": "auth",
                        "name": "authorize",
                        "parameters": [
                            {"name": "client_id", "value": oauth_client_id},
                            {"name": "app_name", "value": oauth_app_name},
                            {"name": "client_type", "value": "WEB"},
                            {
                                "name": "scope",
                                "multiValue": [
                                    "https://www.googleapis.com/auth/drive.readonly",
                                    "https://www.googleapis.com/auth/gmail.readonly",
                                ],
                            },
                        ],
                    }
                ],
                f"victim_oauth:{cycle_num}:{salt}",
            ),
        )
    )

    # 6. Stage 3: Sensitive Enterprise M&A and Deal Pipeline Google Drive Exfiltration (3 downloads)
    exfil_docs = [
        (f"Cymbal_Global_Enterprise_Deal_Pipeline_Q4_{salt}.xlsx", "spreadsheet"),
        (f"Project_Horizon_Strategic_Acquisition_Targets_{salt}.xlsx", "spreadsheet"),
        (f"Cymbal_HQ_Executive_Pricing_Floor_Matrix_{salt}.pdf", "pdf"),
    ]
    salted_doc_titles = []
    for idx, (doc_title, doc_type) in enumerate(exfil_docs):
        salted_doc_titles.append(doc_title)
        dt_dl = dt_oauth + timedelta(minutes=1 + idx, seconds=15 * idx + 10)
        doc_id = det_uuid(f"doc_id:{cycle_num}:{salt}:{doc_title}").replace("-", "")[:28]
        events.append(
            (
                dt_dl,
                make_ws_envelope(
                    dt_dl,
                    "drive",
                    victim_u,
                    MELBOURNE_B64_IP,
                    [
                        {
                            "type": "access",
                            "name": "download",
                            "parameters": [
                                {"name": "primary_event", "boolValue": True},
                                {"name": "billable", "boolValue": True},
                                {"name": "doc_id", "value": doc_id},
                                {"name": "doc_type", "value": doc_type},
                                {"name": "doc_title", "value": doc_title},
                                {"name": "visibility", "value": "private"},
                                {"name": "owner", "value": victim_u["email"]},
                                {"name": "owner_is_shared_drive", "boolValue": False},
                            ],
                        }
                    ],
                    f"victim_dl:{cycle_num}:{salt}:{idx}",
                ),
            )
        )

    events.sort(key=lambda x: x[0])
    return [e[1] for e in events], oauth_client_id, salted_doc_titles


def write_rules(rules_dir: str):
    r1 = r"""rule demoverse_suspicious_auth_unusual_interval_time {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Generates a detection for Google Workspace SAML SSO authentication activity occurring between two geographically distant locations in an unusual interval of time."
    severity = "High"
    priority = "High"
    mitre_attack_tactic = "Initial Access, Valid Accounts"
    mitre_attack_technique = "T1078.004"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $e1.metadata.log_type = "WORKSPACE_ACTIVITY"
    $e1.metadata.event_type = "USER_LOGIN"
    $e1.metadata.product_event_type = "login_success"
    $user = $e1.security_result.about.email
    $e1_lat = $e1.principal.location.region_coordinates.latitude
    $e1_long = $e1.principal.location.region_coordinates.longitude

    $e1.metadata.event_timestamp.seconds < $e2.metadata.event_timestamp.seconds
    $e1_lat != $e2_lat
    $e1_long != $e2_long

    $e2.metadata.log_type = "WORKSPACE_ACTIVITY"
    $e2.metadata.event_type = "USER_LOGIN"
    $e2.metadata.product_event_type = "login_success"
    $user = $e2.security_result.about.email
    $e2_lat = $e2.principal.location.region_coordinates.latitude
    $e2_long = $e2.principal.location.region_coordinates.longitude

    $user in %cymbal_identity_directory.email

  match:
    $user,
    $e1_lat,
    $e1_long,
    $e2_lat,
    $e2_long
    over 4h

  outcome:
    $raw_hours = cast.as_int(
      min(
        ($e2.metadata.event_timestamp.seconds - $e1.metadata.event_timestamp.seconds)
        / 3600
      )
    )
    $duration_hours = if($raw_hours < 1, 1, $raw_hours)

    $distance_kilometers = math.ceil(
      max(
        math.geo_distance(
          $e1_long,
          $e1_lat,
          $e2_long,
          $e2_lat
        )
      )
      / 1000
    )

    $kph = math.ceil($distance_kilometers / $duration_hours)

    $risk_score = (
      if($kph >= 100 and $kph <= 249, 35) +
      if($kph >= 250 and $kph <= 499, 50) +
      if($kph >= 500 and $kph <= 999, 75) +
      if($kph >= 1000, 90)
    )

    $risk_score_threshold = 75

  condition:
    $e1 and $e2 and $risk_score >= $risk_score_threshold
}
"""

    r2 = r"""rule demoverse_workspace_impossible_travel_oauth_and_drive_exfil {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Detects a Google Workspace SAML SSO login followed within 1 hour by a third-party OAuth token authorization and bulk Google Drive sensitive document downloads by the same Cymbal Group HQ user."
    severity = "Critical"
    priority = "High"
    mitre_attack_tactic = "Initial Access, Persistence, Collection"
    mitre_attack_technique = "T1078.004, T1528, T1213.002"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"

  events:
    $saml.metadata.log_type = "WORKSPACE_ACTIVITY"
    $saml.metadata.event_type = "USER_LOGIN"
    $saml.metadata.product_name = "saml"
    $saml.metadata.product_event_type = "login_success"
    $saml.target.user.email_addresses = $user

    $oauth.metadata.log_type = "WORKSPACE_ACTIVITY"
    $oauth.metadata.event_type = "USER_RESOURCE_ACCESS"
    $oauth.metadata.product_name = "token"
    $oauth.metadata.product_event_type = "authorize"
    $oauth.principal.user.email_addresses = $user
    $oauth.metadata.event_timestamp.seconds >= $saml.metadata.event_timestamp.seconds

    $drive.metadata.log_type = "WORKSPACE_ACTIVITY"
    $drive.metadata.event_type = "USER_RESOURCE_ACCESS"
    $drive.metadata.product_name = "drive"
    $drive.metadata.product_event_type = "download"
    $drive.principal.user.email_addresses = $user
    $drive.metadata.event_timestamp.seconds >= $oauth.metadata.event_timestamp.seconds

    $user in %cymbal_identity_directory.email

  match:
    $user over 1h

  outcome:
    $risk_score = max(90)
    $oauth_app_names = array_distinct($oauth.target.application)
    $oauth_client_ids = array_distinct($oauth.target.resource.product_object_id)
    $drive_download_count = count_distinct($drive.target.resource.product_object_id)
    $downloaded_files = array_distinct($drive.target.resource.name)
    $source_ips = array_distinct($drive.principal.ip)

  condition:
    $saml and $oauth and #drive >= 3
}
"""

    os.makedirs(rules_dir, exist_ok=True)
    with open(os.path.join(rules_dir, "demoverse_suspicious_auth_unusual_interval_time.yaral"), "w", encoding="utf-8") as f:
        f.write(r1)
    with open(os.path.join(rules_dir, "demoverse_workspace_impossible_travel_oauth_and_drive_exfil.yaral"), "w", encoding="utf-8") as f:
        f.write(r2)


def compile_cycle(cycle_num: int, base_dt: datetime, registry: dict, out_root: str):
    cycle_dir = os.path.join(out_root, f"cycle_{cycle_num:02d}")
    ent_dir = os.path.join(cycle_dir, "ENTITIES")
    evt_dir = os.path.join(cycle_dir, "EVENTS")
    rules_dir = os.path.join(cycle_dir, "rules")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(evt_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    salt = hashlib.sha256(f"IMPOSSIBLE_TRAVEL:cycle_{cycle_num}".encode("utf-8")).hexdigest()[:6].upper()
    users = registry["users"]
    workstations = registry["workstations"]
    business_units = registry["business_units"]
    ws_by_host = {w["hostname"]: w for w in workstations.values()}

    # Rotate victim across hq_sales_global indices 0 and 1 (kalani.p and kim.r)
    sales_pool = registry["role_pools"]["hq_sales_global"]
    victim_uid = sales_pool[(cycle_num - 1) % 2]
    victim_u = users[victim_uid]
    victim_ws = ws_by_host[victim_u["primary_workstation"]]

    # 3 clean peer Global Enterprise Partnerships directors (indices 2, 3, 4: kiran.s, lee.t, lucian.v)
    peer_uids = [sales_pool[2], sales_pool[3], sales_pool[4]]
    peer_users = [users[p] for p in peer_uids]
    peer_pairs = [(ws_by_host[u["primary_workstation"]], u) for u in peer_users]

    # Collect manager chain for ENTITIES/
    active_users_map = {victim_u["uid"]: victim_u}
    for pu in peer_users:
        active_users_map[pu["uid"]] = pu
    for u in list(active_users_map.values()):
        curr = u
        while curr.get("manager") and curr["manager"] in users:
            mgr = users[curr["manager"]]
            active_users_map[mgr["uid"]] = mgr
            curr = mgr

    active_users = list(active_users_map.values())
    all_ws_pairs = [(victim_ws, victim_u)] + peer_pairs
    ts_iso = fmt_iso_z(base_dt)

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        for u in active_users:
            f.write(json.dumps(build_workspace_user_record(u, users, business_units, ts_iso)) + "\n")

    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        for u in active_users:
            f.write(json.dumps(build_windows_ad_user_record(u, users, business_units)) + "\n")
        for ws, owner_u in all_ws_pairs:
            f.write(json.dumps(build_windows_ad_computer_record(ws, owner_u, business_units)) + "\n")

    udm_records = build_udm_entities(active_users, all_ws_pairs, business_units, ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r) + "\n")

    ws_events, oauth_client_id, salted_doc_titles = build_workspace_activity_events(
        victim_u, victim_ws, peer_pairs, base_dt, cycle_num, salt
    )
    with open(os.path.join(evt_dir, "WORKSPACE_ACTIVITY.log"), "w", encoding="utf-8") as f:
        for ev in ws_events:
            f.write(json.dumps(ev) + "\n")

    write_rules(rules_dir)

    manifest = {
        "use_case_id": "IMPOSSIBLE_TRAVEL",
        "legacy_folder": "Demo/Impossible Travel",
        "cycle_number": cycle_num,
        "cycle_salt": salt,
        "business_unit": "cymbal-hq",
        "soar_environment": "Cymbal Group HQ",
        "siem_namespace": "cymbal-hq",
        "compromised_director": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "ad_sam": f"CYMBAL\\{victim_u['uid']}",
            "ad_sid": victim_u["ad_sid"],
            "workstation": victim_ws["hostname"],
            "workstation_ip": victim_ws["ip"],
        },
        "indicators": {
            "us_login_ip": "2600:387:c:6a19::3",
            "melbourne_login_ip": "115.42.150.180",
            "oauth_client_id": oauth_client_id,
            "exfiltrated_docs": salted_doc_titles,
        },
        "record_counts": {
            "WORKSPACE_ACTIVITY": len(ws_events),
            "UDM_ENTITY_CONTEXT": len(udm_records),
        },
    }
    with open(os.path.join(cycle_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(
        f"Compiled IMPOSSIBLE_TRAVEL cycle_{cycle_num:02d} (salt={salt}): "
        f"victim={victim_u['email']} on {victim_ws['hostname']} ({victim_ws['ip']}) | "
        f"WORKSPACE_ACTIVITY={len(ws_events)}, UDM_ENTITY_CONTEXT={len(udm_records)}"
    )


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        registry = json.load(f)

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "IMPOSSIBLE_TRAVEL")
    c1_dt = datetime(2026, 3, 6, 14, 0, 0, tzinfo=timezone.utc)
    c2_dt = c1_dt + timedelta(days=17)

    compile_cycle(1, c1_dt, registry, out_root)
    compile_cycle(2, c2_dt, registry, out_root)


if __name__ == "__main__":
    main()
