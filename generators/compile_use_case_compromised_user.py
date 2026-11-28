#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 7 (SUSPECTED_COMPROMISED_USER) against Cymbal Group v1 entities."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."

WIN11_OS_VERSION = "10.0.26100.2161"
CHROME_VERSION = "142.0.7420.85"
CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

SANCTIONED_EXT_ID = "ghbmnnjooekpmoecnnnilnnbdlolhkhi"
SANCTIONED_EXT_NAME = "Google Docs Offline"
SANCTIONED_EXT_VER = "1.82.1"

MALICIOUS_EXT_ID = "omefaihdclacafmhmnpohfllklbfijol"
MALICIOUS_EXT_NAME = "Cymbal Wire Clipper & Currency Converter"
MALICIOUS_EXT_VER = "1.49.3.0"

ATTACKER_VPS_IP = "104.168.160.6"


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_sha256(seed_str: str) -> str:
    return hashlib.sha256(seed_str.encode("utf-8")).hexdigest()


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
                    "base_labels": {"namespaces": ["cymbal-bank"]},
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
                    "base_labels": {"namespaces": ["cymbal-bank"]},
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
    peer_analysts: list,
    peer_ws_map: dict,
    business_units: dict,
    t0: datetime,
    cycle_num: int,
    salt: str,
) -> tuple:
    events = []
    customer_id = "C0cymbal01"

    def make_etag(seed: str) -> str:
        h1 = hashlib.sha256(f"etag1:{seed}".encode("utf-8")).hexdigest()[:28]
        h2 = hashlib.sha256(f"etag2:{seed}".encode("utf-8")).hexdigest()[:24]
        return f'"{h1}/{h2}"'

    def make_uniq_qual(seed: str) -> str:
        val = int(hashlib.sha256(f"uq:{seed}".encode("utf-8")).hexdigest()[:15], 16)
        return str(val)

    # 1. Baseline clean Workspace logins and Drive views from 3 peer wealth analysts
    for idx, peer_u in enumerate(peer_analysts):
        peer_ws = peer_ws_map[peer_u["primary_workstation"]]
        p_prof_id = det_workspace_numeric_id(peer_u["uid"])
        login_dt = t0 + timedelta(seconds=15 + idx * 90)
        events.append(
            (
                login_dt,
                {
                    "kind": "admin#reports#activity",
                    "id": {
                        "time": fmt_iso_z(login_dt),
                        "uniqueQualifier": make_uniq_qual(f"peer_login:{cycle_num}:{peer_u['uid']}"),
                        "applicationName": "login",
                        "customerId": customer_id,
                    },
                    "etag": make_etag(f"peer_login:{cycle_num}:{peer_u['uid']}"),
                    "actor": {
                        "callerType": "USER",
                        "email": peer_u["email"],
                        "profileId": p_prof_id,
                    },
                    "ipAddress": peer_ws["ip"],
                    "events": [
                        {
                            "type": "login",
                            "name": "login_success",
                            "parameters": [
                                {"name": "login_type", "value": "saml"},
                                {"name": "login_challenge_method", "multiValue": ["password", "idv_preregistered_phone"]},
                                {"name": "is_suspicious", "boolValue": False},
                            ],
                        }
                    ],
                },
            )
        )

        view_dt = login_dt + timedelta(seconds=45)
        doc_id = hashlib.sha256(f"peer_doc:{cycle_num}:{peer_u['uid']}".encode("utf-8")).hexdigest()[:32]
        events.append(
            (
                view_dt,
                {
                    "kind": "admin#reports#activity",
                    "id": {
                        "time": fmt_iso_z(view_dt),
                        "uniqueQualifier": make_uniq_qual(f"peer_view:{cycle_num}:{peer_u['uid']}"),
                        "applicationName": "drive",
                        "customerId": customer_id,
                    },
                    "etag": make_etag(f"peer_view:{cycle_num}:{peer_u['uid']}"),
                    "actor": {
                        "callerType": "USER",
                        "email": peer_u["email"],
                        "profileId": p_prof_id,
                    },
                    "ipAddress": peer_ws["ip"],
                    "events": [
                        {
                            "type": "access",
                            "name": "view",
                            "parameters": [
                                {"name": "primary_event", "boolValue": True},
                                {"name": "billable", "boolValue": True},
                                {"name": "owner_is_shared_drive", "boolValue": False},
                                {"name": "owner", "value": peer_u["email"]},
                                {"name": "doc_id", "value": doc_id},
                                {"name": "doc_type", "value": "spreadsheet"},
                                {"name": "is_encrypted", "boolValue": False},
                                {"name": "doc_title", "value": f"Q4_Wealth_Advisory_Rebalance_{peer_u['uid']}.xlsx"},
                                {"name": "visibility", "value": "private"},
                                {"name": "actor_is_collaborator_account", "boolValue": False},
                                {"name": "owner_is_team_drive", "boolValue": False},
                            ],
                        }
                    ],
                },
            )
        )

    # 2. Stage 1: Suspicious external Google Workspace login for victim analyst from 104.168.160.6 (Hostwinds VPS)
    v_prof_id = det_workspace_numeric_id(victim_u["uid"])
    susp_login_dt = t0 + timedelta(minutes=5, seconds=10)
    events.append(
        (
            susp_login_dt,
            {
                "kind": "admin#reports#activity",
                "id": {
                    "time": fmt_iso_z(susp_login_dt),
                    "uniqueQualifier": make_uniq_qual(f"susp_login:{cycle_num}:{salt}"),
                    "applicationName": "login",
                    "customerId": customer_id,
                },
                "etag": make_etag(f"susp_login:{cycle_num}:{salt}"),
                "actor": {
                    "callerType": "USER",
                    "email": victim_u["email"],
                    "profileId": v_prof_id,
                },
                "ipAddress": ATTACKER_VPS_IP,
                "networkInfo": {
                    "ipAsn": [54290],
                    "regionCode": "US",
                    "subdivisionCode": "TX",
                },
                "events": [
                    {
                        "type": "login",
                        "name": "login_success",
                        "parameters": [
                            {"name": "login_type", "value": "google_password"},
                            {"name": "login_challenge_method", "multiValue": ["other"]},
                            {"name": "is_suspicious", "boolValue": True},
                        ],
                    }
                ],
            },
        )
    )

    # 3. Stage 2: Rapid Google Drive sensitive wealth document downloads (4 files within 6 minutes)
    drive_docs = [
        (f"Cymbal_Bank_HNW_Wire_Authorization_Matrix_{salt}.xlsx", "spreadsheet"),
        (f"Private_Wealth_Client_Tax_ID_Ledger_{salt}.xlsx", "spreadsheet"),
        (f"Custody_Vault_API_Signing_Keys_{salt}.docx", "document"),
        (f"SWIFT_Correspondent_Settlement_Instructions_{salt}.pdf", "pdf"),
    ]
    for d_idx, (doc_title, doc_type) in enumerate(drive_docs):
        dl_dt = t0 + timedelta(minutes=7, seconds=15 + d_idx * 40)
        doc_id = hashlib.sha256(f"drive_doc:{cycle_num}:{salt}:{doc_title}".encode("utf-8")).hexdigest()[:36]
        events.append(
            (
                dl_dt,
                {
                    "kind": "admin#reports#activity",
                    "id": {
                        "time": fmt_iso_z(dl_dt),
                        "uniqueQualifier": make_uniq_qual(f"drive_dl:{cycle_num}:{salt}:{d_idx}"),
                        "applicationName": "drive",
                        "customerId": customer_id,
                    },
                    "etag": make_etag(f"drive_dl:{cycle_num}:{salt}:{d_idx}"),
                    "actor": {
                        "callerType": "USER",
                        "email": victim_u["email"],
                        "profileId": v_prof_id,
                    },
                    "ipAddress": victim_ws["ip"],
                    "events": [
                        {
                            "type": "access",
                            "name": "download",
                            "parameters": [
                                {"name": "primary_event", "boolValue": True},
                                {"name": "billable", "boolValue": True},
                                {"name": "owner_is_shared_drive", "boolValue": False},
                                {"name": "owner", "value": victim_u["email"]},
                                {"name": "doc_id", "value": doc_id},
                                {"name": "doc_type", "value": doc_type},
                                {"name": "is_encrypted", "boolValue": False},
                                {"name": "doc_title", "value": doc_title},
                                {"name": "visibility", "value": "private"},
                                {"name": "actor_is_collaborator_account", "boolValue": False},
                                {"name": "owner_is_team_drive", "boolValue": False},
                            ],
                        }
                    ],
                },
            )
        )

    # 4. Stage 3: Chrome MALWARE_TRANSFER event in WORKSPACE_ACTIVITY.log
    mal_dt = t0 + timedelta(minutes=11, seconds=20)
    mal_zip_name = f"Cymbal_Wire_Reconciliation_Macro_{salt}.zip"
    mal_local_path = f"C:\\Users\\{victim_u['uid']}\\Downloads\\{mal_zip_name}"
    mal_sha256 = det_sha256(f"malware_zip:{cycle_num}:{salt}:{mal_zip_name}")
    mal_url = f"https://portal-sync-{salt.lower()}.myownpersonaldomain.com/drop/{mal_zip_name}"
    netbios = business_units[victim_u["business_unit"]]["netbios_domain"]
    dir_id = dir_device_id_for_ws(victim_ws)

    events.append(
        (
            mal_dt,
            {
                "kind": "admin#reports#activity",
                "id": {
                    "time": fmt_iso_z(mal_dt),
                    "uniqueQualifier": make_uniq_qual(f"chrome_mal:{cycle_num}:{salt}"),
                    "applicationName": "chrome",
                    "customerId": customer_id,
                },
                "etag": make_etag(f"chrome_mal:{cycle_num}:{salt}"),
                "actor": {
                    "callerType": "USER",
                    "email": victim_u["email"],
                    "profileId": v_prof_id,
                },
                "ipAddress": victim_ws["ip"],
                "events": [
                    {
                        "type": "chrome_Reporting_Connector",
                        "name": "MALWARE_TRANSFER",
                        "parameters": [
                            {"name": "TRIGGER_TYPE", "value": "FILE_DOWNLOAD"},
                            {"name": "TRIGGER_USER", "value": victim_u["email"]},
                            {"name": "EVENT_RESULT", "value": "WARNED"},
                            {"name": "EVENT_REASON", "value": "MALWARE_TRANSFER_DANGEROUS"},
                            {"name": "DEVICE_NAME", "value": victim_ws["hostname"]},
                            {"name": "DEVICE_USER", "value": f"{netbios}\\{victim_u['uid']}"},
                            {"name": "DEVICE_PLATFORM", "value": "Windows"},
                            {"name": "DEVICE_ID", "value": victim_ws["asset_uuid"]},
                            {"name": "VIRTUAL_DEVICE_ID", "value": victim_ws["asset_uuid"]},
                            {"name": "DIRECTORY_DEVICE_ID", "value": dir_id},
                            {"name": "LOCAL_IP", "value": victim_ws["ip"]},
                            {"name": "CONTENT_NAME", "value": mal_local_path},
                            {"name": "CONTENT_HASH", "value": mal_sha256},
                            {"name": "CONTENT_SIZE", "intValue": "9975"},
                            {"name": "CONTENT_TYPE", "value": "application/x-zip-compressed"},
                            {"name": "URL", "value": mal_url},
                            {"name": "BROWSER_VERSION", "value": CHROME_VERSION},
                            {"name": "CLIENT_TYPE", "value": "CHROME_BROWSER"},
                            {"name": "USER_AGENT", "value": CHROME_UA},
                            {"name": "ORG_UNIT_NAME", "value": "Cymbal Bank"},
                            {"name": "TIMESTAMP", "intValue": str(int(mal_dt.timestamp() * 1000))},
                        ],
                    }
                ],
            },
        )
    )

    events.sort(key=lambda x: x[0])
    return [e[1] for e in events], mal_zip_name, mal_sha256, drive_docs[0][0]


def base_cep_envelope(dt: datetime, u: dict, ws: dict, business_units: dict) -> dict:
    netbios = business_units[u["business_unit"]]["netbios_domain"]
    return {
        "time": str(round(dt.timestamp(), 3)),
        "device_name": ws["hostname"],
        "device_fqdn": ws["fqdn"],
        "local_ips": [ws["ip"]],
        "device_user": f"{netbios}\\{u['uid']}",
        "profile_user": u["email"],
        "profile_identifier": f"C:\\Users\\{u['uid']}\\AppData\\Local\\Google\\Chrome\\User Data\\Default",
        "device_id": ws["asset_uuid"],
        "directory_device_id": dir_device_id_for_ws(ws),
        "agents": {
            "crowdstrike": {
                "agentId": cs_agent_id_for_ws(ws),
                "customerId": "cymbal_cs_cid_01",
            }
        },
        "os_platform": "Windows",
        "os_version": WIN11_OS_VERSION,
        "browser_version": CHROME_VERSION,
        "user_agent": CHROME_UA,
        "client_type": "CHROME_BROWSER",
    }


def build_chrome_management_events(
    victim_u: dict,
    victim_ws: dict,
    peer_analysts: list,
    peer_ws_map: dict,
    business_units: dict,
    t0: datetime,
    cycle_num: int,
    salt: str,
    exfil_xlsx_name: str,
) -> tuple:
    events = []

    # 1. Baseline sanctioned extension telemetry for 3 peer wealth analysts
    for idx, peer_u in enumerate(peer_analysts):
        peer_ws = peer_ws_map[peer_u["primary_workstation"]]
        ev_dt = t0 + timedelta(minutes=2 + idx * 2, seconds=30)
        ev = base_cep_envelope(ev_dt, peer_u, peer_ws, business_units)
        ev.update(
            {
                "event": "extensionTelemetryEvent",
                "extension_id": SANCTIONED_EXT_ID,
                "extension_name": SANCTIONED_EXT_NAME,
                "extension_version": SANCTIONED_EXT_VER,
                "extension_source": "CHROME_WEBSTORE",
                "telemetry_event_signals": {
                    "signal_name": "REMOTE_HOST_CONTACTED_INFO",
                    "remote_host_contacted_info": [
                        {
                            "url": "https://docs.google.com/fe/sync",
                            "connection_protocol": "HTTPS",
                            "contacted_by": "CONTENT_SCRIPT",
                        }
                    ],
                },
            }
        )
        events.append((ev_dt, ev))

    # 2. Stage 4A: Victim sideloads unpacked external extension omefaihdclacafmhmnpohfllklbfijol
    ext_dt = t0 + timedelta(minutes=13, seconds=10)
    ext_ev = base_cep_envelope(ext_dt, victim_u, victim_ws, business_units)
    ext_ev.update(
        {
            "event": "browserExtensionInstallEvent",
            "extension_name": MALICIOUS_EXT_NAME,
            "extension_id": MALICIOUS_EXT_ID,
            "extension_description": "Automated clipboard wire parser and currency converter",
            "extension_action": "INSTALL",
            "extension_version": MALICIOUS_EXT_VER,
            "extension_source": "EXTERNAL",
        }
    )
    events.append((ext_dt, ext_ev))

    # 3. Stage 4B: Victim pastes sensitive banking text data to https://pastebin.com/ (blocked by DLP)
    paste_dt = t0 + timedelta(minutes=15, seconds=5)
    paste_sha = det_sha256(f"paste_sha:{cycle_num}:{salt}")
    paste_ev = base_cep_envelope(paste_dt, victim_u, victim_ws, business_units)
    paste_ev.update(
        {
            "event": "sensitiveDataEvent",
            "triggered_rules": "[[DLP] Cymbal Bank - Wealth PII & Wire Ledger Block]",
            "result": "EVENT_RESULT_BLOCKED",
            "url": "https://pastebin.com/",
            "url_category": "INTERNET_AND_TECHNOLOGY__PROGRAMMING",
            "content_name": "Text data",
            "content_size": 4747,
            "content_type": "text/plain",
            "content_hash": paste_sha,
            "trigger_type": "WEB_CONTENT_UPLOAD",
            "transfer_method": "FILE_PASTE",
            "initiator": {
                "chrome_extension": {
                    "id": MALICIOUS_EXT_ID,
                    "name": MALICIOUS_EXT_NAME,
                }
            },
        }
    )
    events.append((paste_dt, paste_ev))

    # 4. Stage 4C: Victim attempts FILE_UPLOAD of downloaded Drive spreadsheet to https://transfer.sh/ (blocked by DLP)
    file_dt = t0 + timedelta(minutes=16, seconds=20)
    file_sha = det_sha256(f"file_upload_sha:{cycle_num}:{salt}:{exfil_xlsx_name}")
    file_ev = base_cep_envelope(file_dt, victim_u, victim_ws, business_units)
    file_ev.update(
        {
            "event": "sensitiveDataEvent",
            "triggered_rules": "[[DLP] Cymbal Bank - Wealth PII & Wire Ledger Block]",
            "result": "EVENT_RESULT_BLOCKED",
            "url": f"https://transfer.sh/{exfil_xlsx_name}",
            "url_category": "INTERNET_AND_TECHNOLOGY__FILE_SHARING",
            "content_name": exfil_xlsx_name,
            "content_size": 184320,
            "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "content_hash": file_sha,
            "trigger_type": "FILE_UPLOAD",
            "transfer_method": "FILE_PICKER",
            "initiator": {
                "chrome_extension": {
                    "id": MALICIOUS_EXT_ID,
                    "name": MALICIOUS_EXT_NAME,
                }
            },
        }
    )
    events.append((file_dt, file_ev))

    events.sort(key=lambda x: x[0])
    return [e[1] for e in events], [paste_sha, file_sha]


def write_rules(rules_dir: str):
    r1 = r"""rule demoverse_workspace_MalwareDownload {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Detects a Google Workspace Chrome Reporting Connector MALWARE_TRANSFER file download on a Cymbal Bank workstation using Default PREBUILT WORKSPACE_ACTIVITY parser field mappings."
    severity = "High"
    priority = "High"
    mitre_attack_tactic = "Initial Access, Execution"
    mitre_attack_technique = "T1566.002, T1204.002"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $event.metadata.log_type = "WORKSPACE_ACTIVITY"
    $event.metadata.vendor_name = "Google Workspace"
    $event.metadata.product_event_type = "MALWARE_TRANSFER"
    $event.security_result.action = "ALLOW"
    $event.security_result.detection_fields["trigger_type"] = "FILE_DOWNLOAD"
    $event.target.user.email_addresses = $user
    $event.target.file.sha256 = $hash
    $event.target.file.full_path = $local_file
    $event.principal.hostname = $hostname

    $user in %cymbal_identity_directory.email

  match:
    $user, $hostname over 10m

  outcome:
    $risk_score = max(80)
    $Username = array_distinct($user)
    $targetURL = array_distinct($event.target.url)
    $Machine_User_Login = array_distinct($event.principal.user.user_display_name)
    $FileHash = array_distinct($hash)
    $LocalFilePath = array_distinct($local_file)

  condition:
    $event
}
"""

    r2 = r"""rule demoverse_workspace_suspicious_login_and_drive_mass_download {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Detects a Google Workspace login flagged as suspicious (is_suspicious=true) followed within 30 minutes by 3 or more Google Drive sensitive document downloads by the same Cymbal Bank user."
    severity = "High"
    priority = "High"
    mitre_attack_tactic = "Initial Access, Collection"
    mitre_attack_technique = "T1078.004, T1213.002"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $login.metadata.log_type = "WORKSPACE_ACTIVITY"
    $login.metadata.event_type = "USER_LOGIN"
    $login.metadata.product_event_type = "login_success"
    $login.additional.fields["is_suspicious"] = "true"
    $login.target.user.email_addresses = $user_email
    $login.principal.ip = $login_ip

    $drive.metadata.log_type = "WORKSPACE_ACTIVITY"
    $drive.metadata.event_type = "USER_RESOURCE_ACCESS"
    $drive.metadata.product_event_type = "download"
    $drive.principal.user.email_addresses = $user_email
    $drive.metadata.event_timestamp.seconds >= $login.metadata.event_timestamp.seconds

    $user_email in %cymbal_identity_directory.email

  match:
    $user_email over 30m

  outcome:
    $risk_score = max(85)
    $suspicious_login_ips = array_distinct($login_ip)
    $downloaded_doc_count = count_distinct($drive.target.resource.product_object_id)
    $downloaded_doc_titles = array_distinct($drive.target.resource.name)

  condition:
    $login and #drive >= 3
}
"""

    r3 = r"""rule demoverse_compromised_user_workspace_to_chrome_killchain {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Multi-source composite detection correlating Google Workspace Drive sensitive file harvesting and Chrome MALWARE_TRANSFER with subsequent Chrome unpacked extension sideloading and blocked DLP exfiltration on the same Cymbal Bank user and workstation."
    severity = "Critical"
    priority = "High"
    mitre_attack_tactic = "Initial Access, Collection, Persistence, Exfiltration"
    mitre_attack_technique = "T1078.004, T1213.002, T1176, T1567"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $ws_mal.metadata.log_type = "WORKSPACE_ACTIVITY"
    $ws_mal.metadata.product_event_type = "MALWARE_TRANSFER"
    $ws_mal.target.user.email_addresses = $user_email
    $ws_mal.principal.hostname = $hostname

    $cep_dlp.metadata.log_type = "CHROME_MANAGEMENT"
    $cep_dlp.metadata.product_event_type = "sensitiveDataEvent"
    $cep_dlp.security_result.action = "BLOCK"
    $cep_dlp.principal.user.email_addresses = $user_email
    $cep_dlp.principal.hostname = $hostname
    $cep_dlp.metadata.event_timestamp.seconds >= $ws_mal.metadata.event_timestamp.seconds

    $hostname in %cymbal_asset_criticality.hostname

  match:
    $user_email, $hostname over 30m

  outcome:
    $risk_score = max(95)
    $malware_urls = array_distinct($ws_mal.target.url)
    $malware_hashes = array_distinct($ws_mal.target.file.sha256)
    $blocked_dlp_urls = array_distinct($cep_dlp.target.url)
    $blocked_dlp_files = array_distinct($cep_dlp.target.file.full_path)

  condition:
    $ws_mal and $cep_dlp
}
"""

    with open(os.path.join(rules_dir, "demoverse_workspace_MalwareDownload.yaral"), "w", encoding="utf-8") as f:
        f.write(r1)
    with open(os.path.join(rules_dir, "demoverse_workspace_suspicious_login_and_drive_mass_download.yaral"), "w", encoding="utf-8") as f:
        f.write(r2)
    with open(os.path.join(rules_dir, "demoverse_compromised_user_workspace_to_chrome_killchain.yaral"), "w", encoding="utf-8") as f:
        f.write(r3)


def compile_cycle(cycle_num: int, base_dt: datetime, registry: dict, out_root: str):
    salt = hashlib.sha256(f"SUSPECTED_COMPROMISED_USER:cycle_{cycle_num:02d}".encode("utf-8")).hexdigest()[:6].upper()
    users = registry["users"]
    workstations = registry["workstations"]
    business_units = registry["business_units"]
    bank_pool = registry["role_pools"]["bank_wealth_analysts"]

    # Rotate victim across indices 5 and 6 of bank_wealth_analysts (dana.h on cycle 1, dani.j on cycle 2)
    victim_idx = 5 + ((cycle_num - 1) % 2)
    victim_uid = bank_pool[victim_idx]
    victim_u = users[victim_uid]
    victim_ws = workstations[victim_u["primary_workstation"]]

    # Select 3 clean peer analysts from bank_wealth_analysts (indices 7, 8, 9)
    peer_uids = [bank_pool[7], bank_pool[8], bank_pool[9]]
    peer_analysts = [users[u_id] for u_id in peer_uids]

    active_users_map = {}
    for u in [victim_u] + peer_analysts:
        active_users_map[u["uid"]] = u
        mgr_uid = u.get("manager")
        while mgr_uid and mgr_uid in users:
            mgr_u = users[mgr_uid]
            active_users_map[mgr_u["uid"]] = mgr_u
            mgr_uid = mgr_u.get("manager")
    active_users = list(active_users_map.values())

    ws_pairs = [(victim_ws, victim_u)] + [(workstations[pu["primary_workstation"]], pu) for pu in peer_analysts]

    cycle_dir = os.path.join(out_root, f"cycle_{cycle_num:02d}")
    ent_dir = os.path.join(cycle_dir, "ENTITIES")
    evt_dir = os.path.join(cycle_dir, "EVENTS")
    rules_dir = os.path.join(cycle_dir, "rules")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(evt_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    ent_ts = fmt_iso_z(base_dt - timedelta(minutes=10))

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        for u in active_users:
            f.write(json.dumps(build_workspace_user_record(u, users, business_units, ent_ts)) + "\n")

    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        for u in active_users:
            f.write(json.dumps(build_windows_ad_user_record(u, users, business_units)) + "\n")
        for ws, owner_u in ws_pairs:
            f.write(json.dumps(build_windows_ad_computer_record(ws, owner_u, business_units)) + "\n")

    udm_records = build_udm_entities(active_users, ws_pairs, business_units, ent_ts)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r) + "\n")

    ws_act_events, mal_zip_name, mal_sha256, exfil_xlsx_name = build_workspace_activity_events(
        victim_u, victim_ws, peer_analysts, workstations, business_units, base_dt, cycle_num, salt
    )
    cep_events, cep_hashes = build_chrome_management_events(
        victim_u, victim_ws, peer_analysts, workstations, business_units, base_dt, cycle_num, salt, exfil_xlsx_name
    )

    with open(os.path.join(evt_dir, "WORKSPACE_ACTIVITY.log"), "w", encoding="utf-8") as f:
        for ev in ws_act_events:
            f.write(json.dumps(ev) + "\n")

    with open(os.path.join(evt_dir, "CHROME_MANAGEMENT.log"), "w", encoding="utf-8") as f:
        for ev in cep_events:
            f.write(json.dumps(ev) + "\n")

    write_rules(rules_dir)

    manifest = {
        "use_case_id": "SUSPECTED_COMPROMISED_USER",
        "legacy_folder": "Demo/Suspected Compromised User",
        "cycle_number": cycle_num,
        "cycle_salt": salt,
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "compromised_analyst": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "ad_sam": f"CYMBANK\\{victim_u['uid']}",
            "ad_sid": victim_u["ad_sid"],
            "workstation": victim_ws["hostname"],
            "workstation_ip": victim_ws["ip"],
        },
        "malware_artifact": {
            "file_name": mal_zip_name,
            "sha256": mal_sha256,
        },
        "record_counts": {
            "WORKSPACE_ACTIVITY": len(ws_act_events),
            "CHROME_MANAGEMENT": len(cep_events),
            "UDM_ENTITY_CONTEXT": len(udm_records),
        },
    }
    with open(os.path.join(cycle_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(
        f"Compiled SUSPECTED_COMPROMISED_USER cycle_{cycle_num:02d} (salt={salt}): "
        f"victim={victim_u['email']} on {victim_ws['hostname']} ({victim_ws['ip']}) | "
        f"WORKSPACE_ACTIVITY={len(ws_act_events)}, CHROME_MANAGEMENT={len(cep_events)}"
    )


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        registry = json.load(f)

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "SUSPECTED_COMPROMISED_USER")
    c1_dt = datetime(2026, 3, 4, 15, 0, 0, tzinfo=timezone.utc)
    c2_dt = c1_dt + timedelta(days=17)

    compile_cycle(1, c1_dt, registry, out_root)
    compile_cycle(2, c2_dt, registry, out_root)


if __name__ == "__main__":
    main()
