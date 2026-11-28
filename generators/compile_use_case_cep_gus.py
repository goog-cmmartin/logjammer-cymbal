#!/usr/bin/env python3
"""Compiles Tier 1 Use Case 3 (CEP_GUS) against Cymbal Group v1 entities."""

import argparse
import hashlib
import json
import os
import shutil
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

TRANSLATOR_EXT_ID = "ogjibjphoadhljaoicdnjnmgokohngcc"
TRANSLATOR_EXT_NAME = "OpenAI Translator"
TRANSLATOR_EXT_VER = "0.4.33"

AITOPIA_EXT_ID = "becfinhbfclcgokjlobojlnldbfillpf"
AITOPIA_EXT_NAME = "AI Sidebar: GPT-5, Claude 4.5, Gemini 2.5 | AITOPIA"
AITOPIA_EXT_VER = "6.2.0"

SIDELOAD_EXT_ID = "pknamnfjciomlbfkldngoafddjgjcbic"
SIDELOAD_EXT_NAME = "Cymbal Deal Memo Summarizer"
SIDELOAD_EXT_VER = "1.2.0"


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


def netbios_for_bu(bu_key: str, business_units: dict) -> str:
    return business_units[bu_key]["netbios_domain"]


def ad_dn_dc_parts(ad_domain: str) -> str:
    return ",".join(f"DC={part}" for part in ad_domain.split("."))


def namespaces_for_user(u: dict, primary_ns: str = "cymbal-bank") -> list:
    ns_list = [u["siem_namespace"]]
    xscope = u.get("cross_bu_scope", "none")
    if xscope and xscope != "none":
        for target_ns in xscope.split(","):
            t_ns = target_ns.strip()
            if t_ns == primary_ns and t_ns not in ns_list:
                ns_list.append(t_ns)
    return ns_list


def namespaces_for_ws(ws: dict, owner_user: dict, primary_ns: str = "cymbal-bank") -> list:
    return namespaces_for_user(owner_user, primary_ns=primary_ns)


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
        ns_list = namespaces_for_ws(ws, owner_u, primary_ns="cymbal-bank")
        cs_aid = cs_agent_id_for_ws(ws)
        dir_id = dir_device_id_for_ws(ws)
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "CrowdStrike",
                    "product_name": "Falcon Asset Inventory",
                    "base_labels": {"namespaces": ns_list},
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
        ns_list = namespaces_for_user(u, primary_ns="cymbal-bank")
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
                    "base_labels": {"namespaces": ns_list},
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


def base_cep_envelope(dt: datetime, u: dict, ws: dict, business_units: dict) -> dict:
    netbios = business_units[u["business_unit"]]["netbios_domain"]
    return {
        "time": round(dt.timestamp(), 3),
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


def make_ext_install_event(
    dt: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    ext_id: str,
    ext_name: str,
    ext_ver: str,
    ext_source: str,
    ext_desc: str,
    action: str = "INSTALL",
) -> dict:
    evt = base_cep_envelope(dt, u, ws, business_units)
    evt.update(
        {
            "event": "browserExtensionInstallEvent",
            "extension_id": ext_id,
            "extension_name": ext_name,
            "extension_version": ext_ver,
            "extension_source": ext_source,
            "extension_action": action,
            "extension_description": ext_desc,
        }
    )
    return evt


def make_ext_telemetry_event(
    dt: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    ext_id: str,
    ext_name: str,
    ext_ver: str,
    ext_source: str,
    signal_name: str,
    target_host_or_url: str,
    remote_ip: str,
    count: int = 1,
    extra_signal: dict | None = None,
) -> dict:
    evt = base_cep_envelope(dt, u, ws, business_units)
    sig = {
        "signal_name": signal_name,
        "count": count,
        "connection_protocol": "HTTP_HTTPS",
        "contacted_by": "EXTENSION",
        "url": target_host_or_url,
    }
    if extra_signal:
        sig.update(extra_signal)
    evt.update(
        {
            "event": "extensionTelemetryEvent",
            "remote_ip": remote_ip,
            "extension_id": ext_id,
            "extension_name": ext_name,
            "extension_version": ext_ver,
            "extension_source": ext_source,
            "telemetry_event_signals": sig,
        }
    )
    return evt


def make_sensitive_data_event(
    dt: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    triggered_rules: str,
    result: str,
    trigger_type: str,
    transfer_method: str,
    tab_url: str,
    dest_url: str,
    referrer_url: str,
    content_name: str,
    content_size: int,
    content_type: str,
    content_hash: str,
    ext_id: str,
    ext_name: str,
    ext_ver: str,
    ext_source: str,
    remote_ip: str = "198.51.100.42",
) -> dict:
    evt = base_cep_envelope(dt, u, ws, business_units)
    evt.update(
        {
            "event": "sensitiveDataEvent",
            "triggered_rules": triggered_rules,
            "result": result,
            "trigger_type": trigger_type,
            "transfer_method": transfer_method,
            "tab_url": tab_url,
            "url": dest_url,
            "remote_ip": remote_ip,
            "referrers": [{"url": referrer_url, "risk_level": "NONE"}],
            "content_name": content_name,
            "content_size": content_size,
            "content_type": content_type,
            "content_hash": content_hash,
            "server_scan_status": "SCAN_STATUS_COMPLETE",
            "initiator": {
                "initiator_type": "EXTENSION",
                "chrome_extension": {
                    "id": ext_id,
                    "name": ext_name,
                    "version": ext_ver,
                    "source": ext_source,
                    "install_location": "UNPACKED" if ext_source in ("EXTERNAL", "UNPACKED") else "INTERNAL",
                },
            },
        }
    )
    return evt


def build_cep_events(
    t0: datetime,
    actor_u: dict,
    actor_ws: dict,
    peer_pairs: list,
    insider_u: dict,
    insider_ws: dict,
    business_units: dict,
    cycle_salt: str,
) -> list:
    events = []

    # Peer baseline events (6 total: 3 bank_wealth_analysts peers x 2 events each)
    peer_offsets_sec = [
        (25.120, 410.450),
        (195.330, 880.210),
        (615.740, 1390.615),
    ]
    for idx, (peer_u, peer_ws) in enumerate(peer_pairs):
        inst_off, tel_off = peer_offsets_sec[idx]
        events.append(
            make_ext_install_event(
                t0 + timedelta(seconds=inst_off),
                peer_u,
                peer_ws,
                business_units,
                SANCTIONED_EXT_ID,
                SANCTIONED_EXT_NAME,
                SANCTIONED_EXT_VER,
                "CHROME_WEBSTORE",
                "Edit, create, and view your documents, spreadsheets, and presentations offline.",
            )
        )
        events.append(
            make_ext_telemetry_event(
                t0 + timedelta(seconds=tel_off),
                peer_u,
                peer_ws,
                business_units,
                SANCTIONED_EXT_ID,
                SANCTIONED_EXT_NAME,
                SANCTIONED_EXT_VER,
                "INTERNAL",
                "REMOTE_HOST_CONTACTED_INFO",
                "docs.google.com",
                "192.0.2.20",
                count=2,
            )
        )

    # Primary Cymbal Bank Wealth Analyst — Stage 1: Extension installations & unpacked sideload (3 events)
    events.append(
        make_ext_install_event(
            t0 + timedelta(minutes=1, seconds=12.410),
            actor_u,
            actor_ws,
            business_units,
            SANCTIONED_EXT_ID,
            SANCTIONED_EXT_NAME,
            SANCTIONED_EXT_VER,
            "CHROME_WEBSTORE",
            "Edit, create, and view your documents, spreadsheets, and presentations — all without internet access.",
        )
    )
    events.append(
        make_ext_install_event(
            t0 + timedelta(minutes=2, seconds=34.815),
            actor_u,
            actor_ws,
            business_units,
            TRANSLATOR_EXT_ID,
            TRANSLATOR_EXT_NAME,
            TRANSLATOR_EXT_VER,
            "CHROME_WEBSTORE",
            "Browser extension for translation and summarization powered by OpenAI APIs.",
        )
    )
    events.append(
        make_ext_install_event(
            t0 + timedelta(minutes=3, seconds=48.190),
            actor_u,
            actor_ws,
            business_units,
            SIDELOAD_EXT_ID,
            SIDELOAD_EXT_NAME,
            SIDELOAD_EXT_VER,
            "EXTERNAL",
            "Unpacked local helper to summarize Cymbal Bank wealth management wire memos.",
        )
    )

    # Stage 2: Extension telemetry egress across the 3 unapproved extensions (19 events)
    stage2_specs = [
        (4, 15.104, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "raw.githubusercontent.com", "198.51.100.11", 1, None),
        (5, 2.618, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "api.openai.com", "198.51.100.42", 1, None),
        (5, 44.902, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "chatgpt.com", "198.51.100.43", 1, None),
        (6, 19.305, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "fanyi.baidu.com", "203.0.113.55", 4, None),
        (7, 8.771, AITOPIA_EXT_ID, AITOPIA_EXT_NAME, AITOPIA_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "captaina.co", "203.0.113.71", 1, None),
        (7, 29.440, AITOPIA_EXT_ID, AITOPIA_EXT_NAME, AITOPIA_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "extensions.chatgptextension.ai", "203.0.113.72", 1, None),
        (8, 11.209, SIDELOAD_EXT_ID, SIDELOAD_EXT_NAME, SIDELOAD_EXT_VER, "UNPACKED", "DOM_ACCESS_INFO", "https://treasury.bank.cymbalgroup.com/wires/approvals", "198.51.100.42", 1, {"api_name": "Document.body.innerText", "access_type": "READ"}),
        (8, 52.660, SIDELOAD_EXT_ID, SIDELOAD_EXT_NAME, SIDELOAD_EXT_VER, "UNPACKED", "REMOTE_HOST_CONTACTED_INFO", "api.openai.com", "198.51.100.42", 2, None),
        (9, 38.115, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "raw.githubusercontent.com", "198.51.100.11", 1, None),
        (10, 24.502, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "api.openai.com", "198.51.100.42", 1, None),
        (11, 16.890, AITOPIA_EXT_ID, AITOPIA_EXT_NAME, AITOPIA_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "captaina.co", "203.0.113.71", 1, None),
        (12, 5.331, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "fanyi.baidu.com", "203.0.113.55", 2, None),
        (13, 18.742, SIDELOAD_EXT_ID, SIDELOAD_EXT_NAME, SIDELOAD_EXT_VER, "UNPACKED", "REMOTE_HOST_CONTACTED_INFO", "chatgpt.com", "198.51.100.43", 1, None),
        (14, 9.128, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "raw.githubusercontent.com", "198.51.100.11", 1, None),
        (15, 31.604, AITOPIA_EXT_ID, AITOPIA_EXT_NAME, AITOPIA_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "extensions.chatgptextension.ai", "203.0.113.72", 1, None),
        (16, 14.950, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "api.openai.com", "198.51.100.42", 3, None),
        (17, 2.419, SIDELOAD_EXT_ID, SIDELOAD_EXT_NAME, SIDELOAD_EXT_VER, "UNPACKED", "DOM_ACCESS_INFO", "https://treasury.bank.cymbalgroup.com/wires/approvals", "198.51.100.42", 1, {"api_name": "Navigator.clipboard.readText", "access_type": "READ"}),
        (17, 46.803, TRANSLATOR_EXT_ID, TRANSLATOR_EXT_NAME, TRANSLATOR_EXT_VER, "INTERNAL", "REMOTE_HOST_CONTACTED_INFO", "chatgpt.com", "198.51.100.43", 1, None),
        (18, 22.118, SIDELOAD_EXT_ID, SIDELOAD_EXT_NAME, SIDELOAD_EXT_VER, "UNPACKED", "REMOTE_HOST_CONTACTED_INFO", "api.openai.com", "198.51.100.42", 2, None),
    ]
    for m_off, s_off, eid, ename, ever, esrc, sname, surl, rip, cnt, extra in stage2_specs:
        events.append(
            make_ext_telemetry_event(
                t0 + timedelta(minutes=m_off, seconds=s_off),
                actor_u,
                actor_ws,
                business_units,
                eid,
                ename,
                ever,
                esrc,
                sname,
                surl,
                rip,
                count=cnt,
                extra_signal=extra,
            )
        )

    # Stage 3: Sensitive clipboard paste of SWIFT wire-settlement text into extension popup (2 events)
    popup_url = f"chrome-extension://{TRANSLATOR_EXT_ID}/src/browser-extension/popup/index.html"
    paste_hash = det_sha256(f"cep_gus:paste:{actor_u['uid']}:{cycle_salt}")
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=19, seconds=10.000),
            actor_u,
            actor_ws,
            business_units,
            triggered_rules="[CEP-DLP-BANK-01] Audit Sensitive SWIFT Wire Clipboard Paste",
            result="EVENT_RESULT_DETECTED",
            trigger_type="WEB_CONTENT_UPLOAD",
            transfer_method="FILE_PASTE",
            tab_url=popup_url,
            dest_url=popup_url,
            referrer_url="https://treasury.bank.cymbalgroup.com/wires/approvals",
            content_name="",
            content_size=642,
            content_type="application/octet-stream",
            content_hash=paste_hash,
            ext_id=TRANSLATOR_EXT_ID,
            ext_name=TRANSLATOR_EXT_NAME,
            ext_ver=TRANSLATOR_EXT_VER,
            ext_source="CHROME_WEBSTORE",
        )
    )
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=19, seconds=10.605),
            actor_u,
            actor_ws,
            business_units,
            triggered_rules="[CEP-DLP-BANK-01] Audit Sensitive SWIFT Wire Clipboard Paste",
            result="EVENT_RESULT_ALLOWED",
            trigger_type="WEB_CONTENT_UPLOAD",
            transfer_method="UNKNOWN",
            tab_url=popup_url,
            dest_url=popup_url,
            referrer_url="https://treasury.bank.cymbalgroup.com/wires/approvals",
            content_name="Text data",
            content_size=642,
            content_type="text/plain",
            content_hash="",
            ext_id=TRANSLATOR_EXT_ID,
            ext_name=TRANSLATOR_EXT_NAME,
            ext_ver=TRANSLATOR_EXT_VER,
            ext_source="CHROME_WEBSTORE",
        )
    )

    # Stage 4: Blocked upload of regulated wire-settlement CSV via unpacked AI extension (2 events)
    wire_csv_path = f"C:\\Users\\{actor_u['uid']}\\Downloads\\High_Net_Worth_Wire_Approvals_{cycle_salt}.csv"
    wire_csv_hash = det_sha256(f"cep_gus:wire_csv:{actor_u['uid']}:{cycle_salt}")
    sideload_popup = f"chrome-extension://{SIDELOAD_EXT_ID}/popup.html"
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=21, seconds=40.120),
            actor_u,
            actor_ws,
            business_units,
            triggered_rules="[CEP-DLP-BANK-02] Block Regulated Wire Settlement CSV Upload to Unsanctioned AI",
            result="EVENT_RESULT_DETECTED",
            trigger_type="FILE_UPLOAD",
            transfer_method="FILE_PICKER",
            tab_url=sideload_popup,
            dest_url="https://chatgpt.com/backend-api/files",
            referrer_url="https://treasury.bank.cymbalgroup.com/wires/approvals",
            content_name=wire_csv_path,
            content_size=48290,
            content_type="text/csv",
            content_hash=wire_csv_hash,
            ext_id=SIDELOAD_EXT_ID,
            ext_name=SIDELOAD_EXT_NAME,
            ext_ver=SIDELOAD_EXT_VER,
            ext_source="EXTERNAL",
            remote_ip="198.51.100.43",
        )
    )
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=21, seconds=40.880),
            actor_u,
            actor_ws,
            business_units,
            triggered_rules="[CEP-DLP-BANK-02] Block Regulated Wire Settlement CSV Upload to Unsanctioned AI",
            result="EVENT_RESULT_BLOCKED",
            trigger_type="FILE_UPLOAD",
            transfer_method="FILE_PICKER",
            tab_url=sideload_popup,
            dest_url="https://chatgpt.com/backend-api/files",
            referrer_url="https://treasury.bank.cymbalgroup.com/wires/approvals",
            content_name=wire_csv_path,
            content_size=48290,
            content_type="text/csv",
            content_hash=wire_csv_hash,
            ext_id=SIDELOAD_EXT_ID,
            ext_name=SIDELOAD_EXT_NAME,
            ext_ver=SIDELOAD_EXT_VER,
            ext_source="EXTERNAL",
            remote_ip="198.51.100.43",
        )
    )

    # Companion Cross-BU M&A Insider Sub-Act (hq_ma_audit_insider_scope: HQ Legal reviewing Cymbal Bank deal room, 4 events)
    ma_dataroom_url = "https://dataroom.bank.cymbalgroup.com/ma/q4-wealth-divestiture"
    ma_pdf_path = f"C:\\Users\\{insider_u['uid']}\\Downloads\\Cymbal_Bank_Q4_Wealth_Divestiture_TermSheet_{cycle_salt}.pdf"
    ma_pdf_hash = det_sha256(f"cep_gus:ma_pdf:{insider_u['uid']}:{cycle_salt}")

    events.append(
        make_ext_telemetry_event(
            t0 + timedelta(minutes=24, seconds=15.310),
            insider_u,
            insider_ws,
            business_units,
            TRANSLATOR_EXT_ID,
            TRANSLATOR_EXT_NAME,
            TRANSLATOR_EXT_VER,
            "INTERNAL",
            "REMOTE_HOST_CONTACTED_INFO",
            "api.openai.com",
            "198.51.100.42",
            count=2,
        )
    )
    events.append(
        make_ext_telemetry_event(
            t0 + timedelta(minutes=24, seconds=52.740),
            insider_u,
            insider_ws,
            business_units,
            TRANSLATOR_EXT_ID,
            TRANSLATOR_EXT_NAME,
            TRANSLATOR_EXT_VER,
            "INTERNAL",
            "REMOTE_HOST_CONTACTED_INFO",
            "chatgpt.com",
            "198.51.100.43",
            count=1,
        )
    )
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=26, seconds=5.420),
            insider_u,
            insider_ws,
            business_units,
            triggered_rules="[CEP-DLP-MA-01] Audit M&A Deal Room Clipboard Paste to External Extension",
            result="EVENT_RESULT_ALLOWED",
            trigger_type="WEB_CONTENT_UPLOAD",
            transfer_method="UNKNOWN",
            tab_url=popup_url,
            dest_url=popup_url,
            referrer_url=ma_dataroom_url,
            content_name="Text data",
            content_size=918,
            content_type="text/plain",
            content_hash="",
            ext_id=TRANSLATOR_EXT_ID,
            ext_name=TRANSLATOR_EXT_NAME,
            ext_ver=TRANSLATOR_EXT_VER,
            ext_source="CHROME_WEBSTORE",
        )
    )
    events.append(
        make_sensitive_data_event(
            t0 + timedelta(minutes=27, seconds=18.905),
            insider_u,
            insider_ws,
            business_units,
            triggered_rules="[CEP-DLP-MA-02] Block Confidential M&A Term Sheet Upload to Unsanctioned AI",
            result="EVENT_RESULT_BLOCKED",
            trigger_type="FILE_UPLOAD",
            transfer_method="FILE_PICKER",
            tab_url=popup_url,
            dest_url="https://chatgpt.com/backend-api/files",
            referrer_url=ma_dataroom_url,
            content_name=ma_pdf_path,
            content_size=312480,
            content_type="application/pdf",
            content_hash=ma_pdf_hash,
            ext_id=TRANSLATOR_EXT_ID,
            ext_name=TRANSLATOR_EXT_NAME,
            ext_ver=TRANSLATOR_EXT_VER,
            ext_source="CHROME_WEBSTORE",
            remote_ip="198.51.100.43",
        )
    )

    events.sort(key=lambda e: e["time"])
    assert len(events) == 36, f"Expected 36 events, got {len(events)}"
    return events


RULE_SIDELOADED = """rule demoverse_Chrome_Browser_Alert_SideLoaded_Extensions {
  // Detects Chrome extensions sideloaded from local disk outside the Chrome Web Store.

  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Detects unpacked or external Chrome extensions installed outside the Chrome Web Store, aligned with current CHROME_MANAGEMENT principal.user.user_display_name mappings."
    severity = "High"

  events:
    $event.metadata.log_type = "CHROME_MANAGEMENT"
    $event.metadata.product_event_type = "browserExtensionInstallEvent"
    $event.principal.hostname = $hostname
    $event.principal.user.email_addresses = $user
    $event.target.resource.attribute.labels["extension_source"] = "EXTERNAL"
    $event.target.resource.attribute.labels["extension_action"] = "INSTALL"
    $event.principal.user.user_display_name = $local_user

  match:
    $user over 5m

  outcome:
    $risk_score = 75
    $Host = array_distinct($hostname)
    $HostIP = array_distinct($event.principal.ip)
    $Userid = array_distinct($user)
    $LocalUserID = array_distinct($local_user)
    $ExtensionID = array_distinct($event.target.resource.product_object_id)
    $ExtensionName = array_distinct($event.target.resource.name)

  condition:
    $event
}
"""

RULE_PASTE_CONTENT = """rule demoverse_Chrome_Browser_DLP_Alert_Paste_Content {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Reports clipboard pastes of sensitive Cymbal Bank or M&A text data into unauthorized sites or browser extensions."
    severity = "High"

  events:
    $security.metadata.product_name = "Chrome Management"
    $security.metadata.product_event_type = "sensitiveDataEvent"
    $security.security_result.about.labels.value = "WEB_CONTENT_UPLOAD"
    $security.security_result.rule_name != ""
    $security.principal.user.email_addresses = $userid
    $security.security_result.about.labels.value = $direction
    $security.target.url = $url
    $security.target.file.full_path = "Text data"

  match:
    $userid over 5m

  outcome:
    $tlp = array_distinct("amber")
    $target_url = array_distinct($url)
    $Local_file = array_distinct($security.target.file.full_path)
    $Action = array_distinct($direction)
    $host = array_distinct($security.principal.hostname)
    $host_ip = array_distinct($security.principal.ip)
    $machine_local_user = array_distinct($security.principal.user.user_display_name)
    $risk_score = max(65)

  condition:
    $security
}
"""

RULE_FILE_TRANSFER = """rule demoverse_Chrome_Browser_DLP_File_Transfer_Alert {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Reports blocked Chrome Enterprise Premium DLP file uploads or downloads involving regulated Cymbal Bank wire records or M&A deal documents."
    severity = "High"

  events:
    $security.metadata.product_name = "Chrome Management"
    $security.metadata.product_event_type = "sensitiveDataEvent"
    $security.security_result.action_details = "EVENT_RESULT_BLOCKED"
    $security.security_result.rule_name != ""
    $security.principal.user.email_addresses = $userid
    $security.security_result.about.labels.value = $direction
    $security.target.url = $url
    $security.target.file.full_path = $local_file

  match:
    $userid over 5m

  outcome:
    $target_url = array_distinct($url)
    $file_hash = array_distinct($security.target.file.sha256)
    $Local_file = array_distinct($local_file)
    $Action = array_distinct($direction)
    $host = array_distinct($security.principal.hostname)
    $host_ip = array_distinct($security.principal.ip)
    $machine_local_user = array_distinct($security.principal.user.user_display_name)
    $risk_score = max(
      if($security.security_result.about.labels.value = "", 10) +
      if($security.security_result.about.labels.value = "FILE_DOWNLOAD", 25) +
      if($security.security_result.about.labels.value = "FILE_UPLOAD", 50)
    )

  condition:
    $security
}
"""

RULE_SHADOW_AI_EXFIL = """rule demoverse_Chrome_Shadow_AI_Extension_Exfil {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Correlates unapproved Chrome extension network egress (outside CTRL_EXT_01 in cymbal_sanctioned_controls) with Chrome Enterprise Premium DLP clipboard paste or file upload events by the same user."
    severity = "High"
    mitre_attack_tactic = "Exfiltration"
    mitre_attack_technique = "T1567.002"

  events:
    $tel.metadata.log_type = "CHROME_MANAGEMENT"
    $tel.metadata.product_event_type = "extensionTelemetryEvent"
    $tel.target.resource.name = "REMOTE_HOST_CONTACTED_INFO"
    $tel.principal.user.email_addresses = $user_email
    $tel.target.resource_ancestors.product_object_id = $ext_id
    not $ext_id in %cymbal_sanctioned_controls.sanctioned_artifact

    $dlp.metadata.log_type = "CHROME_MANAGEMENT"
    $dlp.metadata.product_event_type = "sensitiveDataEvent"
    $dlp.principal.user.email_addresses = $user_email
    (
      $dlp.security_result.about.labels.value = "WEB_CONTENT_UPLOAD" or
      $dlp.security_result.about.labels.value = "FILE_UPLOAD"
    )
    $tel.metadata.event_timestamp.seconds <= $dlp.metadata.event_timestamp.seconds

  match:
    $user_email over 15m

  outcome:
    $risk_score = max(if($dlp.security_result.action_details = "EVENT_RESULT_BLOCKED", 85, 75))
    $principal_hostname = array_distinct($dlp.principal.hostname)
    $principal_ip = array_distinct($dlp.principal.ip)
    $local_device_user = array_distinct($dlp.principal.user.user_display_name)
    $unsanctioned_extension_ids = array_distinct($ext_id)
    $unsanctioned_extension_names = array_distinct($tel.target.resource_ancestors.name)
    $contacted_ai_hosts = array_distinct($tel.target.hostname)
    $dlp_triggered_rules = array_distinct($dlp.security_result.rule_name)
    $sensitive_artifacts = array_distinct($dlp.target.file.full_path)

  condition:
    $tel and $dlp
}
"""


def compile_cycle(cycle: int, base_anchor: datetime, registry: dict, out_root: str) -> dict:
    t0 = base_anchor + timedelta(days=(cycle - 1) * 17)
    cycle_tag = f"cycle_{cycle:02d}"
    cycle_salt = det_sha256(f"cep_gus:salt:{cycle}")[:6].upper()

    out_dir = os.path.join(out_root, cycle_tag)
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    ent_dir = os.path.join(out_dir, "ENTITIES")
    evt_dir = os.path.join(out_dir, "EVENTS")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(evt_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    business_units = registry["business_units"]
    users_by_uid = registry["users"] if isinstance(registry["users"], dict) else {u["uid"]: u for u in registry["users"]}
    ws_by_host = registry["workstations"] if isinstance(registry["workstations"], dict) else {w["hostname"]: w for w in registry["workstations"]}

    bank_pool = registry["role_pools"]["bank_wealth_analysts"]
    actor_idx = (cycle - 1) % len(bank_pool)
    actor_u = users_by_uid[bank_pool[actor_idx]]
    actor_ws = ws_by_host[actor_u["primary_workstation"]]

    peer_pairs = []
    for offset in (1, 2, 3):
        p_u = users_by_uid[bank_pool[(actor_idx + offset) % len(bank_pool)]]
        p_ws = ws_by_host[p_u["primary_workstation"]]
        peer_pairs.append((p_u, p_ws))

    hq_legal_pool = [
        uid for uid in registry["role_pools"]["hq_hr_legal"]
        if "cymbal-bank" in users_by_uid[uid].get("cross_bu_scope", "")
    ]
    insider_u = users_by_uid[hq_legal_pool[(cycle - 1) % len(hq_legal_pool)]]
    insider_ws = ws_by_host[insider_u["primary_workstation"]]

    # Collect active users + their managers so every manager relation resolves inside ENTITIES/
    active_ws_pairs = [(actor_ws, actor_u)] + [(p_ws, p_u) for p_u, p_ws in peer_pairs] + [(insider_ws, insider_u)]
    core_users = [actor_u] + [p[0] for p in peer_pairs] + [insider_u]
    all_bundle_users = list(core_users)
    seen_u = {u["uid"] for u in all_bundle_users}
    for u in list(core_users):
        mgr_uid = u.get("manager")
        if mgr_uid and mgr_uid in users_by_uid and mgr_uid not in seen_u:
            all_bundle_users.append(users_by_uid[mgr_uid])
            seen_u.add(mgr_uid)

    entity_ts_iso = fmt_iso_z(t0 - timedelta(minutes=5))

    # Write ENTITIES/WORKSPACE_USERS.log
    ws_user_lines = [
        build_workspace_user_record(u, users_by_uid, business_units, entity_ts_iso)
        for u in all_bundle_users
    ]
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        for rec in ws_user_lines:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write ENTITIES/WINDOWS_AD.log (both user and computer AD objects)
    ad_lines = [
        build_windows_ad_user_record(u, users_by_uid, business_units)
        for u in all_bundle_users
    ] + [
        build_windows_ad_computer_record(ws, owner_u, business_units)
        for ws, owner_u in active_ws_pairs
    ]
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        for rec in ad_lines:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(all_bundle_users, active_ws_pairs, business_units, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for rec in udm_records:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write EVENTS/CHROME_MANAGEMENT.log
    cep_events = build_cep_events(
        t0,
        actor_u,
        actor_ws,
        peer_pairs,
        insider_u,
        insider_ws,
        business_units,
        cycle_salt,
    )
    with open(os.path.join(evt_dir, "CHROME_MANAGEMENT.log"), "w", encoding="utf-8") as f:
        for evt in cep_events:
            f.write(json.dumps(evt, separators=(",", ":")) + "\n")

    # Write rules
    rule_files = {
        "demoverse_Chrome_Browser_Alert_SideLoaded_Extensions.yaral": RULE_SIDELOADED,
        "demoverse_Chrome_Browser_DLP_Alert_Paste_Content.yaral": RULE_PASTE_CONTENT,
        "demoverse_Chrome_Browser_DLP_File_Transfer_Alert.yaral": RULE_FILE_TRANSFER,
        "demoverse_Chrome_Shadow_AI_Extension_Exfil.yaral": RULE_SHADOW_AI_EXFIL,
    }
    for rname, rbody in rule_files.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    manifest = {
        "use_case": "CEP_GUS",
        "cycle": cycle,
        "cycle_tag": cycle_tag,
        "cycle_salt": cycle_salt,
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "cross_bu_trust_bridge": "hq_ma_audit_insider_scope",
        "window_start_utc": fmt_iso_z(t0),
        "window_end_utc": fmt_iso_z(t0 + timedelta(minutes=30)),
        "primary_actor": {
            "uid": actor_u["uid"],
            "email": actor_u["email"],
            "device_user": f"CYMBANK\\{actor_u['uid']}",
            "workstation": actor_ws["hostname"],
            "ip": actor_ws["ip"],
            "wire_csv": f"High_Net_Worth_Wire_Approvals_{cycle_salt}.csv",
        },
        "cross_bu_insider_actor": {
            "uid": insider_u["uid"],
            "email": insider_u["email"],
            "device_user": f"CYMBAL\\{insider_u['uid']}",
            "workstation": insider_ws["hostname"],
            "ip": insider_ws["ip"],
            "ma_pdf": f"Cymbal_Bank_Q4_Wealth_Divestiture_TermSheet_{cycle_salt}.pdf",
        },
        "counts": {
            "chrome_management_events": len(cep_events),
            "workspace_user_entities": len(ws_user_lines),
            "windows_ad_entities": len(ad_lines),
            "udm_context_entities": len(udm_records),
            "rules": len(rule_files),
        },
    }
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cycles", type=int, default=2)
    args = parser.parse_args()

    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        registry = json.load(f)

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "CEP_GUS")
    base_anchor = datetime(2026, 11, 3, 14, 30, 0, tzinfo=timezone.utc)

    for c in range(1, args.cycles + 1):
        m = compile_cycle(c, base_anchor, registry, out_root)
        print(
            f"[CEP_GUS {m['cycle_tag']}] primary={m['primary_actor']['email']} ({m['primary_actor']['workstation']}) | "
            f"cross_bu={m['cross_bu_insider_actor']['email']} ({m['cross_bu_insider_actor']['workstation']}) | "
            f"events={m['counts']['chrome_management_events']} entities_udm={m['counts']['udm_context_entities']}"
        )


if __name__ == "__main__":
    main()
