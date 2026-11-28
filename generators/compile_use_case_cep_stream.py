#!/usr/bin/env python3
"""Compiles Tier 1 Use Case 4 (CEP_STREAM) across all 4 Cymbal Group business units.

Generates a chronological 24-hour rolling stream (1,440 events, 1 event per playhead minute)
under EVENTS/CHROME_MANAGEMENT.log plus per-namespace sub-bundles under namespaces/<bu>/,
complete ENTITIES/ (WORKSPACE_USERS.log, WINDOWS_AD.log, UDM_ENTITY_CONTEXT.jsonl),
and 7 repaired/new Chrome Enterprise Premium YARA-L rules.
"""

import argparse
import hashlib
import json
import os
import shutil
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."

WIN11_OS_VERSION = "10.0.26100.2161"
MACOS_VERSION = "15.6.1"
LINUX_OS_VERSION = "6.8.0-45-generic"
CHROME_VERSION = "142.0.7420.85"

UA_WINDOWS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)
UA_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)
UA_LINUX = (
    "Mozilla/5.0 (X11; Linux x86_64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

SANCTIONED_EXT_ID = "ghbmnnjooekpmoecnnnilnnbdlolhkhi"
SANCTIONED_EXT_NAME = "Google Docs Offline"
SANCTIONED_EXT_VER = "1.82.1"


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


def device_user_for_user(u: dict, business_units: dict) -> str:
    bu_cfg = business_units[u["business_unit"]]
    netbios = bu_cfg.get("netbios_domain")
    if netbios:
        return f"{netbios}\\{u['uid']}"
    return u["uid"]


def os_metadata_for_ws(ws: dict) -> tuple:
    os_str = ws.get("os", "Windows 11 Enterprise")
    if "macOS" in os_str:
        return ("Mac", MACOS_VERSION, UA_MAC, "MAC", f"macOS {MACOS_VERSION}")
    if "Ubuntu" in os_str or "Linux" in os_str:
        return ("Linux", LINUX_OS_VERSION, UA_LINUX, "LINUX", f"Ubuntu 24.04 LTS ({LINUX_OS_VERSION})")
    return (
        "Windows",
        WIN11_OS_VERSION,
        UA_WINDOWS,
        "WINDOWS",
        f"Windows 11 Enterprise {WIN11_OS_VERSION}",
    )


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
    ad_domain = bu_cfg.get("ad_domain")
    if not ad_domain or not u.get("ad_sid"):
        return None
    dc_dn = ad_dn_dc_parts(ad_domain)
    sid_val = u["ad_sid"]
    dom_sid = "-".join(sid_val.split("-")[:-1])
    mgr_uid = u.get("manager")
    if mgr_uid and mgr_uid in all_users and business_units[all_users[mgr_uid]["business_unit"]].get("ad_domain"):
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
    ad_domain = bu_cfg.get("ad_domain")
    if not ad_domain or not owner_u.get("ad_sid"):
        return None
    dc_dn = ad_dn_dc_parts(ad_domain)
    owner_sid = owner_u["ad_sid"]
    dom_sid = "-".join(owner_sid.split("-")[:-1])
    comp_rid = 2100 + int(hashlib.sha256(ws["hostname"].encode("utf-8")).hexdigest()[:4], 16) % 7000
    comp_sid = f"{dom_sid}-{comp_rid}"
    os_platform, os_ver, _, _, _ = os_metadata_for_ws(ws)
    os_label = ws.get("os", "Windows 11 Enterprise")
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
        "OperatingSystem": os_label,
        "OperatingSystemVersion": os_ver,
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
        ns_list = [owner_u["siem_namespace"]]
        cs_aid = cs_agent_id_for_ws(ws)
        dir_id = dir_device_id_for_ws(ws)
        _, _, _, udm_platform, udm_platform_ver = os_metadata_for_ws(ws)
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
                            "platform": udm_platform,
                            "platform_version": udm_platform_ver,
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
        ns_list = [u["siem_namespace"]]
        dev_user = device_user_for_user(u, business_units)
        emails = [u["email"]]
        if u.get("corporate_alias") and u["corporate_alias"] != u["email"]:
            emails.append(u["corporate_alias"])
        user_obj = {
            "userid": u["uid"],
            "user_display_name": dev_user,
            "first_name": u["given_name"],
            "last_name": u["surname_initial"],
            "email_addresses": emails,
            "title": u["title"],
            "department": [u["department"]],
            "product_object_id": det_workspace_numeric_id(u["uid"]),
            "attribute": {
                "labels": [
                    {"key": "business_unit", "value": u["business_unit"]},
                    {"key": "role_pool", "value": u["role_pool"]},
                    {"key": "office", "value": u["office"]},
                    {"key": "cross_bu_scope", "value": u.get("cross_bu_scope", "none")},
                ]
            },
        }
        if u.get("ad_sid"):
            user_obj["windows_sid"] = u["ad_sid"]
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "USER",
                    "vendor_name": "Google",
                    "product_name": "Google Workspace Directory",
                    "base_labels": {"namespaces": ns_list},
                },
                "entity": {"user": user_obj},
            }
        )
    return records


def base_chrome_fields(ts: datetime, u: dict, ws: dict, business_units: dict) -> dict:
    os_platform, os_ver, ua_str, _, _ = os_metadata_for_ws(ws)
    dev_user = device_user_for_user(u, business_units)
    cs_aid = cs_agent_id_for_ws(ws)
    dir_id = dir_device_id_for_ws(ws)
    epoch_str = f"{ts.timestamp():.3f}"
    return {
        "time": epoch_str,
        "device_name": ws["hostname"],
        "device_fqdn": ws["fqdn"],
        "device_user": dev_user,
        "profile_user": u["email"],
        "local_ips": [ws["ip"]],
        "device_id": ws["asset_uuid"],
        "directory_device_id": dir_id,
        "os_platform": os_platform,
        "os_version": os_ver,
        "browser_version": CHROME_VERSION,
        "user_agent": ua_str,
        "client_type": "CHROME_BROWSER",
        "agents": {
            "crowdstrike": {
                "agentId": cs_aid,
                "customerId": "cymbal-falcon-cid-01",
            }
        },
    }


def make_url_filtering_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    url: str,
    url_category: str,
    rule_name: str,
    result: str = "EVENT_RESULT_DETECTED",
) -> dict:
    evt = {"event": "urlFilteringInterstitialEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "triggered_rules": rule_name,
            "result": result,
            "url": url,
            "url_category": url_category,
            "event_detail": f"rule_id: policies/{det_sha256(rule_name)[:16]}",
        }
    )
    return evt


def make_login_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    url: str,
) -> dict:
    evt = {"event": "loginEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "url": url,
            "url_category": "INTERNET_AND_TECHNOLOGY__EMAIL_AND_MESSAGING",
            "trigger_user": u["email"],
            "is_federated": True,
            "federated_origin": "https://sso.cymbalgroup.com",
        }
    )
    return evt


def make_content_transfer_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    tab_url: str,
    url: str,
    content_name: str,
    content_size: int,
    content_type: str,
    content_hash: str,
    trigger_type: str = "FILE_DOWNLOAD",
) -> dict:
    evt = {"event": "contentTransferEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "tab_url": tab_url,
            "url": url,
            "url_category": "BUSINESS_AND_INDUSTRY",
            "content_name": content_name,
            "content_size": content_size,
            "content_type": content_type,
            "content_hash": content_hash,
            "trigger_type": trigger_type,
            "result": "EVENT_RESULT_ALLOWED",
        }
    )
    return evt


def make_sanctioned_ext_telemetry_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    portal_host: str,
) -> dict:
    evt = {"event": "extensionTelemetryEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt_iso = fmt_iso_z(ts)
    evt.update(
        {
            "extension_telemetry_report": {
                "creation_timestamp": evt_iso,
                "reports": [
                    {
                        "extension": {
                            "id": SANCTIONED_EXT_ID,
                            "version": SANCTIONED_EXT_VER,
                            "name": SANCTIONED_EXT_NAME,
                            "install_location": "INTERNAL",
                            "is_from_store": True,
                        },
                        "signals": [
                            {
                                "@type": "type.googleapis.com/enterprise_connectors.ExtensionTelemetryReport.RemoteHostContactedSignal",
                                "remote_hosts": [
                                    {
                                        "contact_count": 1,
                                        "url": portal_host,
                                        "connection_protocol": "HTTPS",
                                        "contacted_by": "EXTENSION",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        }
    )
    return evt


def make_bad_navigation_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    url: str,
    reason: str = "SOCIAL_ENGINEERING",
    result: str = "EVENT_RESULT_BYPASSED",
) -> dict:
    evt = {"event": "badNavigationEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "reason": reason,
            "result": result,
            "url": url,
            "url_category": "INTERNET_AND_TECHNOLOGY__WEB_APPS_AND_ONLINE_TOOLS",
        }
    )
    return evt


def make_dangerous_download_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    url: str,
    content_name: str,
    content_size: int,
    content_hash: str,
    reason: str = "MALWARE",
    result: str = "EVENT_RESULT_BYPASSED",
) -> dict:
    evt = {"event": "dangerousDownloadEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "reason": reason,
            "result": result,
            "tab_url": url,
            "url": url,
            "url_category": "INTERNET_AND_TECHNOLOGY__WEB_APPS_AND_ONLINE_TOOLS",
            "content_name": content_name,
            "content_size": content_size,
            "content_type": "application/x-msdownload",
            "content_hash": content_hash,
            "trigger_type": "FILE_DOWNLOAD",
        }
    )
    return evt


def make_sensitive_data_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    triggered_rules: str,
    result: str,
    tab_url: str,
    url: str,
    content_name: str,
    content_size: int,
    content_type: str,
    content_hash: str,
    trigger_type: str,
    transfer_method: str = "",
) -> dict:
    evt = {"event": "sensitiveDataEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "triggered_rules": triggered_rules,
            "result": result,
            "tab_url": tab_url,
            "url": url,
            "url_category": "INTERNET_AND_TECHNOLOGY__ARTIFICIAL_INTELLIGENCE",
            "content_name": content_name,
            "content_size": content_size,
            "content_type": content_type,
            "content_hash": content_hash,
            "trigger_type": trigger_type,
            "event_detail": f"rule_id: policies/{det_sha256(triggered_rules)[:16]}",
        }
    )
    if transfer_method:
        evt["transfer_method"] = transfer_method
    return evt


def make_data_access_control_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    triggered_rules: str,
    source_url: str,
    dest_url: str,
) -> dict:
    evt = {"event": "dataAccessControlEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "triggered_rules": triggered_rules,
            "result": "BLOCKED",
            "content_name": "Clipboard buffer",
            "content_size": 1024,
            "content_type": "text/plain",
            "trigger_type": "CLIPBOARD",
            "source": source_url,
            "destination": dest_url,
            "event_detail": f"rule_id: policies/{det_sha256(triggered_rules)[:16]}",
        }
    )
    return evt


def make_password_reuse_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
    url: str,
    reason: str = "PASSWORD_REUSED_UNAUTHORIZED_SITE",
    result: str = "EVENT_RESULT_WARNED",
) -> dict:
    evt = {"event": "passwordReuseEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "reason": reason,
            "result": result,
            "url": url,
            "url_category": "BUSINESS_AND_INDUSTRY",
            "trigger_user": u["email"],
            "is_phishing_url": False,
        }
    )
    return evt


def make_password_changed_event(
    ts: datetime,
    u: dict,
    ws: dict,
    business_units: dict,
) -> dict:
    evt = {"event": "passwordChangedEvent"}
    evt.update(base_chrome_fields(ts, u, ws, business_units))
    evt.update(
        {
            "trigger_user": u["email"],
            "url": "https://sso.cymbalgroup.com/settings/security/password",
        }
    )
    return evt


RULE_SAFE_BROWSING_BYPASS = """rule demoverse_Chrome_Browser_Safe_Browsing_User_Bypass {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Alerts when a user bypasses a Chrome Safe Browsing phishing or dangerous download warning."
    severity = "High"
    mitre_attack_tactic = "Initial Access"
    mitre_attack_technique = "T1566.002"

  events:
    $e.metadata.log_type = "CHROME_MANAGEMENT"
    (
      $e.metadata.product_event_type = "badNavigationEvent" or
      $e.metadata.product_event_type = "dangerousDownloadEvent" or
      $e.metadata.product_event_type = "contentTransferEvent" or
      $e.metadata.product_event_type = "unscannedFileEvent"
    )
    $e.security_result.action_details = "EVENT_RESULT_BYPASSED"
    $e.security_result.description = $srDesc
    $e.principal.user.email_addresses = $userid

  match:
    $userid over 5m

  outcome:
    $security_description = array_distinct($srDesc)
    $Instances = count_distinct($userid)
    $SuspiciousURL = array_distinct($e.target.url)
    $principal_hostname = array_distinct($e.principal.hostname)
    $principal_ip = array_distinct($e.principal.ip)
    $local_device_user = array_distinct($e.principal.user.user_display_name)
    $downloaded_files = array_distinct($e.target.file.full_path)
    $downloaded_sha256 = array_distinct($e.target.file.sha256)
    $risk_score = max(
      if($e.security_result.description = "", 10) +
      if($e.security_result.description = "THREAT_TYPE_UNSPECIFIED", 20) +
      if($e.security_result.description = "DANGEROUS", 35) +
      if($e.security_result.description = "UNWANTED_SOFTWARE", 40) +
      if($e.security_result.description = "SOCIAL_ENGINEERING", 45) +
      if($e.security_result.description = "MALWARE", 90)
    )

  condition:
    $e
}
"""

RULE_DLP_WARN_ALERT = """rule demoverse_Chrome_Browser_DLP_Warn_Alert {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Tracks sensitive file uploads where a user was warned by Chrome Enterprise Premium DLP and declined to proceed within 1 minute."
    severity = "Low"

  events:
    $dlp.metadata.product_name = "Chrome Management"
    $dlp.metadata.product_event_type = "sensitiveDataEvent"
    $dlp.security_result.action_details = "EVENT_RESULT_WARNED"
    $dlp.security_result.about.labels["trigger_type"] = "FILE_UPLOAD"
    $dlp.security_result.rule_name != ""
    $dlp.target.url != /dlptest\\.com/
    $dlp.target.file.size > 1
    $dlp.target.file.sha256 = $sha256
    $dlp.extracted.fields["profile_user"] = $userid

    $nonexist.metadata.product_name = "Chrome Management"
    $nonexist.metadata.product_event_type = "sensitiveDataEvent"
    $nonexist.security_result.action_details = "EVENT_RESULT_BYPASSED"
    $nonexist.security_result.about.labels["trigger_type"] = "FILE_UPLOAD"
    $nonexist.target.file.sha256 = $sha256
    $nonexist.extracted.fields["profile_user"] = $userid

    $content_size = $dlp.target.file.size
    $target_url = $dlp.target.url
    $method = $dlp.security_result.about.labels["trigger_type"]
    $local_file = $dlp.target.file.full_path

  match:
    $userid, $sha256 over 1m after $dlp

  outcome:
    $dlp_user = array_distinct($userid)
    $dlp_url = array_distinct($target_url)
    $Target_Domains = array_distinct($target_url)
    $dlp_local_user = array_distinct($dlp.principal.user.user_display_name)
    $principal_hostname = array_distinct($dlp.principal.hostname)
    $principal_ip = array_distinct($dlp.principal.ip)
    $dlp_method = array_distinct($method)
    $dlp_bytes = max($content_size)
    $dlp_sha256hash = array_distinct($dlp.target.file.sha256)
    $dlp_local_file = array_distinct($local_file)
    $risk_score = 0

  condition:
    $dlp and !$nonexist
}
"""

RULE_DLP_LOW_VOLUME_PASTES = """rule demoverse_Chrome_DLP_Audit_Low_Volume_Pastes {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Audits non-blocked sensitive data clipboard pastes in Chrome Enterprise Premium for downstream composite evasion detection."
    severity = "Low"

  events:
    $dlp.metadata.log_type = "CHROME_MANAGEMENT"
    $dlp.metadata.product_event_type = "sensitiveDataEvent"
    $dlp.additional.fields["transfer_method"] = "FILE_PASTE"
    (
      $dlp.security_result.rule_name = /CYMBAL-CEP-DLP-AUDIT-LOW-VOLUME-PASTE/ or
      $dlp.security_result.action_details != "EVENT_RESULT_BLOCKED"
    )
    $dlp.target.file.size > 1
    $dlp.target.file.size = $content_size
    $dlp.target.url != /^chrome-extension/
    $dlp.target.url != /dlptest\\.com/
    $dlp.target.url != "https://docs.cymbalgroup.com"
    $dlp.security_result.about.labels.value = $method
    $dlp.target.url = $target_url
    $dlp.extracted.fields["profile_user"] = $userid

  outcome:
    $dlp_user = array_distinct($userid)
    $dlp_url = array_distinct($target_url)
    $dlp_local_user = array_distinct($dlp.principal.user.user_display_name)
    $principal_hostname = array_distinct($dlp.principal.hostname)
    $principal_ip = array_distinct($dlp.principal.ip)
    $dlp_method = array_distinct($method)
    $dlp_bytes = max($content_size)
    $dlp_day_of_week = timestamp.get_day_of_week($dlp.metadata.event_timestamp.seconds)
    $risk_score = max(5)
    $Target_URLs = array_distinct($dlp.target.url)

  condition:
    $dlp
}
"""

RULE_DLP_COMPOSITE_PASTE_AFTER_DECLINE = """rule demoverse_Chrome_DLP_HC_Paste_Egress_Following_Upload_Decline {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Composite rule detecting users who decline a Chrome DLP file upload warning and subsequently copy-paste the sensitive file content into an external site."
    severity = "High"
    mitre_attack_tactic = "Exfiltration"
    mitre_attack_technique = "T1567"

  events:
    $d1.detection.detection.rule_name = "demoverse_Chrome_Browser_DLP_Warn_Alert"
    $file_bytes = $d1.detection.collection_elements.references.event.target.file.size
    $userid = $d1.detection.detection.outcomes["dlp_user"]
    $target_url = $d1.detection.detection.outcomes["dlp_url"]

    $d2.detection.detection.rule_name = "demoverse_Chrome_DLP_Audit_Low_Volume_Pastes"
    $paste_bytes = $d2.detection.collection_elements.references.event.target.file.size
    $userid = $d2.detection.detection.outcomes["dlp_user"]

    $d2.detection.detection_time.seconds > $d1.detection.detection_time.seconds

  match:
    $userid over 1h

  outcome:
    $risk_score = 80
    $initial_egress = max($file_bytes)
    $lower_bound = sum($file_bytes - ($file_bytes) * .01)
    $hc_target = max($paste_bytes)
    $dlp_user = array_distinct($userid)
    $dlp_url = array_distinct($target_url)

  condition:
    $d1 and $d2 and (($initial_egress >= $hc_target) and ($hc_target >= $lower_bound))
}
"""

RULE_DLP_WARN_IGNORED = """rule demoverse_Chrome_Browser_DLP_Warn_Ignored {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Reports sensitive file uploads where a user bypassed a Chrome Enterprise Premium DLP warning."
    severity = "Medium"

  events:
    $dlp.metadata.product_name = "Chrome Management"
    $dlp.metadata.product_event_type = "sensitiveDataEvent"
    $dlp.security_result.action_details = "EVENT_RESULT_BYPASSED"
    $dlp.security_result.about.labels["trigger_type"] = "FILE_UPLOAD"
    $dlp.security_result.rule_name != ""
    $dlp.target.url != /dlptest\\.com/
    $dlp.target.file.size > 1

    $content_size = $dlp.target.file.size
    $target_url = $dlp.target.url
    $userid = $dlp.extracted.fields["profile_user"]
    $method = $dlp.security_result.about.labels["trigger_type"]
    $local_file = $dlp.target.file.full_path

  match:
    $userid over 1m

  outcome:
    $dlp_user = array_distinct($userid)
    $dlp_url = array_distinct($target_url)
    $dlp_local_user = array_distinct($dlp.principal.user.user_display_name)
    $principal_hostname = array_distinct($dlp.principal.hostname)
    $principal_ip = array_distinct($dlp.principal.ip)
    $dlp_method = array_distinct($method)
    $dlp_bytes = max($content_size)
    $dlp_sha256hash = array_distinct($dlp.target.file.sha256)
    $dlp_local_file = array_distinct($local_file)
    $risk_score = 45

  condition:
    $dlp
}
"""

RULE_DLP_EGRESS_BLOCKS = """rule demoverse_Chrome_DLP_Egress_Activity_Blocks {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Alerts on blocked Chrome Enterprise Premium DLP file uploads and clipboard pastes."
    severity = "Medium"

  events:
    $dlp.metadata.log_type = "CHROME_MANAGEMENT"
    $dlp.metadata.product_event_type = "sensitiveDataEvent"
    $dlp.security_result.action_details = "EVENT_RESULT_BLOCKED"
    $dlp.security_result.about.labels.value = $method
    $dlp.target.file.size = $content_size
    $dlp.target.url = $target_url
    $dlp.target.url != /dlptest\\.com/
    $dlp.extracted.fields["profile_user"] = $userid

  outcome:
    $risk_score = max(
      if($dlp.principal.user.user_display_name = "", 15, 0) +
      if($method = "", 10) +
      if($method = "FILE_DOWNLOAD", 25) +
      if($method = "PAGE_PRINT", 30) +
      if($method = "FILE_UPLOAD", 35) +
      if($method = "WEB_CONTENT_UPLOAD", 40)
    )
    $dlp_user = array_distinct($userid)
    $dlp_url = array_distinct($target_url)
    $dlp_local_user = array_distinct($dlp.principal.user.user_display_name)
    $principal_hostname = array_distinct($dlp.principal.hostname)
    $principal_ip = array_distinct($dlp.principal.ip)
    $dlp_method = array_distinct($method)
    $dlp_bytes = max($content_size)
    $dlp_sha256hash = array_distinct($dlp.target.file.sha256)

  condition:
    $dlp
}
"""

RULE_PASSWORD_REUSE = """rule demoverse_Chrome_Password_Reuse_Alert {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Alerts when a Cymbal employee reuses their corporate SSO password on an unsanctioned external domain."
    severity = "High"
    mitre_attack_tactic = "Credential Access"
    mitre_attack_technique = "T1556"

  events:
    $reuse.metadata.log_type = "CHROME_MANAGEMENT"
    $reuse.metadata.product_event_type = "passwordReuseEvent"
    (
      $reuse.security_result.description = "PASSWORD_REUSED_UNAUTHORIZED_SITE" or
      $reuse.security_result.category = "POLICY_VIOLATION"
    )
    $reuse.principal.user.email_addresses = $user_email

  match:
    $user_email over 15m

  outcome:
    $risk_score = 70
    $reused_urls = array_distinct($reuse.target.url)
    $principal_hostname = array_distinct($reuse.principal.hostname)
    $principal_ip = array_distinct($reuse.principal.ip)
    $local_device_user = array_distinct($reuse.principal.user.user_display_name)
    $action_details = array_distinct($reuse.security_result.action_details)

  condition:
    $reuse
}
"""


def write_entities_bundle(
    ent_dir: str,
    bundle_users: list,
    ws_pairs: list,
    users_by_uid: dict,
    business_units: dict,
    entity_ts_iso: str,
) -> None:
    os.makedirs(ent_dir, exist_ok=True)
    ws_user_lines = [
        build_workspace_user_record(u, users_by_uid, business_units, entity_ts_iso)
        for u in bundle_users
    ]
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        for rec in ws_user_lines:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    ad_user_recs = [
        r
        for r in (build_windows_ad_user_record(u, users_by_uid, business_units) for u in bundle_users)
        if r is not None
    ]
    ad_comp_recs = [
        r
        for r in (
            build_windows_ad_computer_record(ws, owner_u, business_units)
            for ws, owner_u in ws_pairs
        )
        if r is not None
    ]
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        for rec in ad_user_recs + ad_comp_recs:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    udm_records = build_udm_entities(bundle_users, ws_pairs, business_units, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for rec in udm_records:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")


def compile_cycle(cycle: int, base_anchor: datetime, registry: dict, out_root: str) -> dict:
    t0 = base_anchor + timedelta(days=(cycle - 1) * 17)
    cycle_tag = f"cycle_{cycle:02d}"
    cycle_salt = det_sha256(f"cep_stream:salt:{cycle}")[:6].upper()

    out_dir = os.path.join(out_root, cycle_tag)
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    ent_dir = os.path.join(out_dir, "ENTITIES")
    evt_dir = os.path.join(out_dir, "EVENTS")
    rules_dir = os.path.join(out_dir, "rules")
    ns_root_dir = os.path.join(out_dir, "namespaces")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(evt_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)
    os.makedirs(ns_root_dir, exist_ok=True)

    business_units = registry["business_units"]
    users_by_uid = registry["users"]
    ws_by_host = registry["workstations"]
    role_pools = registry["role_pools"]

    # Select rotating rosters across all 4 BUs (4 active users per BU = 16 active endpoints)
    hq_pool = role_pools["hq_sales_global"]
    bank_pool = role_pools["bank_risk_ops"]
    fintech_pool = role_pools["fintech_product"]
    labs_clinical_pool = role_pools["labs_clinical_rd"]
    labs_ot_pool = role_pools["labs_ot_eng"]

    hq_roster = [
        users_by_uid[hq_pool[(cycle - 1 + i) % len(hq_pool)]]
        for i in range(4)
    ]
    bank_roster = [
        users_by_uid[bank_pool[(cycle - 1 + i) % len(bank_pool)]]
        for i in range(4)
    ]
    fintech_roster = [
        users_by_uid[fintech_pool[(cycle - 1 + i) % len(fintech_pool)]]
        for i in range(4)
    ]
    labs_roster = [
        users_by_uid[labs_clinical_pool[(cycle - 1) % len(labs_clinical_pool)]],
        users_by_uid[labs_clinical_pool[(cycle) % len(labs_clinical_pool)]],
        users_by_uid[labs_ot_pool[(cycle - 1 + 1) % len(labs_ot_pool)]],
        users_by_uid[labs_ot_pool[(cycle - 1 + 2) % len(labs_ot_pool)]],
    ]

    bu_rosters = {
        "cymbal-hq": hq_roster,
        "cymbal-bank": bank_roster,
        "cymbal-fintech": fintech_roster,
        "cymbal-labs": labs_roster,
    }

    # Named storyline actors for the 4 acts
    fintech_sb_actor = fintech_roster[0]
    fintech_sb_ws = ws_by_host[fintech_sb_actor["primary_workstation"]]

    bank_dlp_actor = bank_roster[0]
    bank_dlp_ws = ws_by_host[bank_dlp_actor["primary_workstation"]]

    bank_bypass_actor = bank_roster[1]
    bank_bypass_ws = ws_by_host[bank_bypass_actor["primary_workstation"]]

    labs_pw_actor = labs_roster[0]
    labs_pw_ws = ws_by_host[labs_pw_actor["primary_workstation"]]

    hq_clip_actor = hq_roster[0]
    hq_clip_ws = ws_by_host[hq_clip_actor["primary_workstation"]]

    # Per-cycle salted files and SHA-256 hashes
    malware_exe_name = f"/Users/{fintech_sb_actor['uid']}/Downloads/bad_app_file_on_scan_{cycle_salt}.exe"
    malware_exe_sha = det_sha256(f"cep_stream:malware_exe:{cycle}:{fintech_sb_actor['uid']}")

    tax_lots_pdf_name = (
        f"C:\\Users\\{bank_dlp_actor['uid']}\\Downloads\\Client_Portfolio_Tax_Lots_{cycle_salt}.pdf"
    )
    tax_lots_pdf_sha = det_sha256(f"cep_stream:tax_lots_pdf:{cycle}:{bank_dlp_actor['uid']}")
    tax_lots_pdf_size = 18400

    tax_lots_paste_sha = det_sha256(f"cep_stream:tax_lots_paste:{cycle}:{bank_dlp_actor['uid']}")
    # 18,280 bytes = 99.35% of 18,400 bytes (matches CRLF stripping math in composite rule!)
    tax_lots_paste_size = 18280

    blocked_paste_sha = det_sha256(f"cep_stream:blocked_paste:{cycle}:{bank_dlp_actor['uid']}")
    blocked_paste_size = 24600

    warn_ignored_xlsx_name = (
        f"C:\\Users\\{bank_bypass_actor['uid']}\\Downloads\\Credit_Risk_Watchlist_{cycle_salt}.xlsx"
    )
    warn_ignored_xlsx_sha = det_sha256(f"cep_stream:warn_ignored:{cycle}:{bank_bypass_actor['uid']}")
    warn_ignored_xlsx_size = 42800

    # Schedule special storyline events in the final 25 minutes of the 24-hour tape (minutes 1415..1437)
    # so when T_max (minute 1439) is anchored to now - 60s, all storyline attack events land within
    # the last 25 minutes (strictly after rule enablement watermarks) in live streaming mode.
    special_minutes = {}

    # Act 2 (Minutes 1415 & 1417): Safe Browsing phishing navigation + malware download user bypass in cymbal-fintech
    ts_m210 = t0 + timedelta(minutes=1415, seconds=14)
    special_minutes[1415] = (
        "cymbal-fintech",
        make_bad_navigation_event(
            ts_m210,
            fintech_sb_actor,
            fintech_sb_ws,
            business_units,
            url="https://testsafebrowsing.appspot.com/s/phishing.html",
            reason="SOCIAL_ENGINEERING",
            result="EVENT_RESULT_BYPASSED",
        ),
    )
    ts_m212 = t0 + timedelta(minutes=1417, seconds=29)
    special_minutes[1417] = (
        "cymbal-fintech",
        make_dangerous_download_event(
            ts_m212,
            fintech_sb_actor,
            fintech_sb_ws,
            business_units,
            url="https://testsafebrowsing.appspot.com/s/bad_app_file_on_scan.exe",
            content_name=malware_exe_name,
            content_size=59392,
            content_hash=malware_exe_sha,
            reason="MALWARE",
            result="EVENT_RESULT_BYPASSED",
        ),
    )

    # Act 3a (Minutes 1420, 1422, 1424): Warn-Decline on FILE_UPLOAD -> CRLF-stripped FILE_PASTE -> Blocked Paste in cymbal-bank
    ts_m540 = t0 + timedelta(minutes=1420, seconds=11)
    special_minutes[1420] = (
        "cymbal-bank",
        make_sensitive_data_event(
            ts_m540,
            bank_dlp_actor,
            bank_dlp_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-DLP-FIN-UPLOAD-WARN",
            result="EVENT_RESULT_WARNED",
            tab_url="https://chatgpt.com/",
            url="https://chatgpt.com/backend-api/files",
            content_name=tax_lots_pdf_name,
            content_size=tax_lots_pdf_size,
            content_type="application/pdf",
            content_hash=tax_lots_pdf_sha,
            trigger_type="FILE_UPLOAD",
        ),
    )
    ts_m544 = t0 + timedelta(minutes=1422, seconds=22)
    special_minutes[1422] = (
        "cymbal-bank",
        make_sensitive_data_event(
            ts_m544,
            bank_dlp_actor,
            bank_dlp_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-DLP-AUDIT-LOW-VOLUME-PASTE",
            result="EVENT_RESULT_DETECTED",
            tab_url="https://chatgpt.com/",
            url="https://chatgpt.com/",
            content_name="Text data",
            content_size=tax_lots_paste_size,
            content_type="text/plain",
            content_hash=tax_lots_paste_sha,
            trigger_type="WEB_CONTENT_UPLOAD",
            transfer_method="FILE_PASTE",
        ),
    )
    ts_m547 = t0 + timedelta(minutes=1424, seconds=38)
    special_minutes[1424] = (
        "cymbal-bank",
        make_sensitive_data_event(
            ts_m547,
            bank_dlp_actor,
            bank_dlp_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-GENAI-PASTE-BLOCK",
            result="EVENT_RESULT_BLOCKED",
            tab_url="https://pastebin.com/",
            url="https://pastebin.com/post.php",
            content_name="Text data",
            content_size=blocked_paste_size,
            content_type="text/plain",
            content_hash=blocked_paste_sha,
            trigger_type="WEB_CONTENT_UPLOAD",
            transfer_method="FILE_PASTE",
        ),
    )

    # Act 3b (Minutes 1427 & 1428): Warn followed by User Bypass (Warn Ignored) by secondary bank risk officer
    ts_m620 = t0 + timedelta(minutes=1427, seconds=10)
    special_minutes[1427] = (
        "cymbal-bank",
        make_sensitive_data_event(
            ts_m620,
            bank_bypass_actor,
            bank_bypass_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-DLP-FIN-UPLOAD-WARN",
            result="EVENT_RESULT_WARNED",
            tab_url="https://gemini.google.com/app",
            url="https://gemini.google.com/upload",
            content_name=warn_ignored_xlsx_name,
            content_size=warn_ignored_xlsx_size,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            content_hash=warn_ignored_xlsx_sha,
            trigger_type="FILE_UPLOAD",
        ),
    )
    ts_m621 = t0 + timedelta(minutes=1428, seconds=35)
    special_minutes[1428] = (
        "cymbal-bank",
        make_sensitive_data_event(
            ts_m621,
            bank_bypass_actor,
            bank_bypass_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-DLP-FIN-UPLOAD-WARN",
            result="EVENT_RESULT_BYPASSED",
            tab_url="https://gemini.google.com/app",
            url="https://gemini.google.com/upload",
            content_name=warn_ignored_xlsx_name,
            content_size=warn_ignored_xlsx_size,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            content_hash=warn_ignored_xlsx_sha,
            trigger_type="FILE_UPLOAD",
        ),
    )

    # Act 3c (Minute 1431): Clipboard dataAccessControlEvent BLOCKED in cymbal-hq
    ts_m780 = t0 + timedelta(minutes=1431, seconds=18)
    special_minutes[1431] = (
        "cymbal-hq",
        make_data_access_control_event(
            ts_m780,
            hq_clip_actor,
            hq_clip_ws,
            business_units,
            triggered_rules="CYMBAL-CEP-CLIPBOARD-ISOLATION",
            source_url="https://crm.cymbalgroup.com/accounts/enterprise",
            dest_url="https://translate.external-tools.example.com/",
        ),
    )

    # Act 4 (Minutes 1434 & 1436): Corporate password reuse on external site + passwordChangedEvent in cymbal-labs
    ts_m960 = t0 + timedelta(minutes=1434, seconds=19)
    special_minutes[1434] = (
        "cymbal-labs",
        make_password_reuse_event(
            ts_m960,
            labs_pw_actor,
            labs_pw_ws,
            business_units,
            url=f"https://conference-portal.myownpersonaldomain.com/login?session={cycle_salt.lower()}",
            reason="PASSWORD_REUSED_UNAUTHORIZED_SITE",
            result="EVENT_RESULT_WARNED",
        ),
    )
    ts_m972 = t0 + timedelta(minutes=1436, seconds=41)
    special_minutes[1436] = (
        "cymbal-labs",
        make_password_changed_event(
            ts_m972,
            labs_pw_actor,
            labs_pw_ws,
            business_units,
        ),
    )

    # Build the 1,440-minute continuous stream across all 4 BUs
    bu_order = ["cymbal-hq", "cymbal-bank", "cymbal-fintech", "cymbal-labs"]
    bu_portals = {
        "cymbal-hq": (
            "https://workspace.cymbalgroup.com/drive/SharedWithMe",
            "https://crm.cymbalgroup.com/pipeline/q4",
            "https://docs.cymbalgroup.com/document/d/1hqBriefingDoc",
        ),
        "cymbal-bank": (
            "https://treasury.bank.cymbalgroup.com/risk/exposures",
            "https://portal.bank.cymbalgroup.com/settlements/daily",
            "https://docs.cymbalgroup.com/spreadsheets/d/1bankRiskMatrix",
        ),
        "cymbal-fintech": (
            "https://console.cymbal.dev/services/disputes-agent",
            "https://git.cymbal.dev/fintech/payments-gateway",
            "https://docs.cymbalgroup.com/document/d/1fintechReleaseSpec",
        ),
        "cymbal-labs": (
            "https://eln.labs.cymbalgroup.com/assays/bioreactor-runs",
            "https://lims.labs.cymbalgroup.com/batches/active",
            "https://docs.cymbalgroup.com/spreadsheets/d/1labsBatchSchedule",
        ),
    }

    all_events = []
    events_by_bu = {bu: [] for bu in bu_order}

    for minute_idx in range(1440):
        if minute_idx in special_minutes:
            bu_key, evt = special_minutes[minute_idx]
            all_events.append(evt)
            events_by_bu[bu_key].append(evt)
            continue

        bu_key = bu_order[minute_idx % 4]
        roster = bu_rosters[bu_key]
        u = roster[(minute_idx // 4) % len(roster)]
        ws = ws_by_host[u["primary_workstation"]]
        sec_offset = (minute_idx * 7) % 50 + 3
        ts = t0 + timedelta(minutes=minute_idx, seconds=sec_offset)
        p1, p2, p3 = bu_portals[bu_key]

        slot = (minute_idx // 4) % 10
        if slot in (0, 2, 5, 7):
            evt = make_url_filtering_event(
                ts,
                u,
                ws,
                business_units,
                url=p1 if slot in (0, 5) else p2,
                url_category="BUSINESS_AND_INDUSTRY",
                rule_name="CYMBAL-CEP-CORP-PORTAL-AUDIT",
                result="EVENT_RESULT_ALLOWED",
            )
        elif slot in (1, 6):
            evt = make_sanctioned_ext_telemetry_event(
                ts,
                u,
                ws,
                business_units,
                portal_host=p3,
            )
        elif slot == 3:
            evt = make_login_event(
                ts,
                u,
                ws,
                business_units,
                url="https://sso.cymbalgroup.com/saml2/idp/sso",
            )
        elif slot in (4, 8):
            rpt_sha = det_sha256(f"cep_stream:baseline_dl:{cycle}:{bu_key}:{minute_idx}")
            os_plat, _, _, _, _ = os_metadata_for_ws(ws)
            dl_path = (
                f"C:\\Users\\{u['uid']}\\Downloads\\Daily_Summary_{minute_idx:04d}.pdf"
                if os_plat == "Windows"
                else f"/Users/{u['uid']}/Downloads/Daily_Summary_{minute_idx:04d}.pdf"
            )
            evt = make_content_transfer_event(
                ts,
                u,
                ws,
                business_units,
                tab_url=p1,
                url=f"{p1}/export?id={minute_idx:04d}",
                content_name=dl_path,
                content_size=12400 + (minute_idx % 30) * 120,
                content_type="application/pdf",
                content_hash=rpt_sha,
                trigger_type="FILE_DOWNLOAD",
            )
        else:
            # Slot 9: Sanctioned corporate Gemini or category interstitial warn
            if (minute_idx // 40) % 4 == 0:
                evt = make_url_filtering_event(
                    ts,
                    u,
                    ws,
                    business_units,
                    url="https://sportsbook.gambling.com/lines",
                    url_category="GAMBLING",
                    rule_name="CYMBAL-CEP-URL-CATEGORY-FILTER",
                    result="EVENT_RESULT_BLOCKED",
                )
            else:
                evt = make_url_filtering_event(
                    ts,
                    u,
                    ws,
                    business_units,
                    url="https://gemini.google.com/app",
                    url_category="INTERNET_AND_TECHNOLOGY__ARTIFICIAL_INTELLIGENCE",
                    rule_name="CYMBAL-CEP-SANCTIONED-GENAI-AUDIT",
                    result="EVENT_RESULT_ALLOWED",
                )

        all_events.append(evt)
        events_by_bu[bu_key].append(evt)

    # Collect active users and workstations per BU and globally, including manager targets
    entity_ts_iso = fmt_iso_z(t0 - timedelta(minutes=5))
    all_ws_pairs = []
    all_bundle_users = []
    seen_global_uids = set()

    for bu_key in bu_order:
        bu_users = list(bu_rosters[bu_key])
        bu_ws_pairs = [(ws_by_host[u["primary_workstation"]], u) for u in bu_users]
        all_ws_pairs.extend(bu_ws_pairs)

        bu_full_users = list(bu_users)
        seen_bu_uids = {u["uid"] for u in bu_full_users}
        for u in list(bu_users):
            mgr_uid = u.get("manager")
            if mgr_uid and mgr_uid in users_by_uid and mgr_uid not in seen_bu_uids:
                bu_full_users.append(users_by_uid[mgr_uid])
                seen_bu_uids.add(mgr_uid)

        for u in bu_full_users:
            if u["uid"] not in seen_global_uids:
                all_bundle_users.append(u)
                seen_global_uids.add(u["uid"])

        # Write per-BU sub-bundle under namespaces/<bu>/
        bu_dir = os.path.join(ns_root_dir, bu_key)
        bu_ent_dir = os.path.join(bu_dir, "ENTITIES")
        bu_evt_dir = os.path.join(bu_dir, "EVENTS")
        os.makedirs(bu_ent_dir, exist_ok=True)
        os.makedirs(bu_evt_dir, exist_ok=True)

        write_entities_bundle(
            bu_ent_dir,
            bu_full_users,
            bu_ws_pairs,
            users_by_uid,
            business_units,
            entity_ts_iso,
        )
        with open(os.path.join(bu_evt_dir, "CHROME_MANAGEMENT.log"), "w", encoding="utf-8") as f:
            for evt in events_by_bu[bu_key]:
                f.write(json.dumps(evt, separators=(",", ":")) + "\n")

    # Write top-level rollup ENTITIES/ and EVENTS/CHROME_MANAGEMENT.log
    write_entities_bundle(
        ent_dir,
        all_bundle_users,
        all_ws_pairs,
        users_by_uid,
        business_units,
        entity_ts_iso,
    )
    with open(os.path.join(evt_dir, "CHROME_MANAGEMENT.log"), "w", encoding="utf-8") as f:
        for evt in all_events:
            f.write(json.dumps(evt, separators=(",", ":")) + "\n")

    # Write rules
    rule_files = {
        "demoverse_Chrome_Browser_Safe_Browsing_User_Bypass.yaral": RULE_SAFE_BROWSING_BYPASS,
        "demoverse_Chrome_Browser_DLP_Warn_Alert.yaral": RULE_DLP_WARN_ALERT,
        "demoverse_Chrome_DLP_Audit_Low_Volume_Pastes.yaral": RULE_DLP_LOW_VOLUME_PASTES,
        "demoverse_Chrome_DLP_HC_Paste_Egress_Following_Upload_Decline.yaral": RULE_DLP_COMPOSITE_PASTE_AFTER_DECLINE,
        "demoverse_Chrome_Browser_DLP_Warn_Ignored.yaral": RULE_DLP_WARN_IGNORED,
        "demoverse_Chrome_DLP_Egress_Activity_Blocks.yaral": RULE_DLP_EGRESS_BLOCKS,
        "demoverse_Chrome_Password_Reuse_Alert.yaral": RULE_PASSWORD_REUSE,
    }
    for rname, rbody in rule_files.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    manifest = {
        "use_case": "CEP_STREAM",
        "cycle": cycle,
        "cycle_tag": cycle_tag,
        "cycle_salt": cycle_salt,
        "siem_namespaces": bu_order,
        "window_start": fmt_iso_z(t0),
        "window_end": fmt_iso_z(t0 + timedelta(minutes=1439, seconds=59)),
        "total_events": len(all_events),
        "events_per_namespace": {bu: len(events_by_bu[bu]) for bu in bu_order},
        "storyline_actors": {
            "act2_safe_browsing_bypass": {
                "namespace": "cymbal-fintech",
                "uid": fintech_sb_actor["uid"],
                "email": fintech_sb_actor["email"],
                "device_user": device_user_for_user(fintech_sb_actor, business_units),
                "workstation": fintech_sb_ws["hostname"],
                "ip": fintech_sb_ws["ip"],
                "malware_exe": malware_exe_name,
                "malware_sha256": malware_exe_sha,
            },
            "act3_dlp_warn_decline_then_paste": {
                "namespace": "cymbal-bank",
                "uid": bank_dlp_actor["uid"],
                "email": bank_dlp_actor["email"],
                "device_user": device_user_for_user(bank_dlp_actor, business_units),
                "workstation": bank_dlp_ws["hostname"],
                "ip": bank_dlp_ws["ip"],
                "warned_pdf": tax_lots_pdf_name,
                "warned_pdf_sha256": tax_lots_pdf_sha,
                "warned_pdf_size": tax_lots_pdf_size,
                "paste_sha256": tax_lots_paste_sha,
                "paste_size": tax_lots_paste_size,
                "blocked_paste_sha256": blocked_paste_sha,
            },
            "act3b_dlp_warn_ignored": {
                "namespace": "cymbal-bank",
                "uid": bank_bypass_actor["uid"],
                "email": bank_bypass_actor["email"],
                "device_user": device_user_for_user(bank_bypass_actor, business_units),
                "workstation": bank_bypass_ws["hostname"],
                "ip": bank_bypass_ws["ip"],
                "bypassed_xlsx": warn_ignored_xlsx_name,
                "bypassed_xlsx_sha256": warn_ignored_xlsx_sha,
            },
            "act4_password_reuse": {
                "namespace": "cymbal-labs",
                "uid": labs_pw_actor["uid"],
                "email": labs_pw_actor["email"],
                "device_user": device_user_for_user(labs_pw_actor, business_units),
                "workstation": labs_pw_ws["hostname"],
                "ip": labs_pw_ws["ip"],
            },
        },
        "rules": list(rule_files.keys()),
    }
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cycles", type=int, default=2)
    args = parser.parse_args()

    reg_path = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
    with open(reg_path, "r", encoding="utf-8") as f:
        registry = json.load(f)

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "CEP_STREAM")
    base_anchor = datetime(2026, 11, 3, 0, 0, 0, tzinfo=timezone.utc)

    for c in range(1, args.cycles + 1):
        m = compile_cycle(c, base_anchor, registry, out_root)
        s = m["storyline_actors"]
        print(
            f"[CEP_STREAM] Compiled {m['cycle_tag']}: {m['total_events']} events across {m['events_per_namespace']} | "
            f"Act2={s['act2_safe_browsing_bypass']['email']} ({s['act2_safe_browsing_bypass']['workstation']}) | "
            f"Act3={s['act3_dlp_warn_decline_then_paste']['email']} ({s['act3_dlp_warn_decline_then_paste']['workstation']}) | "
            f"Act4={s['act4_password_reuse']['email']} ({s['act4_password_reuse']['workstation']})"
        )


if __name__ == "__main__":
    main()
