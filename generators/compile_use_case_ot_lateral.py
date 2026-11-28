#!/usr/bin/env python3
"""Compiles Tier 1 Use Case 5 (OT_LATERAL_MOVEMENT) against Cymbal Labs Purdue Level 3.5-to-1 entities."""

import argparse
import hashlib
import json
import os
import re
import shutil
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
LEGACY_NOZOMI_LOG = "./content/Demo/OT Lateral Movement/EVENTS/NOZOMI_GUARDIAN.log"

WIN11_OS_VERSION = "10.0.26100.2161"
WIN_SERVER_2022_VER = "10.0 (20348)"
WIN10_IOT_VER = "10.0 (19044)"

INFRA_UUIDS_AND_MACS = {
    "CYM-HQ-DC01": ("f0d3e160-5c7b-4432-a30e-40ec4525379f", "02:42:f0:d3:e1:60", "WINDOWS", "Windows Server 2022"),
    "CYM-IT-JUMP01": ("11f37d0a-552d-4b0f-abbc-6bdf1769255e", "02:42:11:f3:7d:0a", "WINDOWS", "Windows Server 2022"),
    "CYM-LAB-OTJUMP01": ("c7773ed9-a198-407a-afbd-f291cf4fed2d", "02:42:c7:77:3e:d9", "WINDOWS", "Windows Server 2022"),
    "CYM-LAB-NOZOMI01": ("0e9b61f9-6d3b-4aaf-aaf9-02f8a2112301", "02:42:0e:9b:61:f9", "LINUX", "Nozomi Guardian Appliance"),
    "CYM-LAB-HMI01": ("9cd40cd1-c0f0-4b0b-a478-04096d4fb613", "02:42:9c:d4:0c:d1", "WINDOWS", "Windows 10 IoT Enterprise LTSC"),
    "CYM-LAB-PLC01": ("cacb684e-7ba4-4964-aea1-b065f14a5f2a", "00:00:bc:3e:41:10", "LINUX", "Rockwell ControlLogix Firmware v35"),
}


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fmt_syslog_ts(dt: datetime) -> str:
    month_str = dt.strftime("%b")
    day_str = f"{dt.day:2d}"
    time_str = dt.strftime("%H:%M:%S")
    return f"{month_str} {day_str} {time_str}"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_sha256(seed_str: str) -> str:
    return hashlib.sha256(seed_str.encode("utf-8")).hexdigest()


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def ad_dn_dc_parts(ad_domain: str) -> str:
    return ",".join(f"DC={part}" for part in ad_domain.split("."))


def namespaces_for_user(u: dict) -> list:
    ns_list = [u["siem_namespace"]]
    xscope = u.get("cross_bu_scope", "none")
    if xscope and xscope != "none":
        for target_ns in xscope.split(","):
            t_ns = target_ns.strip()
            if t_ns == "cymbal-labs" and t_ns not in ns_list:
                ns_list.append(t_ns)
    return ns_list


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
        "isAdmin": u["role_pool"] == "hq_it_admins",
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


def build_windows_ad_computer_record(
    hostname: str,
    fqdn: str,
    ip: str,
    asset_uuid: str,
    bu_key: str,
    os_name: str,
    os_ver: str,
    ou_name: str,
    business_units: dict,
) -> dict:
    bu_cfg = business_units[bu_key]
    ad_domain = bu_cfg["ad_domain"]
    dc_dn = ad_dn_dc_parts(ad_domain)
    dom_sid = "S-1-5-21-3104829101-1940281102-884120501"
    comp_rid = 3100 + int(hashlib.sha256(hostname.encode("utf-8")).hexdigest()[:4], 16) % 6000
    comp_sid = f"{dom_sid}-{comp_rid}"
    return {
        "ObjectClass": "computer",
        "ObjectGUID": asset_uuid,
        "DNSHostName": fqdn,
        "Name": hostname,
        "CN": hostname,
        "SamAccountName": f"{hostname}$",
        "UserPrincipalName": None,
        "Enabled": True,
        "IPv4Address": ip,
        "OperatingSystem": os_name,
        "OperatingSystemVersion": os_ver,
        "DistinguishedName": f"CN={hostname},OU={ou_name},OU=Computers,{dc_dn}",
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
    workstation_pairs: list,
    infra_list: list,
    business_units: dict,
    ts_iso: str,
) -> list:
    records = []

    for ws, owner_u in workstation_pairs:
        ns_list = namespaces_for_user(owner_u)
        cs_aid = ws["asset_uuid"].replace("-", "")
        dir_id = det_uuid(f"dir_dev:{ws['hostname']}")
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
                                {"key": "purdue_level", "value": "4"},
                            ]
                        },
                    },
                    "domain": {"name": ws["fqdn"]},
                },
            }
        )

    for inf in infra_list:
        hn = inf["hostname"]
        uuid_val, mac_val, udm_plat, udm_ver = INFRA_UUIDS_AND_MACS[hn]
        ns_list = [inf["siem_namespace"]]
        if inf["business_unit"] == "cymbal-hq":
            ns_list.append("cymbal-labs")
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "Cymbal CMDB",
                    "product_name": "Infrastructure Asset Registry",
                    "base_labels": {"namespaces": ns_list},
                },
                "entity": {
                    "asset": {
                        "hostname": hn,
                        "asset_id": f"Infra:{uuid_val}",
                        "product_object_id": uuid_val,
                        "ip": [inf["ip"]],
                        "mac": [mac_val],
                        "platform_software": {
                            "platform": udm_plat,
                            "platform_version": udm_ver,
                        },
                        "attribute": {
                            "labels": [
                                {"key": "business_unit", "value": inf["business_unit"]},
                                {"key": "role", "value": inf["role"]},
                                {"key": "criticality", "value": inf["criticality"]},
                                {"key": "purdue_level", "value": str(inf["purdue_level"])},
                                {"key": "auto_isolate_allowed", "value": str(inf["auto_isolate_allowed"])},
                            ]
                        },
                    },
                    "domain": {"name": inf["fqdn"]},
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
        ns_list = namespaces_for_user(u)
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
                        "first_name": u["given_name"],
                        "last_name": u["surname_initial"],
                        "email_addresses": emails,
                        "title": u["title"],
                        "department": [u["department"]],
                        "windows_sid": u["ad_sid"],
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
                },
            }
        )

    return records


def format_winevt_syslog(ts: datetime, host_fqdn: str, pid: int, payload: dict) -> str:
    hdr_ts = fmt_syslog_ts(ts)
    return f"<14>{hdr_ts} {host_fqdn} Microsoft-Windows-Security-Auditing[{pid}]: {json.dumps(payload, separators=(',', ':'))}"


def build_winevtlog_events(
    t0: datetime,
    ot_actor: dict,
    ot_ws: dict,
    hq_compromised_admin: dict,
    hq_compromised_ws: dict,
    hq_sanctioned_admin: dict,
    hq_sanctioned_ws: dict,
    infra_assets: dict,
    script_name: str,
) -> list:
    dc_fqdn = infra_assets["CYM-HQ-DC01"]["fqdn"]
    it_jump_host = infra_assets["CYM-IT-JUMP01"]["hostname"]
    it_jump_fqdn = infra_assets["CYM-IT-JUMP01"]["fqdn"]
    it_jump_ip = infra_assets["CYM-IT-JUMP01"]["ip"]
    ot_jump_fqdn = infra_assets["CYM-LAB-OTJUMP01"]["fqdn"]
    ot_jump_ip = infra_assets["CYM-LAB-OTJUMP01"]["ip"]
    hmi_ip = infra_assets["CYM-LAB-HMI01"]["ip"]
    plc_ip = infra_assets["CYM-LAB-PLC01"]["ip"]

    lines = []

    # 0. Baseline sanctioned Tier-0 admin RDP login from primary workstation onto CYM-IT-JUMP01 (10.100.99.10)
    ts0 = t0 - timedelta(seconds=4)
    ep0 = int(ts0.timestamp())
    lines.append(
        format_winevt_syslog(
            ts0,
            it_jump_fqdn,
            580,
            {
                "EventTime": ep0,
                "Hostname": it_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4624,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 12544,
                "OpcodeValue": 0,
                "RecordNumber": 190010,
                "ProcessID": 580,
                "ThreadID": 4010,
                "Channel": "Security",
                "Message": (
                    f"An account was successfully logged on.\r\n\r\n"
                    f"New Logon:\r\n\tSecurity ID:\t\t{hq_sanctioned_admin['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{hq_sanctioned_admin['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMBAL\r\n\tLogon ID:\t\t0x4A0FF0\r\n\r\n"
                    f"Network Information:\r\n\tWorkstation Name:\t{hq_sanctioned_ws['hostname']}\r\n"
                    f"\tSource Network Address:\t{hq_sanctioned_ws['ip']}\r\n\tSource Port:\t\t50088"
                ),
                "Category": "Logon",
                "Opcode": "Info",
                "SubjectUserSid": "S-1-0-0",
                "SubjectUserName": "-",
                "SubjectDomainName": "-",
                "SubjectLogonId": "0x0",
                "TargetUserSid": hq_sanctioned_admin["ad_sid"],
                "TargetUserName": hq_sanctioned_admin["uid"],
                "TargetDomainName": "CYMBAL",
                "TargetLogonId": "0x4a0ff0",
                "LogonType": "10",
                "LogonProcessName": "User32 ",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": hq_sanctioned_ws["hostname"],
                "IpAddress": hq_sanctioned_ws["ip"],
                "IpPort": "50088",
                "EventReceivedTime": ep0 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 1. Baseline sanctioned Tier-0 support RDP login from CYM-IT-JUMP01 (10.100.99.10) onto CYM-LAB-OTJUMP01
    ts1 = t0
    ep1 = int(ts1.timestamp())
    lines.append(
        format_winevt_syslog(
            ts1,
            ot_jump_fqdn,
            580,
            {
                "EventTime": ep1,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4624,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 12544,
                "OpcodeValue": 0,
                "RecordNumber": 410010,
                "ProcessID": 580,
                "ThreadID": 4100,
                "Channel": "Security",
                "Message": (
                    f"An account was successfully logged on.\r\n\r\n"
                    f"New Logon:\r\n\tSecurity ID:\t\t{hq_sanctioned_admin['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{hq_sanctioned_admin['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMBAL\r\n\tLogon ID:\t\t0x4A1001\r\n\r\n"
                    f"Network Information:\r\n\tWorkstation Name:\t{it_jump_host}\r\n"
                    f"\tSource Network Address:\t{it_jump_ip}\r\n\tSource Port:\t\t50112"
                ),
                "Category": "Logon",
                "Opcode": "Info",
                "SubjectUserSid": "S-1-0-0",
                "SubjectUserName": "-",
                "SubjectDomainName": "-",
                "SubjectLogonId": "0x0",
                "TargetUserSid": hq_sanctioned_admin["ad_sid"],
                "TargetUserName": hq_sanctioned_admin["uid"],
                "TargetDomainName": "CYMBAL",
                "TargetLogonId": "0x4a1001",
                "LogonType": "10",
                "LogonProcessName": "User32 ",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": it_jump_host,
                "IpAddress": it_jump_ip,
                "IpPort": "50112",
                "EventReceivedTime": ep1 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 2. Compromised OT Engineer NTLM credential validation on CYM-HQ-DC01
    ts2 = t0 + timedelta(seconds=5)
    ep2 = int(ts2.timestamp())
    lines.append(
        format_winevt_syslog(
            ts2,
            dc_fqdn,
            624,
            {
                "EventTime": ep2,
                "Hostname": dc_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4776,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 0,
                "Task": 14336,
                "OpcodeValue": 0,
                "RecordNumber": 8841021,
                "ProcessID": 624,
                "ThreadID": 5120,
                "Channel": "Security",
                "Message": (
                    f"The computer attempted to validate the credentials for an account.\r\n\r\n"
                    f"Authentication Package:\tMICROSOFT_AUTHENTICATION_PACKAGE_V1_0\r\n"
                    f"Logon Account:\t{ot_actor['uid']}\r\n"
                    f"Source Workstation:\t{ot_ws['hostname']}\r\nError Code:\t0x0"
                ),
                "Category": "Credential Validation",
                "Opcode": "Info",
                "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
                "TargetUserName": ot_actor["uid"],
                "Workstation": ot_ws["hostname"],
                "Status": "0x0",
                "EventReceivedTime": ep2 + 1,
                "SourceModuleName": "windows_security_eventlog",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 3. Network logon (Type 3) onto OT engineer's workstation from external RFC 5737 IP 198.51.100.44
    ts3 = t0 + timedelta(seconds=8)
    ep3 = int(ts3.timestamp())
    lines.append(
        format_winevt_syslog(
            ts3,
            ot_ws["fqdn"],
            580,
            {
                "EventTime": ep3,
                "Hostname": ot_ws["fqdn"],
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4624,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 12544,
                "OpcodeValue": 0,
                "RecordNumber": 8841025,
                "ProcessID": 580,
                "ThreadID": 3412,
                "Channel": "Security",
                "Message": (
                    f"An account was successfully logged on.\r\n\r\n"
                    f"New Logon:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1B82C1\r\n\r\n"
                    f"Network Information:\r\n\tWorkstation Name:\t{ot_ws['hostname']}\r\n"
                    f"\tSource Network Address:\t198.51.100.44\r\n\tSource Port:\t\t51234"
                ),
                "Category": "Logon",
                "Opcode": "Info",
                "SubjectUserSid": "S-1-0-0",
                "SubjectUserName": "-",
                "SubjectDomainName": "-",
                "SubjectLogonId": "0x0",
                "TargetUserSid": ot_actor["ad_sid"],
                "TargetUserName": ot_actor["uid"],
                "TargetDomainName": "CYMLABS",
                "TargetLogonId": "0x5a1b82c1",
                "LogonType": "3",
                "LogonProcessName": "NtLmSsp ",
                "AuthenticationPackageName": "NTLM",
                "WorkstationName": ot_ws["hostname"],
                "IpAddress": "198.51.100.44",
                "IpPort": "51234",
                "EventReceivedTime": ep3 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 4. RDP lateral movement (Logon Type 10) from CYM-LAB-OTWS-00x (10.130.10.1x) onto CYM-LAB-OTJUMP01 (10.240.10.20)
    ts4 = t0 + timedelta(seconds=12)
    ep4 = int(ts4.timestamp())
    lines.append(
        format_winevt_syslog(
            ts4,
            ot_jump_fqdn,
            580,
            {
                "EventTime": ep4,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4624,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 12544,
                "OpcodeValue": 0,
                "RecordNumber": 312045,
                "ProcessID": 580,
                "ThreadID": 4120,
                "Channel": "Security",
                "Message": (
                    f"An account was successfully logged on.\r\n\r\n"
                    f"New Logon:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1BF902\r\n\r\n"
                    f"Network Information:\r\n\tWorkstation Name:\t{ot_ws['hostname']}\r\n"
                    f"\tSource Network Address:\t{ot_ws['ip']}\r\n\tSource Port:\t\t49152"
                ),
                "Category": "Logon",
                "Opcode": "Info",
                "SubjectUserSid": "S-1-0-0",
                "SubjectUserName": "-",
                "SubjectDomainName": "-",
                "SubjectLogonId": "0x0",
                "TargetUserSid": ot_actor["ad_sid"],
                "TargetUserName": ot_actor["uid"],
                "TargetDomainName": "CYMLABS",
                "TargetLogonId": "0x5a1bf902",
                "LogonType": "10",
                "LogonProcessName": "User32 ",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": ot_ws["hostname"],
                "IpAddress": ot_ws["ip"],
                "IpPort": "49152",
                "EventReceivedTime": ep4 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 5. EventID 4672 Special privileges assigned on CYM-LAB-OTJUMP01
    lines.append(
        format_winevt_syslog(
            ts4,
            ot_jump_fqdn,
            580,
            {
                "EventTime": ep4,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4672,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 0,
                "Task": 12548,
                "OpcodeValue": 0,
                "RecordNumber": 312046,
                "ProcessID": 580,
                "ThreadID": 4120,
                "Channel": "Security",
                "Message": (
                    f"Special privileges assigned to new logon.\r\n\r\n"
                    f"Subject:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1BF902\r\n\r\n"
                    f"Privileges:\r\n\t\tSeSecurityPrivilege\r\n\t\tSeBackupPrivilege\r\n"
                    f"\t\tSeRestorePrivilege\r\n\t\tSeTakeOwnershipPrivilege\r\n\t\tSeDebugPrivilege"
                ),
                "Category": "Special Logon",
                "Opcode": "Info",
                "SubjectUserSid": ot_actor["ad_sid"],
                "SubjectUserName": ot_actor["uid"],
                "SubjectDomainName": "CYMLABS",
                "SubjectLogonId": "0x5a1bf902",
                "PrivilegeList": "SeSecurityPrivilege\r\n\t\tSeBackupPrivilege\r\n\t\tSeRestorePrivilege\r\n\t\tSeTakeOwnershipPrivilege\r\n\t\tSeDebugPrivilege",
                "EventReceivedTime": ep4 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 6. EventID 4688: cmd.exe /c "whoami /priv && netstat -ano"
    ts6 = t0 + timedelta(seconds=16)
    ep6 = int(ts6.timestamp())
    lines.append(
        format_winevt_syslog(
            ts6,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep6,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4688,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 13312,
                "OpcodeValue": 0,
                "RecordNumber": 312050,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"A new process has been created.\r\n\r\n"
                    f"Creator Subject:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1BF902\r\n\r\n"
                    f"Process Information:\r\n\tNew Process ID:\t\t0x18F4\r\n"
                    f"\tNew Process Name:\tC:\\Windows\\System32\\cmd.exe\r\n"
                    f"\tProcess Command Line:\t\"C:\\Windows\\System32\\cmd.exe\" /c \"whoami /priv && netstat -ano\""
                ),
                "Category": "Process Creation",
                "Opcode": "Info",
                "SubjectUserSid": ot_actor["ad_sid"],
                "SubjectUserName": ot_actor["uid"],
                "SubjectDomainName": "CYMLABS",
                "SubjectLogonId": "0x5a1bf902",
                "NewProcessId": "0x18f4",
                "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": '"C:\\Windows\\System32\\cmd.exe" /c "whoami /priv && netstat -ano"',
                "ParentProcessName": "C:\\Windows\\explorer.exe",
                "EventReceivedTime": ep6 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 7. EventID 4688: Test-NetConnection -ComputerName 192.168.1.11 -Port 44818
    ts7 = t0 + timedelta(seconds=20)
    ep7 = int(ts7.timestamp())
    lines.append(
        format_winevt_syslog(
            ts7,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep7,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4688,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 13312,
                "OpcodeValue": 0,
                "RecordNumber": 312055,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"A new process has been created.\r\n\r\n"
                    f"Creator Subject:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1BF902\r\n\r\n"
                    f"Process Information:\r\n\tNew Process ID:\t\t0x1A20\r\n"
                    f"\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\r\n"
                    f"\tProcess Command Line:\t\"powershell.exe\" -Command \"Test-NetConnection -ComputerName {hmi_ip} -Port 44818\""
                ),
                "Category": "Process Creation",
                "Opcode": "Info",
                "SubjectUserSid": ot_actor["ad_sid"],
                "SubjectUserName": ot_actor["uid"],
                "SubjectDomainName": "CYMLABS",
                "SubjectLogonId": "0x5a1bf902",
                "NewProcessId": "0x1a20",
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": f'"powershell.exe" -Command "Test-NetConnection -ComputerName {hmi_ip} -Port 44818"',
                "ParentProcessName": "C:\\Windows\\explorer.exe",
                "EventReceivedTime": ep7 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 8. EventID 4688: powershell.exe -ExecutionPolicy Bypass -File "C:\ProgramData\Rockwell\CIP_Scan_<SALT>.ps1"
    ts8 = t0 + timedelta(seconds=24)
    ep8 = int(ts8.timestamp())
    cmd_scan = (
        f'"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" '
        f'-ExecutionPolicy Bypass -File "{script_name}" -Target {plc_ip} -Gateway {hmi_ip} -Port 44818'
    )
    lines.append(
        format_winevt_syslog(
            ts8,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep8,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4688,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 13312,
                "OpcodeValue": 0,
                "RecordNumber": 312060,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"A new process has been created.\r\n\r\n"
                    f"Creator Subject:\r\n\tSecurity ID:\t\t{ot_actor['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{ot_actor['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMLABS\r\n\tLogon ID:\t\t0x5A1BF902\r\n\r\n"
                    f"Process Information:\r\n\tNew Process ID:\t\t0x1B88\r\n"
                    f"\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\r\n"
                    f"\tProcess Command Line:\t{cmd_scan}"
                ),
                "Category": "Process Creation",
                "Opcode": "Info",
                "SubjectUserSid": ot_actor["ad_sid"],
                "SubjectUserName": ot_actor["uid"],
                "SubjectDomainName": "CYMLABS",
                "SubjectLogonId": "0x5a1bf902",
                "NewProcessId": "0x1b88",
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "TokenElevationType": "%%1936",
                "CommandLine": cmd_scan,
                "TargetUserSid": "S-1-0-0",
                "TargetUserName": "-",
                "TargetDomainName": "-",
                "TargetLogonId": "0x0",
                "ParentProcessName": "C:\\Windows\\explorer.exe",
                "MandatoryLabel": "S-1-16-8192",
                "EventReceivedTime": ep8 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 9. EventID 5156: Windows Filtering Platform outbound connection from 10.240.10.20 (CYM-LAB-OTJUMP01) to 192.168.1.11:44818
    ts9 = t0 + timedelta(seconds=25)
    ep9 = int(ts9.timestamp())
    lines.append(
        format_winevt_syslog(
            ts9,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep9,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 5156,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 1,
                "Task": 12810,
                "OpcodeValue": 0,
                "RecordNumber": 312061,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"The Windows Filtering Platform has permitted a connection.\r\n\r\n"
                    f"Application Information:\r\n\tProcess ID:\t\t0x1B88\r\n"
                    f"\tApplication Name:\t\\device\\harddiskvolume2\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe\r\n\r\n"
                    f"Network Information:\r\n\tDirection:\t\tOutbound\r\n"
                    f"\tSource Address:\t\t{ot_jump_ip}\r\n\tSource Port:\t\t54322\r\n"
                    f"\tDestination Address:\t{hmi_ip}\r\n\tDestination Port:\t44818\r\n\tProtocol:\t\t6"
                ),
                "Category": "Filtering Platform Connection",
                "Opcode": "Info",
                "ProcessId": "0x1b88",
                "Application": "\\device\\harddiskvolume2\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe",
                "Direction": "%%14593",
                "SourceAddress": ot_jump_ip,
                "SourcePort": "54322",
                "DestAddress": hmi_ip,
                "DestPort": "44818",
                "Protocol": "6",
                "FilterRTID": "70231",
                "LayerName": "%%14611",
                "LayerRTID": "48",
                "EventReceivedTime": ep9,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    # 10-12. Cross-BU hq_tier0_it_support violation: compromised hq_it_admins user logs directly into CYM-LAB-OTJUMP01
    # from CYM-HQ-ADM-00x (10.100.10.1x) instead of required CYM-IT-JUMP01 (10.100.99.10)
    ts10 = t0 + timedelta(seconds=30)
    ep10 = int(ts10.timestamp())
    lines.append(
        format_winevt_syslog(
            ts10,
            ot_jump_fqdn,
            580,
            {
                "EventTime": ep10,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4624,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 12544,
                "OpcodeValue": 0,
                "RecordNumber": 312070,
                "ProcessID": 580,
                "ThreadID": 4120,
                "Channel": "Security",
                "Message": (
                    f"An account was successfully logged on.\r\n\r\n"
                    f"New Logon:\r\n\tSecurity ID:\t\t{hq_compromised_admin['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{hq_compromised_admin['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMBAL\r\n\tLogon ID:\t\t0x6B2C1009\r\n\r\n"
                    f"Network Information:\r\n\tWorkstation Name:\t{hq_compromised_ws['hostname']}\r\n"
                    f"\tSource Network Address:\t{hq_compromised_ws['ip']}\r\n\tSource Port:\t\t51990"
                ),
                "Category": "Logon",
                "Opcode": "Info",
                "SubjectUserSid": "S-1-0-0",
                "SubjectUserName": "-",
                "SubjectDomainName": "-",
                "SubjectLogonId": "0x0",
                "TargetUserSid": hq_compromised_admin["ad_sid"],
                "TargetUserName": hq_compromised_admin["uid"],
                "TargetDomainName": "CYMBAL",
                "TargetLogonId": "0x6b2c1009",
                "LogonType": "10",
                "LogonProcessName": "User32 ",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": hq_compromised_ws["hostname"],
                "IpAddress": hq_compromised_ws["ip"],
                "IpPort": "51990",
                "EventReceivedTime": ep10 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    ts11 = t0 + timedelta(seconds=33)
    ep11 = int(ts11.timestamp())
    lines.append(
        format_winevt_syslog(
            ts11,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep11,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 4688,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 2,
                "Task": 13312,
                "OpcodeValue": 0,
                "RecordNumber": 312075,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"A new process has been created.\r\n\r\n"
                    f"Creator Subject:\r\n\tSecurity ID:\t\t{hq_compromised_admin['ad_sid']}\r\n"
                    f"\tAccount Name:\t\t{hq_compromised_admin['uid']}\r\n"
                    f"\tAccount Domain:\t\tCYMBAL\r\n\tLogon ID:\t\t0x6B2C1009\r\n\r\n"
                    f"Process Information:\r\n\tNew Process ID:\t\t0x1C40\r\n"
                    f"\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\r\n"
                    f"\tProcess Command Line:\t{cmd_scan}"
                ),
                "Category": "Process Creation",
                "Opcode": "Info",
                "SubjectUserSid": hq_compromised_admin["ad_sid"],
                "SubjectUserName": hq_compromised_admin["uid"],
                "SubjectDomainName": "CYMBAL",
                "SubjectLogonId": "0x6b2c1009",
                "NewProcessId": "0x1c40",
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "TokenElevationType": "%%1936",
                "CommandLine": cmd_scan,
                "TargetUserSid": "S-1-0-0",
                "TargetUserName": "-",
                "TargetDomainName": "-",
                "TargetLogonId": "0x0",
                "ParentProcessName": "C:\\Windows\\explorer.exe",
                "MandatoryLabel": "S-1-16-8192",
                "EventReceivedTime": ep11 + 1,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    ts12 = t0 + timedelta(seconds=34)
    ep12 = int(ts12.timestamp())
    lines.append(
        format_winevt_syslog(
            ts12,
            ot_jump_fqdn,
            4,
            {
                "EventTime": ep12,
                "Hostname": ot_jump_fqdn,
                "Keywords": -9214364837600034816,
                "EventType": "AUDIT_SUCCESS",
                "SeverityValue": 2,
                "Severity": "INFO",
                "EventID": 5156,
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                "Version": 1,
                "Task": 12810,
                "OpcodeValue": 0,
                "RecordNumber": 312076,
                "ProcessID": 4,
                "ThreadID": 4812,
                "Channel": "Security",
                "Message": (
                    f"The Windows Filtering Platform has permitted a connection.\r\n\r\n"
                    f"Application Information:\r\n\tProcess ID:\t\t0x1C40\r\n"
                    f"\tApplication Name:\t\\device\\harddiskvolume2\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe\r\n\r\n"
                    f"Network Information:\r\n\tDirection:\t\tOutbound\r\n"
                    f"\tSource Address:\t\t{ot_jump_ip}\r\n\tSource Port:\t\t54388\r\n"
                    f"\tDestination Address:\t{hmi_ip}\r\n\tDestination Port:\t44818\r\n\tProtocol:\t\t6"
                ),
                "Category": "Filtering Platform Connection",
                "Opcode": "Info",
                "ProcessId": "0x1c40",
                "Application": "\\device\\harddiskvolume2\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe",
                "Direction": "%%14593",
                "SourceAddress": ot_jump_ip,
                "SourcePort": "54388",
                "DestAddress": hmi_ip,
                "DestPort": "44818",
                "Protocol": "6",
                "FilterRTID": "70231",
                "LayerName": "%%14611",
                "LayerRTID": "48",
                "EventReceivedTime": ep12,
                "SourceModuleName": "in_default_channels",
                "SourceModuleType": "im_msvistalog",
            },
        )
    )

    return lines


def build_nozomi_events(
    t0: datetime,
    ot_actor: dict,
    hq_compromised_admin: dict,
    infra_assets: dict,
) -> list:
    nozomi_ip = infra_assets["CYM-LAB-NOZOMI01"]["ip"]
    nozomi_fqdn = infra_assets["CYM-LAB-NOZOMI01"]["fqdn"]
    ot_jump_ip = infra_assets["CYM-LAB-OTJUMP01"]["ip"]
    ot_jump_mac = INFRA_UUIDS_AND_MACS["CYM-LAB-OTJUMP01"][1]
    hmi_ip = infra_assets["CYM-LAB-HMI01"]["ip"]
    hmi_mac = INFRA_UUIDS_AND_MACS["CYM-LAB-HMI01"][1]
    plc_ip = infra_assets["CYM-LAB-PLC01"]["ip"]
    plc_mac = INFRA_UUIDS_AND_MACS["CYM-LAB-PLC01"][1]

    with open(LEGACY_NOZOMI_LOG, "r", encoding="utf-8") as f:
        raw_lines = [l.strip() for l in f if l.strip()]

    out_lines = []

    # 1. Clean baseline UDP LLMNR & MDNS discovery from legacy lines 1..12 (excluding malformed IGMP dpt=44818 lines 13..18)
    base_ms = int((t0 + timedelta(seconds=15)).timestamp() * 1000)
    for idx, line in enumerate(raw_lines[:12]):
        new_ms = base_ms + idx * 800
        updated = line.replace("|22.0.0|", "|24.1.0|")
        updated = re.sub(r"\bstart=\d+", f"start={new_ms}", updated)
        mcast_dmac = "01:00:5e:00:00:fc" if "dst=224.0.0.252" in updated else "01:00:5e:00:00:fb"
        updated += f" dvc={nozomi_ip} dvchost={nozomi_fqdn} smac={hmi_mac} dmac={mcast_dmac}"
        out_lines.append(updated)

    # 2. Add the 2 missing IT-to-OT bridge flows from CYM-LAB-OTJUMP01 (10.240.10.20) -> CYM-LAB-HMI01 (192.168.1.11) on TCP 44818
    bridge_ms_1 = int((t0 + timedelta(seconds=25, milliseconds=200)).timestamp() * 1000)
    out_lines.append(
        f"CEF:0|Nozomi Networks|N2OS|24.1.0|flow|Network Flow|Medium|"
        f"src={ot_jump_ip} dst={hmi_ip} spt=54322 dpt=44818 proto=TCP app=ETHERNETIP "
        f"start={bridge_ms_1} cs4Label=transferred_packets cs4=48 cs6Label=transferred_bytes cs6=6144 "
        f"dvc={nozomi_ip} dvchost={nozomi_fqdn} smac={ot_jump_mac} dmac={hmi_mac} "
        f"suser=CYMLABS\\{ot_actor['uid']} externalId=bridge01"
    )

    bridge_ms_2 = int((t0 + timedelta(seconds=34, milliseconds=200)).timestamp() * 1000)
    out_lines.append(
        f"CEF:0|Nozomi Networks|N2OS|24.1.0|flow|Network Flow|Medium|"
        f"src={ot_jump_ip} dst={hmi_ip} spt=54388 dpt=44818 proto=TCP app=ETHERNETIP "
        f"start={bridge_ms_2} cs4Label=transferred_packets cs4=52 cs6Label=transferred_bytes cs6=6656 "
        f"dvc={nozomi_ip} dvchost={nozomi_fqdn} smac={ot_jump_mac} dmac={hmi_mac} "
        f"suser=CYMBAL\\{hq_compromised_admin['uid']} externalId=bridge02"
    )

    # 3. Clean all 267 high-volume ETHERNETIP TCP 44818 flood flows from CYM-LAB-HMI01 (192.168.1.11) -> CYM-LAB-PLC01 (192.168.1.10)
    # (Lines 19..285 of legacy log; dropping the 5 broken 0-byte TCP LLMNR/MDNS lines 286..290)
    flood_start_ms = int((t0 + timedelta(seconds=36)).timestamp() * 1000)
    for idx, line in enumerate(raw_lines[18:285]):
        new_ms = flood_start_ms + idx * 1000
        updated = line.replace("|22.0.0|", "|24.1.0|")
        updated = re.sub(r"\bstart=\d+", f"start={new_ms}", updated)
        updated += f" dvc={nozomi_ip} dvchost={nozomi_fqdn} smac={hmi_mac} dmac={plc_mac}"
        out_lines.append(updated)

    return out_lines


RULE_OT_PLC_DOS_FLOOD = """rule demoverse_ot_plc_dos_flood {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Detects anomalous high-volume EtherNet/IP (CIP) packet flood targeting Cymbal Labs Purdue Level 1 Rockwell ControlLogix PLCs via Nozomi Networks Guardian."
    severity = "CRITICAL"
    priority = "HIGH"
    category = "Industrial Control Systems"
    mitre_attack_technique = "T0814, T0855"

  events:
    $ot.metadata.log_type = "NOZOMI_GUARDIAN"
    $ot.target.port = 44818
    $ot.network.ip_protocol = "TCP"
    $ot.additional.fields["app"] = "ETHERNETIP"

    $ot.target.ip = $target_plc
    $ot.principal.ip = $source_hmi

  match:
    $target_plc over 5m

  outcome:
    $risk_score = 95
    $target_plc_ip = array_distinct($target_plc)
    $target_plc_mac = array_distinct($ot.target.mac)
    $source_hmi_ip = array_distinct($source_hmi)
    $source_hmi_mac = array_distinct($ot.principal.mac)
    $nozomi_sensor_host = array_distinct($ot.intermediary.hostname)
    $total_bytes = sum(cast.as_int($ot.additional.fields["transferred_bytes"]))
    $total_packets = sum(cast.as_int($ot.additional.fields["transferred_packets"]))
    $max_bytes_in_flow = max(cast.as_int($ot.additional.fields["transferred_bytes"]))
    $avg_bytes = $total_bytes / count($ot.additional.fields["transferred_bytes"])
    $double_average_bytes = (2 * $avg_bytes)
    $flow_count = count($ot.metadata.id)

  condition:
    $ot and (
      $total_bytes > 10000000 or
      $max_bytes_in_flow > $double_average_bytes
    )
}
"""

RULE_OT_JUMPHOST_CIP_SCAN = """rule demoverse_ot_jumphost_cip_scan_execution {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Correlates RDP logon (EventID 4624 Type 10), PowerShell CIP_Scan execution (EventID 4688), and outbound TCP 44818 connection (EventID 5156) on the Cymbal Labs Purdue Level 3.5 OT jump host."
    severity = "HIGH"
    priority = "HIGH"
    category = "Industrial Control Systems"
    mitre_attack_tactic = "Lateral Movement, Execution"
    mitre_attack_technique = "T1021.001, T1059.001, T0886"

  events:
    $rdp.metadata.log_type = "WINEVTLOG"
    $rdp.metadata.product_event_type = "4624"
    $rdp.intermediary.hostname = $jump_host
    $rdp.target.user.userid = $user

    $ps.metadata.log_type = "WINEVTLOG"
    $ps.metadata.product_event_type = "4688"
    $ps.principal.hostname = $jump_host
    $ps.principal.user.userid = $user
    $ps.target.process.command_line = /CIP_Scan.*\\.ps1.*44818/ nocase

    $net.metadata.log_type = "WINEVTLOG"
    $net.metadata.product_event_type = "5156"
    $net.principal.hostname = $jump_host
    $net.target.port = 44818

  match:
    $jump_host, $user over 5m

  outcome:
    $risk_score = max(if($rdp.target.user.windows_sid = /110[5-9]$/, 90, 85))
    $compromised_user = array_distinct($user)
    $source_workstation_ip = array_distinct($rdp.principal.ip)
    $ot_jump_host = array_distinct($jump_host)
    $cip_scan_cmdline = array_distinct($ps.target.process.command_line)
    $target_hmi_ip = array_distinct($net.target.ip)

  condition:
    $rdp and $ps and $net
}
"""

RULE_OT_IT_TO_PLC_KILLCHAIN = """rule demoverse_ot_it_to_plc_lateral_killchain {
  meta:
    author = "Google SecOps Demo Engineering (Cymbal Group Prototype)"
    description = "Multi-source IT/OT kill-chain rule correlating Windows Filtering Platform TCP 44818 pivot from CYM-LAB-OTJUMP01 to CYM-LAB-HMI01 with subsequent Nozomi Guardian EtherNet/IP flood against CYM-LAB-PLC01."
    severity = "CRITICAL"
    priority = "HIGH"
    category = "Industrial Control Systems"
    mitre_attack_tactic = "Lateral Movement, Impair Process Control"
    mitre_attack_technique = "T0886, T0814, T0855"

  events:
    $it_pivot.metadata.log_type = "WINEVTLOG"
    $it_pivot.metadata.product_event_type = "5156"
    $it_pivot.target.ip = $hmi_ip
    $it_pivot.target.port = 44818

    $ot_flood.metadata.log_type = "NOZOMI_GUARDIAN"
    $ot_flood.principal.ip = $hmi_ip
    $ot_flood.target.port = 44818
    $ot_flood.network.ip_protocol = "TCP"
    $ot_flood.additional.fields["app"] = "ETHERNETIP"
    $ot_flood.principal.ip != $ot_flood.target.ip

  match:
    $hmi_ip over 10m

  outcome:
    $risk_score = 98
    $jump_host_ip = array_distinct($it_pivot.principal.ip)
    $pivoted_hmi_ip = array_distinct($hmi_ip)
    $targeted_plc_ip = array_distinct($ot_flood.target.ip)
    $targeted_plc_mac = array_distinct($ot_flood.target.mac)
    $total_flood_bytes = sum(cast.as_int($ot_flood.additional.fields["transferred_bytes"]))

  condition:
    $it_pivot and $ot_flood and $total_flood_bytes > 10000000
}
"""


def compile_cycle(cycle: int, base_anchor: datetime, registry: dict, out_root: str) -> dict:
    t0 = base_anchor + timedelta(days=(cycle - 1) * 17)
    cycle_tag = f"cycle_{cycle:02d}"
    cycle_salt = det_sha256(f"ot_lateral:salt:{cycle}")[:6].upper()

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
    users_by_uid = registry["users"]
    ws_by_host = registry["workstations"]
    infra_assets = registry["infrastructure_assets"]

    ot_pool = registry["role_pools"]["labs_ot_eng"]
    hq_admin_pool = registry["role_pools"]["hq_it_admins"]

    ot_actor = users_by_uid[ot_pool[(cycle - 1) % len(ot_pool)]]
    ot_ws = ws_by_host[ot_actor["primary_workstation"]]

    hq_compromised_admin = users_by_uid[hq_admin_pool[(cycle - 1) % len(hq_admin_pool)]]
    hq_compromised_ws = ws_by_host[hq_compromised_admin["primary_workstation"]]

    hq_sanctioned_admin = users_by_uid[hq_admin_pool[(cycle + 1) % len(hq_admin_pool)]]
    hq_sanctioned_ws = ws_by_host[hq_sanctioned_admin["primary_workstation"]]

    workstation_pairs = [
        (ot_ws, ot_actor),
        (hq_compromised_ws, hq_compromised_admin),
        (hq_sanctioned_ws, hq_sanctioned_admin),
    ]

    infra_names = [
        "CYM-HQ-DC01",
        "CYM-IT-JUMP01",
        "CYM-LAB-OTJUMP01",
        "CYM-LAB-NOZOMI01",
        "CYM-LAB-HMI01",
        "CYM-LAB-PLC01",
    ]
    infra_list = [infra_assets[n] for n in infra_names]

    core_users = [ot_actor, hq_compromised_admin, hq_sanctioned_admin]
    all_bundle_users = list(core_users)
    seen_uids = {u["uid"] for u in all_bundle_users}
    for u in list(core_users):
        mgr_uid = u.get("manager")
        if mgr_uid and mgr_uid in users_by_uid and mgr_uid not in seen_uids:
            all_bundle_users.append(users_by_uid[mgr_uid])
            seen_uids.add(mgr_uid)

    entity_ts_iso = fmt_iso_z(t0 - timedelta(minutes=5))

    # Write ENTITIES/WORKSPACE_USERS.log
    ws_user_lines = [
        build_workspace_user_record(u, users_by_uid, business_units, entity_ts_iso)
        for u in all_bundle_users
    ]
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        for rec in ws_user_lines:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write ENTITIES/WINDOWS_AD.log (user objects + workstation computer objects + Windows/OT server computer objects)
    ad_lines = [
        build_windows_ad_user_record(u, users_by_uid, business_units)
        for u in all_bundle_users
    ]
    for ws, owner_u in workstation_pairs:
        ad_lines.append(
            build_windows_ad_computer_record(
                hostname=ws["hostname"],
                fqdn=ws["fqdn"],
                ip=ws["ip"],
                asset_uuid=ws["asset_uuid"],
                bu_key=ws["business_unit"],
                os_name="Windows 11 Enterprise",
                os_ver=f"10.0 ({WIN11_OS_VERSION.split('.')[2]})",
                ou_name="Workstations",
                business_units=business_units,
            )
        )
    for inf in infra_list:
        hn = inf["hostname"]
        if hn == "CYM-LAB-PLC01":
            continue
        uuid_val, _, _, udm_ver = INFRA_UUIDS_AND_MACS[hn]
        ad_lines.append(
            build_windows_ad_computer_record(
                hostname=hn,
                fqdn=inf["fqdn"],
                ip=inf["ip"],
                asset_uuid=uuid_val,
                bu_key=inf["business_unit"],
                os_name=inf["os"],
                os_ver=udm_ver,
                ou_name="Servers",
                business_units=business_units,
            )
        )
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        for rec in ad_lines:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(
        all_bundle_users,
        workstation_pairs,
        infra_list,
        business_units,
        entity_ts_iso,
    )
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for rec in udm_records:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")

    # Write EVENTS/WINEVTLOG.log
    script_name = f"C:\\ProgramData\\Rockwell\\CIP_Scan_{cycle_salt}.ps1"
    winevt_lines = build_winevtlog_events(
        t0,
        ot_actor,
        ot_ws,
        hq_compromised_admin,
        hq_compromised_ws,
        hq_sanctioned_admin,
        hq_sanctioned_ws,
        infra_assets,
        script_name,
    )
    with open(os.path.join(evt_dir, "WINEVTLOG.log"), "w", encoding="utf-8") as f:
        for line in winevt_lines:
            f.write(line + "\n")

    # Write EVENTS/NOZOMI_GUARDIAN.log
    nozomi_lines = build_nozomi_events(
        t0,
        ot_actor,
        hq_compromised_admin,
        infra_assets,
    )
    with open(os.path.join(evt_dir, "NOZOMI_GUARDIAN.log"), "w", encoding="utf-8") as f:
        for line in nozomi_lines:
            f.write(line + "\n")

    # Write rules
    rule_files = {
        "demoverse_ot_plc_dos_flood.yaral": RULE_OT_PLC_DOS_FLOOD,
        "demoverse_ot_jumphost_cip_scan_execution.yaral": RULE_OT_JUMPHOST_CIP_SCAN,
        "demoverse_ot_it_to_plc_lateral_killchain.yaral": RULE_OT_IT_TO_PLC_KILLCHAIN,
    }
    for rname, rbody in rule_files.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    manifest = {
        "use_case": "OT_LATERAL_MOVEMENT",
        "cycle": cycle,
        "cycle_tag": cycle_tag,
        "cycle_salt": cycle_salt,
        "primary_bu": "cymbal-labs",
        "siem_namespace": "cymbal-labs",
        "cross_bu_bridge": "hq_tier0_it_support",
        "window_start": fmt_iso_z(t0),
        "window_end": fmt_iso_z(t0 + timedelta(seconds=303)),
        "winevtlog_events": len(winevt_lines),
        "nozomi_guardian_events": len(nozomi_lines),
        "primary_ot_actor": {
            "uid": ot_actor["uid"],
            "email": ot_actor["email"],
            "sam": f"CYMLABS\\{ot_actor['uid']}",
            "sid": ot_actor["ad_sid"],
            "workstation": ot_ws["hostname"],
            "workstation_ip": ot_ws["ip"],
        },
        "cross_bu_hq_admin_actor": {
            "uid": hq_compromised_admin["uid"],
            "email": hq_compromised_admin["email"],
            "sam": f"CYMBAL\\{hq_compromised_admin['uid']}",
            "sid": hq_compromised_admin["ad_sid"],
            "workstation": hq_compromised_ws["hostname"],
            "workstation_ip": hq_compromised_ws["ip"],
        },
        "sanctioned_tier0_admin": {
            "uid": hq_sanctioned_admin["uid"],
            "email": hq_sanctioned_admin["email"],
            "bastion_host": "CYM-IT-JUMP01",
            "bastion_ip": "10.100.99.10",
        },
        "cip_scan_script": script_name,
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

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "OT_LATERAL_MOVEMENT")
    base_anchor = datetime(2026, 11, 3, 17, 9, 0, tzinfo=timezone.utc)

    for c in range(1, args.cycles + 1):
        m = compile_cycle(c, base_anchor, registry, out_root)
        p = m["primary_ot_actor"]
        x = m["cross_bu_hq_admin_actor"]
        print(
            f"[OT_LATERAL_MOVEMENT] Compiled {m['cycle_tag']}: "
            f"{m['winevtlog_events']} WINEVTLOG + {m['nozomi_guardian_events']} NOZOMI_GUARDIAN | "
            f"OT Actor={p['email']} ({p['workstation']}) | "
            f"Cross-BU HQ Admin={x['email']} ({x['workstation']}) | "
            f"Script={m['cip_scan_script']}"
        )


if __name__ == "__main__":
    main()
