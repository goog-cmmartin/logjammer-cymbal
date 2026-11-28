#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 8 (EDR_DETECTION) against Cymbal Group v1 entities."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."

WIN11_OS_VERSION = "10.0.26100.2161"
GTI_MALWARE_SHA256 = "ee44c0692fd2ab2f01d17ca4b58ca6c7f79388cbc681f885bb17ec946514088c"
GTI_MALWARE_SHA1 = "1380d7c44efde64f471ae70563372efe18f43026"
GTI_MALWARE_MD5 = "7edf943ed251fa480c5ca5abb2446c75"
GTI_MALWARE_DOMAIN = "manygoodnews.com"
GTI_MALWARE_IP = "95.184.103.181"
BANK_NAT_IP = "203.0.113.110"


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fmt_syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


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


def build_windows_dhcp_events(ws_pairs: list, t0: datetime, cycle_num: int) -> list:
    lines = []
    for idx, (ws, _) in enumerate(ws_pairs):
        dt = t0 + timedelta(seconds=5 + idx * 10)
        date_str = dt.strftime("%m/%d/%y")
        time_str = dt.strftime("%H:%M:%S")
        mac_hex = ws["mac"].replace(":", "").upper()
        tx_id = 749214500 + cycle_num * 100 + idx
        lines.append(
            f"11,{date_str},{time_str},Renew,{ws['ip']},{ws['hostname']},{mac_hex},,{tx_id},0,,,,0x7D53516510352D31,MSFT 5.0,,,,0"
        )
    return lines


def format_winevt_syslog(ts: datetime, host_fqdn: str, pid: int, payload: dict) -> str:
    hdr_ts = fmt_syslog_ts(ts)
    return f"<14>{hdr_ts} {host_fqdn} Microsoft-Windows-Security-Auditing[{pid}]: {json.dumps(payload, separators=(',', ':'))}"


def build_winevtlog_events(ws_pairs: list, t0: datetime, cycle_num: int) -> list:
    lines = []
    for idx, (ws, u) in enumerate(ws_pairs):
        dt = t0 + timedelta(seconds=14 + idx * 10)
        ep = int(dt.timestamp())
        lines.append(
            format_winevt_syslog(
                dt,
                ws["fqdn"],
                640,
                {
                    "EventTime": ep,
                    "Hostname": ws["fqdn"],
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
                    "RecordNumber": 280100 + cycle_num * 100 + idx,
                    "ProcessID": 640,
                    "ThreadID": 4120,
                    "Channel": "Security",
                    "Message": (
                        f"An account was successfully logged on.\r\n\r\n"
                        f"New Logon:\r\n\tSecurity ID:\t\t{u['ad_sid']}\r\n"
                        f"\tAccount Name:\t\t{u['uid']}\r\n"
                        f"\tAccount Domain:\t\tCYMBANK\r\n\tLogon ID:\t\t0x5B10{idx:02x}\r\n\r\n"
                        f"Network Information:\r\n\tWorkstation Name:\t{ws['hostname']}\r\n"
                        f"\tSource Network Address:\t{ws['ip']}\r\n\tSource Port:\t\t512{idx:02d}"
                    ),
                    "Category": "Logon",
                    "Opcode": "Info",
                    "SubjectUserSid": "S-1-5-18",
                    "SubjectUserName": f"{ws['hostname']}$",
                    "SubjectDomainName": "CYMBANK",
                    "SubjectLogonId": "0x3e7",
                    "TargetUserSid": u["ad_sid"],
                    "TargetUserName": u["uid"],
                    "TargetDomainName": "CYMBANK",
                    "TargetLogonId": f"0x5B10{idx:02x}",
                    "LogonType": 2,
                    "LogonProcessName": "User32",
                    "AuthenticationPackageName": "Negotiate",
                    "WorkstationName": ws["hostname"],
                    "LogonGuid": "{" + det_uuid(f"logon:{cycle_num}:{u['uid']}") + "}",
                    "TransmittedServices": "-",
                    "LmPackageName": "-",
                    "KeyLength": 0,
                    "ProcessName": "C:\\Windows\\System32\\svchost.exe",
                    "IpAddress": ws["ip"],
                    "IpPort": f"512{idx:02d}",
                    "ImpersonationLevel": "%%1833",
                },
            )
        )
    return lines


def build_tanium_th_events(ws_pairs: list, t0: datetime) -> list:
    events = []
    for idx, (ws, u) in enumerate(ws_pairs):
        dt = t0 + timedelta(seconds=55 + idx * 8)
        pid_str = str(40120 + idx * 10)
        events.append(
            {
                "metadata": {
                    "logType": "NETWORK_DNS",
                    "productVersion": "1.2",
                    "vendorName": "Tanium",
                    "productName": "Tanium Event Emitter",
                    "eventTimestamp": dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                },
                "principal": {
                    "process": {
                        "pid": pid_str,
                        "parentPid": pid_str,
                        "productSpecificProcessId": pid_str,
                        "productSpecificParentProcessId": pid_str,
                    },
                    "hostname": ws["hostname"],
                    "assetId": ws["hostname"],
                    "user": {"userid": u["uid"], "groupid": None},
                },
                "network": {"network": {"applicationProtocol": "DNS"}},
                "additional": {"query": "download.windowsupdate.com"},
            }
        )
    return events


def build_zscaler_webproxy_events(
    victim_u: dict,
    victim_ws: dict,
    peer_pairs: list,
    t0: datetime,
    cycle_num: int,
    salt: str,
) -> list:
    rows = []

    def make_zscaler_line(
        dt: datetime,
        ev_id: int,
        tx_size: int,
        resp_size: int,
        req_size: int,
        srv_ip: str,
        url: str,
        host: str,
        threat_name: str,
        page_risk: int,
        dept: str,
        client_ip: str,
        uid: str,
    ) -> str:
        ts_str = dt.strftime("%Y-%m-%d %H:%M:%S")
        fields = [
            ts_str,
            "reason=Allowed",
            f"event_id={ev_id}",
            "protocol=HTTP",
            "action=Allowed",
            f"transactionsize={tx_size}",
            f"responsesize={resp_size}",
            f"requestsize={req_size}",
            "urlcategory=Internet Services",
            f"serverip={srv_ip}",
            "clienttranstime=545",
            "requestmethod=GET",
            "refererURL=Unknown",
            "useragent=Unknown",
            "product=NSS",
            "location=CymbalBank-NYC",
            "status=200",
            f"url={url}",
            "vendor=Zscaler",
            f"hostname={host}",
            f"clientpublicip={BANK_NAT_IP}",
            "threatcategory=None",
            f"threatname={threat_name}",
            "filetype=None",
            "appname=Common Applications",
            f"pagerisk={page_risk}",
            f"department={dept}",
            "urlsupercategory=Internet",
            "appclass=Business",
            "dlpengine=None",
            "urlclass=Business Use",
            "threatclass=None",
            "dlpdictionaries=None",
            "fileclass=None",
            "bwthrottle=NO",
            "servertranstime=750",
            f"event_timestamp={ts_str}",
            f"clientIP={client_ip}",
            f"user={uid}",
        ]
        return "\t".join(fields)

    base_ev_id = 1241085257743958800 + cycle_num * 100
    # 1. Baseline HTTPS/HTTP browsing for victim and 3 peers
    for idx, (ws, u) in enumerate([(victim_ws, victim_u)] + peer_pairs):
        dt = t0 + timedelta(seconds=16 + idx * 12)
        rows.append(
            (
                dt,
                make_zscaler_line(
                    dt,
                    base_ev_id + idx,
                    65290,
                    51460,
                    679,
                    "142.250.184.14",
                    "http://google.com",
                    "google.com",
                    "None",
                    1,
                    u["department"],
                    ws["ip"],
                    u["uid"],
                ),
            )
        )

    # 2. Malicious macro executable download from http://manygoodnews.com/dow/Client%20Update.exe
    mal_dt = t0 + timedelta(minutes=1, seconds=21)
    rows.append(
        (
            mal_dt,
            make_zscaler_line(
                mal_dt,
                base_ev_id + 10,
                652980,
                514605,
                6795,
                GTI_MALWARE_IP,
                "http://manygoodnews.com/dow/Client%20Update.exe",
                GTI_MALWARE_DOMAIN,
                "Malicious URL",
                68,
                victim_u["department"],
                victim_ws["ip"],
                victim_u["uid"],
            ),
        )
    )

    # 3. Salted secondary payload download from http://manygoodnews.com/dow/Cymbal_Risk_Helper_<SALT>.exe
    salt_dt = t0 + timedelta(minutes=1, seconds=28)
    rows.append(
        (
            salt_dt,
            make_zscaler_line(
                salt_dt,
                base_ev_id + 11,
                428120,
                389400,
                4120,
                GTI_MALWARE_IP,
                f"http://manygoodnews.com/dow/Cymbal_Risk_Helper_{salt}.exe",
                GTI_MALWARE_DOMAIN,
                "Malicious URL",
                68,
                victim_u["department"],
                victim_ws["ip"],
                victim_u["uid"],
            ),
        )
    )

    rows.sort(key=lambda x: x[0])
    return [r[1] for r in rows]


def build_cs_edr_events(
    victim_u: dict,
    victim_ws: dict,
    peer_pairs: list,
    t0: datetime,
    cycle_num: int,
    salt: str,
) -> tuple:
    events = []
    cid = "ba40194b2ba51f0ba1e93ba0187310b2"
    v_aid = cs_agent_id_for_ws(victim_ws)
    v_host = victim_ws["hostname"]
    v_ip = victim_ws["ip"]
    v_uid = victim_u["uid"]
    v_sid = victim_u["ad_sid"]

    def ep_sec(dt: datetime) -> str:
        return str(int(dt.timestamp()))

    # 0. Baseline ProcessRollup2 on 3 peer workstations
    for idx, (p_ws, p_u) in enumerate(peer_pairs):
        p_dt = t0 + timedelta(seconds=18 + idx * 10)
        p_aid = cs_agent_id_for_ws(p_ws)
        events.append(
            (
                p_dt,
                {
                    "event_simpleName": "ProcessRollup2",
                    "name": "ProcessRollup2V17",
                    "id": det_uuid(f"cs_peer:{cycle_num}:{p_u['uid']}"),
                    "timestamp": ep_sec(p_dt),
                    "ProcessStartTime": f"{ep_sec(p_dt)}.000",
                    "ProcessEndTime": "",
                    "event_platform": "Win",
                    "aid": p_aid,
                    "cid": cid,
                    "ComputerName": p_ws["hostname"],
                    "hostname": p_ws["hostname"],
                    "aip": BANK_NAT_IP,
                    "LocalAddressIP4": p_ws["ip"],
                    "UserName": p_u["uid"],
                    "UserSid": p_u["ad_sid"],
                    "RawProcessId": str(31000 + idx),
                    "TargetProcessId": str(5051577120000 + idx),
                    "ParentProcessId": str(1949219815000 + idx),
                    "SourceProcessId": str(1949219815000 + idx),
                    "ContextBaseFileName": "explorer.exe",
                    "ParentBaseFileName": "explorer.exe",
                    "ImageFileName": "\\Device\\HarddiskVolume1\\Program Files\\Microsoft Office\\Office16\\EXCEL.EXE",
                    "CommandLine": '"C:\\Program Files\\Microsoft Office\\Office16\\EXCEL.EXE"',
                    "SHA256HashData": det_sha256("clean_office_excel_2026"),
                    "MD5HashData": "e5491437093bcfd6db86e51b8858d0f0",
                    "SHA1HashData": "56ba07ad1ff5df83892c9789d5ba2fbcb755c022",
                    "IntegrityLevel": "67198",
                    "TokenType": "1",
                    "SessionId": "1",
                    "ConfigBuild": "1007.3.0011809.1",
                },
            )
        )

    # 1. AgentOnline on victim workstation
    dt1 = t0 + timedelta(seconds=35)
    events.append(
        (
            dt1,
            {
                "event_simpleName": "AgentOnline",
                "name": "AgentOnlineV13",
                "id": det_uuid(f"cs_1:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt1),
                "ContextTimeStamp": ep_sec(dt1),
                "AgentLocalTime": ep_sec(dt1),
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "AgentVersion": "7.18.18809.0",
                "SystemManufacturer": "LENOVO",
                "TargetFileName": "Config.sys",
            },
        )
    )

    # 2. Outlook ProcessRollup2 on victim workstation
    dt2 = t0 + timedelta(seconds=45)
    events.append(
        (
            dt2,
            {
                "event_simpleName": "ProcessRollup2",
                "name": "ProcessRollup2V17",
                "id": det_uuid(f"cs_2:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt2),
                "ProcessStartTime": f"{ep_sec(dt2)}.000",
                "ProcessEndTime": "",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "RawProcessId": "50375",
                "TargetProcessId": "5051577120777",
                "ParentProcessId": "1949219815104",
                "SourceProcessId": "1949219815104",
                "ContextBaseFileName": "explorer.exe",
                "ParentBaseFileName": "explorer.exe",
                "ImageFileName": "\\Device\\HarddiskVolume1\\Program Files\\Microsoft Office\\Office16\\OUTLOOK.exe",
                "CommandLine": '"C:\\Program Files\\Microsoft Office\\Office16\\OUTLOOK.exe"',
                "SHA256HashData": "8678770755d0fe407886abbce76cb3417596be464c776590e671d68e7174a51a",
                "MD5HashData": "e5491437093bcfd6db86e51b8858d0f0",
                "SHA1HashData": "56ba07ad1ff5df83892c9789d5ba2fbcb755c022",
                "IntegrityLevel": "67198",
                "TokenType": "1",
                "SessionId": "0",
                "ConfigBuild": "1007.3.0011809.1",
            },
        )
    )

    # 3. FileOpenInfo on macro spreadsheet Q4_Counterparty_Risk_Survey_<SALT>.xls
    dt3 = t0 + timedelta(minutes=1, seconds=10)
    survey_xls_path = f"C:\\Users\\{v_uid}\\Downloads\\Q4_Counterparty_Risk_Survey_{salt}.xls"
    events.append(
        (
            dt3,
            {
                "event_simpleName": "FileOpenInfo",
                "name": "FileOpenInfoV1",
                "id": det_uuid(f"cs_3:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt3),
                "ContextTimeStamp": ep_sec(dt3),
                "ContextProcessId": "9266863739568",
                "ContextThreadId": "74069526928564",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "TargetFileName": survey_xls_path,
                "Status": "0",
                "ShareAccess": "7",
                "DesiredAccess": "1179785",
            },
        )
    )

    # 4. HttpRequestDetect to manygoodnews.com for Client Update.exe
    dt4 = t0 + timedelta(minutes=1, seconds=20)
    events.append(
        (
            dt4,
            {
                "event_simpleName": "HttpRequestDetect",
                "name": "HttpRequestDetectV1",
                "id": det_uuid(f"cs_4:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt4),
                "ContextTimeStamp": ep_sec(dt4),
                "ContextProcessId": "9266863739568",
                "TargetProcessId": "9266863739568",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "HttpUrl": GTI_MALWARE_DOMAIN,
                "HttpMethod": "3",
                "HttpInternalSource": "2",
                "HttpRequestHeader": (
                    "POST /dow/Client%20Update.exe HTTP/1.1\r\n"
                    "User-Agent: Microsoft Office SkyDrive Pro 2014\r\n"
                    "Content-Length: 336\r\n"
                    f"Host: {GTI_MALWARE_DOMAIN}\r\n"
                    "Connection: Keep-Alive\r\n\r\n"
                ),
                "ParentCommandLine": "excel.exe",
            },
        )
    )

    # 5. PeFileWritten for Client Update.exe (preserves GTI SHA256 ee44c0692fd2ab2f01d17ca4b58ca6c7f79388cbc681f885bb17ec946514088c)
    dt5 = t0 + timedelta(minutes=1, seconds=30)
    client_update_path = f"C:\\Users\\{v_uid}\\Downloads\\Client Update.exe"
    events.append(
        (
            dt5,
            {
                "event_simpleName": "PeFileWritten",
                "name": "PeFileWrittenV14",
                "id": det_uuid(f"cs_5:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt5),
                "ContextTimeStamp": ep_sec(dt5),
                "ContextProcessId": "9266863739568",
                "ContextThreadId": "17209269313508",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "TargetFileName": client_update_path,
                "SHA256HashData": GTI_MALWARE_SHA256,
                "Size": "133496",
                "TokenType": "1",
            },
        )
    )

    # 6. ProcessRollup2: Excel spawns Client Update.exe (sets BOTH ContextBaseFileName and ParentBaseFileName = excel.exe)
    dt6 = t0 + timedelta(minutes=1, seconds=31)
    events.append(
        (
            dt6,
            {
                "event_simpleName": "ProcessRollup2",
                "name": "ProcessRollup2V17",
                "id": det_uuid(f"cs_6:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt6),
                "ProcessStartTime": f"{ep_sec(dt6)}.000",
                "ProcessEndTime": "",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "RawProcessId": "23041",
                "TargetProcessId": "8960054625102",
                "ParentProcessId": "9266863739568",
                "SourceProcessId": "9266863739568",
                "ContextBaseFileName": "excel.exe",
                "ParentBaseFileName": "excel.exe",
                "ImageFileName": f"\\Device\\HarddiskVolume1\\Users\\{v_uid}\\Downloads\\Client Update.exe",
                "CommandLine": client_update_path,
                "SHA256HashData": GTI_MALWARE_SHA256,
                "MD5HashData": GTI_MALWARE_MD5,
                "SHA1HashData": GTI_MALWARE_SHA1,
                "IntegrityLevel": "88231",
                "TokenType": "1",
                "SessionId": "0",
                "ConfigBuild": "1007.3.0011809.1",
            },
        )
    )

    # 7. Salted companion binary ProcessRollup2 (Cymbal_Risk_Helper_<SALT>.exe) spawned by excel.exe
    dt6b = t0 + timedelta(minutes=1, seconds=35)
    salted_exe_path = f"C:\\Users\\{v_uid}\\Downloads\\Cymbal_Risk_Helper_{salt}.exe"
    salted_sha256 = det_sha256(f"salted_helper:{cycle_num}:{salt}")
    events.append(
        (
            dt6b,
            {
                "event_simpleName": "ProcessRollup2",
                "name": "ProcessRollup2V17",
                "id": det_uuid(f"cs_6b:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt6b),
                "ProcessStartTime": f"{ep_sec(dt6b)}.000",
                "ProcessEndTime": "",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "RawProcessId": "23088",
                "TargetProcessId": "8960054625199",
                "ParentProcessId": "9266863739568",
                "SourceProcessId": "9266863739568",
                "ContextBaseFileName": "excel.exe",
                "ParentBaseFileName": "excel.exe",
                "ImageFileName": f"\\Device\\HarddiskVolume1\\Users\\{v_uid}\\Downloads\\Cymbal_Risk_Helper_{salt}.exe",
                "CommandLine": salted_exe_path,
                "SHA256HashData": salted_sha256,
                "MD5HashData": hashlib.md5(salted_sha256.encode("utf-8")).hexdigest(),
                "SHA1HashData": hashlib.sha1(salted_sha256.encode("utf-8")).hexdigest(),
                "IntegrityLevel": "88231",
                "TokenType": "1",
                "SessionId": "0",
                "ConfigBuild": "1007.3.0011809.1",
            },
        )
    )

    # 8, 9, 10. Three DnsRequest beacons to manygoodnews.com from Client Update.exe (ContextProcessId 8960054625102)
    for b_idx in range(3):
        b_dt = t0 + timedelta(minutes=1, seconds=47 + b_idx * 10)
        events.append(
            (
                b_dt,
                {
                    "event_simpleName": "DnsRequest",
                    "name": "DnsRequestV4",
                    "id": det_uuid(f"cs_dns:{cycle_num}:{salt}:{b_idx}"),
                    "timestamp": ep_sec(b_dt),
                    "ContextTimeStamp": ep_sec(b_dt),
                    "ContextProcessId": "8960054625102",
                    "ContextThreadId": str(967634005093610 + b_idx),
                    "event_platform": "Win",
                    "aid": v_aid,
                    "cid": cid,
                    "ComputerName": v_host,
                    "hostname": v_host,
                    "aip": v_ip,
                    "LocalAddressIP4": v_ip,
                    "UserName": v_uid,
                    "UserSid": v_sid,
                    "DomainName": GTI_MALWARE_DOMAIN,
                    "RequestType": "1",
                    "QueryStatus": "87",
                    "DnsRequestCount": "1",
                    "DualRequest": "1",
                },
            )
        )

    # 11. FileOpenInfo on Chrome User Data\Default\Login Data by Client Update.exe
    dt11 = t0 + timedelta(minutes=2, seconds=17)
    login_data_path = f"C:\\Users\\{v_uid}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
    events.append(
        (
            dt11,
            {
                "event_simpleName": "FileOpenInfo",
                "name": "FileOpenInfoV1",
                "id": det_uuid(f"cs_11:{cycle_num}:{salt}"),
                "timestamp": ep_sec(dt11),
                "ContextTimeStamp": ep_sec(dt11),
                "ContextProcessId": "8960054625102",
                "ContextThreadId": "74069526928564",
                "event_platform": "Win",
                "aid": v_aid,
                "cid": cid,
                "ComputerName": v_host,
                "hostname": v_host,
                "aip": v_ip,
                "LocalAddressIP4": v_ip,
                "UserName": v_uid,
                "UserSid": v_sid,
                "TargetFileName": login_data_path,
                "Status": "0",
                "ShareAccess": "7",
                "DesiredAccess": "1179785",
            },
        )
    )

    events.sort(key=lambda x: x[0])
    return [e[1] for e in events], salted_sha256


def build_gcp_cloudaudit_events(victim_u: dict, victim_ws: dict, t0: datetime, cycle_num: int, salt: str) -> tuple:
    proj_id = "cymbal-bank-prod"
    rogue_sa_id = f"sa-settlement-sync-{salt.lower()}"
    rogue_sa_email = f"{rogue_sa_id}@{proj_id}.iam.gserviceaccount.com"
    rogue_sa_uid = "10" + str(int(hashlib.sha256(rogue_sa_email.encode("utf-8")).hexdigest()[:18], 16)).zfill(19)[:19]

    dt_create = t0 + timedelta(minutes=2, seconds=47)
    dt_disable = t0 + timedelta(minutes=3, seconds=18)

    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36,gzip(gfe)"
    )

    ev_create = {
        "insertId": f"iam-create-{salt.lower()}-{cycle_num:02d}",
        "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        "resource": {
            "type": "service_account",
            "labels": {
                "project_id": proj_id,
                "email_id": rogue_sa_email,
                "unique_id": rogue_sa_uid,
            },
        },
        "timestamp": fmt_iso_z(dt_create),
        "receiveTimestamp": fmt_iso_z(dt_create + timedelta(milliseconds=120)),
        "severity": "NOTICE",
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.CreateServiceAccount",
            "resourceName": f"projects/{proj_id}/serviceAccounts/{rogue_sa_email}",
            "authenticationInfo": {
                "principalEmail": victim_u["email"],
            },
            "requestMetadata": {
                "callerIp": victim_ws["ip"],
                "callerSuppliedUserAgent": ua,
            },
            "request": {
                "@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountRequest",
                "accountId": rogue_sa_id,
                "name": f"projects/{proj_id}",
                "serviceAccount": {
                    "displayName": f"Cymbal Bank Treasury Settlement Sync ({salt})",
                },
            },
            "response": {
                "@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccount",
                "email": rogue_sa_email,
                "name": f"projects/{proj_id}/serviceAccounts/{rogue_sa_email}",
                "projectId": proj_id,
                "uniqueId": rogue_sa_uid,
            },
        },
    }

    ev_disable = {
        "insertId": f"iam-disable-{salt.lower()}-{cycle_num:02d}",
        "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        "resource": {
            "type": "service_account",
            "labels": {
                "project_id": proj_id,
                "email_id": rogue_sa_email,
                "unique_id": rogue_sa_uid,
            },
        },
        "timestamp": fmt_iso_z(dt_disable),
        "receiveTimestamp": fmt_iso_z(dt_disable + timedelta(milliseconds=120)),
        "severity": "NOTICE",
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.DisableServiceAccount",
            "resourceName": f"projects/{proj_id}/serviceAccounts/{rogue_sa_email}",
            "authenticationInfo": {
                "principalEmail": victim_u["email"],
            },
            "requestMetadata": {
                "callerIp": victim_ws["ip"],
                "callerSuppliedUserAgent": ua,
            },
            "request": {
                "@type": "type.googleapis.com/google.iam.admin.v1.DisableServiceAccountRequest",
                "name": f"projects/{proj_id}/serviceAccounts/{rogue_sa_email}",
            },
        },
    }

    return [ev_create, ev_disable], rogue_sa_email


def build_workspace_gmail_events(victim_u: dict, sec_reviewer_u: dict, victim_ws: dict, sec_ws: dict, t0: datetime, cycle_num: int, salt: str, rogue_sa_email: str) -> list:
    events = []
    customer_id = "C0cymbal01"

    def make_gmail_delivery(
        dt: datetime,
        sender_u: dict,
        sender_ws: dict,
        rcpt_u: dict,
        subj: str,
        seed: str,
    ) -> dict:
        ts_usec = str(int(dt.timestamp() * 1000000))
        uq = str(int(hashlib.sha256(f"gmail_uq:{seed}".encode("utf-8")).hexdigest()[:15], 16))
        h1 = hashlib.sha256(f"etag1:{seed}".encode("utf-8")).hexdigest()[:28]
        h2 = hashlib.sha256(f"etag2:{seed}".encode("utf-8")).hexdigest()[:24]
        msg_id = f"<{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:20]}@mail.bank.cymbalgroup.com>"

        return {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_z(dt),
                "uniqueQualifier": uq,
                "applicationName": "gmail",
                "customerId": customer_id,
            },
            "etag": f'"{h1}/{h2}"',
            "actor": {
                "callerType": "USER",
                "email": sender_u["email"],
                "profileId": det_workspace_numeric_id(sender_u["uid"]),
            },
            "ipAddress": sender_ws["ip"],
            "events": [
                {
                    "type": "mail_event_type",
                    "name": "delivery",
                    "parameters": [
                        {
                            "name": "event_info",
                            "msgValue": {
                                "parameter": [
                                    {"name": "timestamp_usec", "intValue": ts_usec},
                                    {"name": "elapsed_time_usec", "intValue": "42100"},
                                    {"name": "success", "boolValue": True},
                                    {"name": "mail_event_type", "intValue": "1"},
                                ]
                            },
                        },
                        {
                            "name": "message_info",
                            "msgValue": {
                                "parameter": [
                                    {"name": "action_type", "intValue": "2"},
                                    {"name": "rfc2822_message_id", "value": msg_id},
                                    {"name": "subject", "value": subj},
                                    {"name": "payload_size", "intValue": "4820"},
                                    {"name": "is_policy_check_for_sender", "boolValue": False},
                                    {
                                        "name": "source",
                                        "msgValue": {
                                            "parameter": [
                                                {"name": "address", "value": sender_u["email"]},
                                                {"name": "from_header_address", "value": sender_u["email"]},
                                                {"name": "from_header_displayname", "value": sender_u["display_name"]},
                                                {"name": "service", "value": "gmail-ui"},
                                            ]
                                        },
                                    },
                                    {
                                        "name": "destination",
                                        "multiMessageValue": [
                                            {
                                                "parameter": [
                                                    {"name": "address", "value": rcpt_u["email"]},
                                                    {"name": "to_header_address", "value": rcpt_u["email"]},
                                                    {"name": "to_header_displayname", "value": rcpt_u["display_name"]},
                                                    {"name": "service", "value": "gmail-ui"},
                                                ]
                                            }
                                        ],
                                    },
                                ]
                            },
                        },
                    ],
                }
            ],
        }

    dt1 = t0 + timedelta(minutes=2, seconds=58)
    dt2 = t0 + timedelta(minutes=3, seconds=8)

    events.append(
        make_gmail_delivery(
            dt1,
            sec_reviewer_u,
            sec_ws,
            victim_u,
            f"Did you create service account {rogue_sa_email} in cymbal-bank-prod?",
            f"gmail1:{cycle_num}:{salt}",
        )
    )
    events.append(
        make_gmail_delivery(
            dt2,
            victim_u,
            victim_ws,
            sec_reviewer_u,
            f"Re: I did not create service account {rogue_sa_email} — disabling immediately.",
            f"gmail2:{cycle_num}:{salt}",
        )
    )
    return events


def write_rules(rules_dir: str):
    r1 = r"""rule demoverse_user_download_executable_from_macro {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Detects an executable downloaded over HTTP proxy and spawned by Microsoft Excel on a Cymbal Bank workstation, compatible with the Default PREBUILT ZSCALER_WEBPROXY and CS_EDR parsers."
    type = "alert"
    data_source = "zscaler nss, crowdstrike"
    severity = "High"
    priority = "High"
    platform = "Windows"
    mitre_attack_tactic = "Execution"
    mitre_attack_technique = "T1204.002"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $proxy_event.metadata.log_type = "ZSCALER_WEBPROXY"
    $proxy_event.metadata.event_type = "NETWORK_HTTP"
    (
      $proxy_event.target.url = /.*\.exe$/ nocase or
      $proxy_event.network.received_bytes > 102400
    )
    $proxy_event.principal.user.userid = $user
    $proxy_event.principal.user.userid != /test/ nocase

    $edr_event.metadata.log_type = "CS_EDR"
    $edr_event.metadata.event_type = "PROCESS_LAUNCH"
    $edr_event.principal.user.userid = $user
    (
      $edr_event.principal.process.file.names = /excel/ nocase or
      $edr_event.target.process.file.names = /excel/ nocase or
      $edr_event.target.process.parent_process.file.names = /excel/ nocase
    )

    $user in %cymbal_identity_directory.uid

  match:
    $user over 5m

  outcome:
    $risk_score = max(85)
    $mitre_attack_tactic = "Execution"
    $mitre_attack_technique = "User Execution: Malicious File"
    $mitre_attack_technique_id = "T1204.002"
    $principal_hostname = array_distinct($edr_event.principal.hostname)
    $target_process_pid = array_distinct($edr_event.target.process.pid)
    $target_process_command_line = array_distinct($edr_event.target.process.command_line)
    $target_process_file_sha256 = array_distinct($edr_event.target.process.file.sha256)
    $target_process_file_full_path = array_distinct($edr_event.target.process.file.full_path)
    $target_url = array_distinct($proxy_event.target.url)

  condition:
    $proxy_event and $edr_event
}
"""

    r2 = r"""rule demoverse_edr_macro_dropper_chrome_credential_access {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Detects a Microsoft Excel macro-spawned binary performing C2 DNS requests to manygoodnews.com and opening the Google Chrome Login Data credential store on a Cymbal Bank workstation."
    severity = "High"
    priority = "High"
    mitre_attack_tactic = "Execution, Credential Access, Command and Control"
    mitre_attack_technique = "T1204.002, T1555.003, T1071.004"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $launch.metadata.log_type = "CS_EDR"
    $launch.metadata.event_type = "PROCESS_LAUNCH"
    $launch.principal.hostname = $hostname
    $launch.principal.user.userid = $user
    (
      $launch.principal.process.file.names = /excel/ nocase or
      $launch.target.process.file.names = /excel/ nocase
    )
    $launch.target.process.command_line = /\\Downloads\\.*\.exe/ nocase

    $cred.metadata.log_type = "CS_EDR"
    $cred.metadata.event_type = "FILE_OPEN"
    $cred.principal.hostname = $hostname
    $cred.target.file.full_path = /\\Google\\Chrome\\User Data\\Default\\Login Data$/ nocase
    $cred.metadata.event_timestamp.seconds >= $launch.metadata.event_timestamp.seconds

    $hostname in %cymbal_asset_criticality.hostname

  match:
    $hostname, $user over 15m

  outcome:
    $risk_score = max(90)
    $dropped_executables = array_distinct($launch.target.process.command_line)
    $dropped_sha256 = array_distinct($launch.target.process.file.sha256)
    $credential_store_paths = array_distinct($cred.target.file.full_path)

  condition:
    $launch and $cred
}
"""

    r3 = r"""rule demoverse_endpoint_to_gcp_rogue_service_account_killchain {
  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "Multi-source composite detection correlating CrowdStrike EDR Excel macro dropper execution on a Cymbal Bank workstation with subsequent unauthorized Google Cloud IAM CreateServiceAccount activity from the same workstation IP."
    severity = "Critical"
    priority = "High"
    mitre_attack_tactic = "Execution, Credential Access, Persistence"
    mitre_attack_technique = "T1204.002, T1555.003, T1136.003"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $edr.metadata.log_type = "CS_EDR"
    $edr.metadata.event_type = "PROCESS_LAUNCH"
    $edr.principal.hostname = $hostname
    $edr.principal.ip = $host_ip
    $edr.target.process.command_line = /\\Downloads\\.*\.exe/ nocase

    $gcp.metadata.log_type = "GCP_CLOUDAUDIT"
    $gcp.metadata.product_event_type = "google.iam.admin.v1.CreateServiceAccount"
    $gcp.principal.ip = $host_ip
    $gcp.metadata.event_timestamp.seconds >= $edr.metadata.event_timestamp.seconds

    $hostname in %cymbal_asset_criticality.hostname

  match:
    $hostname, $host_ip over 15m

  outcome:
    $risk_score = max(95)
    $endpoint_user = array_distinct($edr.principal.user.userid)
    $dropped_binary_sha256 = array_distinct($edr.target.process.file.sha256)
    $gcp_principal_email = array_distinct($gcp.principal.user.email_addresses)
    $created_service_account = array_distinct($gcp.target.resource.name)

  condition:
    $edr and $gcp
}
"""

    with open(os.path.join(rules_dir, "demoverse_user_download_executable_from_macro.yaral"), "w", encoding="utf-8") as f:
        f.write(r1)
    with open(os.path.join(rules_dir, "demoverse_edr_macro_dropper_chrome_credential_access.yaral"), "w", encoding="utf-8") as f:
        f.write(r2)
    with open(os.path.join(rules_dir, "demoverse_endpoint_to_gcp_rogue_service_account_killchain.yaral"), "w", encoding="utf-8") as f:
        f.write(r3)


def compile_cycle(cycle_num: int, base_dt: datetime, registry: dict, out_root: str):
    salt = hashlib.sha256(f"EDR_DETECTION:cycle_{cycle_num:02d}".encode("utf-8")).hexdigest()[:6].upper()
    users = registry["users"]
    workstations = registry["workstations"]
    business_units = registry["business_units"]
    risk_pool = registry["role_pools"]["bank_risk_ops"]

    # Rotate victim across indices 3 and 4 of bank_risk_ops (kim.s on cycle 1, kiran.t on cycle 2)
    victim_idx = 3 + ((cycle_num - 1) % 2)
    victim_uid = risk_pool[victim_idx]
    victim_u = users[victim_uid]
    victim_ws = workstations[victim_u["primary_workstation"]]

    # Select 3 clean peer risk analysts from bank_risk_ops (indices 5, 6, 7: lee.v, lucian.w, luka.z)
    peer_uids = [risk_pool[5], risk_pool[6], risk_pool[7]]
    peer_analysts = [users[u_id] for u_id in peer_uids]
    peer_pairs = [(workstations[pu["primary_workstation"]], pu) for pu in peer_analysts]
    all_ws_pairs = [(victim_ws, victim_u)] + peer_pairs

    active_users_map = {}
    for u in [victim_u] + peer_analysts:
        active_users_map[u["uid"]] = u
        mgr_uid = u.get("manager")
        while mgr_uid and mgr_uid in users:
            mgr_u = users[mgr_uid]
            active_users_map[mgr_u["uid"]] = mgr_u
            mgr_uid = mgr_u.get("manager")
    active_users = list(active_users_map.values())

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
        for ws, owner_u in all_ws_pairs:
            f.write(json.dumps(build_windows_ad_computer_record(ws, owner_u, business_units)) + "\n")

    udm_records = build_udm_entities(active_users, all_ws_pairs, business_units, ent_ts)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r) + "\n")

    dhcp_lines = build_windows_dhcp_events(all_ws_pairs, base_dt, cycle_num)
    winevt_lines = build_winevtlog_events(all_ws_pairs, base_dt, cycle_num)
    tanium_events = build_tanium_th_events(all_ws_pairs, base_dt)
    zscaler_lines = build_zscaler_webproxy_events(victim_u, victim_ws, peer_pairs, base_dt, cycle_num, salt)
    cs_events, salted_sha256 = build_cs_edr_events(victim_u, victim_ws, peer_pairs, base_dt, cycle_num, salt)
    gcp_events, rogue_sa_email = build_gcp_cloudaudit_events(victim_u, victim_ws, base_dt, cycle_num, salt)
    gmail_events = build_workspace_gmail_events(
        victim_u, peer_analysts[0], victim_ws, peer_pairs[0][0], base_dt, cycle_num, salt, rogue_sa_email
    )

    with open(os.path.join(evt_dir, "WINDOWS_DHCP.log"), "w", encoding="utf-8") as f:
        for l in dhcp_lines:
            f.write(l + "\n")

    with open(os.path.join(evt_dir, "WINEVTLOG.log"), "w", encoding="utf-8") as f:
        for l in winevt_lines:
            f.write(l + "\n")

    with open(os.path.join(evt_dir, "TANIUM_TH.log"), "w", encoding="utf-8") as f:
        for ev in tanium_events:
            f.write(json.dumps(ev) + "\n")

    with open(os.path.join(evt_dir, "ZSCALER_WEBPROXY.log"), "w", encoding="utf-8") as f:
        for l in zscaler_lines:
            f.write(l + "\n")

    with open(os.path.join(evt_dir, "CS_EDR.log"), "w", encoding="utf-8") as f:
        for ev in cs_events:
            f.write(json.dumps(ev) + "\n")

    with open(os.path.join(evt_dir, "GCP_CLOUDAUDIT.log"), "w", encoding="utf-8") as f:
        for ev in gcp_events:
            f.write(json.dumps(ev) + "\n")

    with open(os.path.join(evt_dir, "WORKSPACE_ACTIVITY.log"), "w", encoding="utf-8") as f:
        for ev in gmail_events:
            f.write(json.dumps(ev) + "\n")

    write_rules(rules_dir)

    manifest = {
        "use_case_id": "EDR_DETECTION",
        "legacy_folder": "Demo/EDR - Detection",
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
        "indicators": {
            "gti_sha256": GTI_MALWARE_SHA256,
            "salted_sha256": salted_sha256,
            "c2_domain": GTI_MALWARE_DOMAIN,
            "c2_ip": GTI_MALWARE_IP,
            "rogue_service_account": rogue_sa_email,
        },
        "record_counts": {
            "CS_EDR": len(cs_events),
            "ZSCALER_WEBPROXY": len(zscaler_lines),
            "WINDOWS_DHCP": len(dhcp_lines),
            "TANIUM_TH": len(tanium_events),
            "WINEVTLOG": len(winevt_lines),
            "GCP_CLOUDAUDIT": len(gcp_events),
            "WORKSPACE_ACTIVITY": len(gmail_events),
            "UDM_ENTITY_CONTEXT": len(udm_records),
        },
    }
    with open(os.path.join(cycle_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(
        f"Compiled EDR_DETECTION cycle_{cycle_num:02d} (salt={salt}): "
        f"victim={victim_u['email']} on {victim_ws['hostname']} ({victim_ws['ip']}) | "
        f"CS_EDR={len(cs_events)}, ZSCALER={len(zscaler_lines)}, GCP_CLOUDAUDIT={len(gcp_events)}, WORKSPACE_ACTIVITY={len(gmail_events)}"
    )


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        registry = json.load(f)

    out_root = os.path.join(PROTO_DIR, "dist", "use_cases", "EDR_DETECTION")
    c1_dt = datetime(2026, 3, 5, 14, 0, 0, tzinfo=timezone.utc)
    c2_dt = c1_dt + timedelta(days=17)

    compile_cycle(1, c1_dt, registry, out_root)
    compile_cycle(2, c2_dt, registry, out_root)


if __name__ == "__main__":
    main()
