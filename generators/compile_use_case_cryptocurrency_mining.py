#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 10 (CRYPTOCURRENCY_MINING) against Cymbal Group v1 entities."""

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
LEGACY_DIR = "./content/Demo/Cryptocurrency Mining YARA Rule"

GTI_MINER_SHA256 = "A605570555620CEA6D6BE211520525FC95A30961661780DA4CC4BAFE9864F394"
GTI_MINER_MD5 = "21CFFAA7F9BF224CE75E264BFB16DD0D"
GTI_DRIVER_SHA256 = "64E8F9AC44B88F8D10BFFCB787F071FD992187E237B42EEF4506E609B7221A4D"
GTI_DRIVER_MD5 = "674C975F6DD27FEBC96EF0E08E52B4C2"
GTI_DRIVER_IMPHASH = "6FCBC62DDC88D9AF68D71E113F9734E4"

ATTACKER_RDP_IP = "198.51.100.214"


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fmt_iso_nano(dt: datetime, nanos: int = 157652000) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def fmt_sysmon_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def local_win_sid_for_user(uid: str) -> str:
    rid = 1100 + int(hashlib.sha256(f"local_sid:{uid}".encode("utf-8")).hexdigest()[:4], 16) % 800
    return f"S-1-5-21-3910284712-1849201844-771294012-{rid}"


def build_gcp_compute_context_record(
    asset: dict,
    bu: dict,
    creation_iso: str,
    start_iso: str,
    org_id: str = "65929162616",
) -> dict:
    proj_id = bu["gcp_project_id"]
    proj_num = bu["gcp_project_number"]
    vpc_name = bu["gcp_vpc_name"]
    subnet_name = bu["gcp_subnetwork_name"]
    hostname = asset["hostname"]
    nic = {
        "fingerprint": "1pRpvzc7FGI=",
        "name": "nic0",
        "network": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/global/networks/{vpc_name}",
        "networkIP": asset["ip"],
        "stackType": "IPV4_ONLY",
        "subnetwork": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/regions/us-central1/subnetworks/{subnet_name}",
    }
    if asset.get("nat_ip"):
        nic["accessConfigs"] = [
            {
                "name": "External NAT",
                "natIP": asset["nat_ip"],
                "networkTier": "PREMIUM",
                "type": "ONE_TO_ONE_NAT",
            }
        ]
    sa_list = []
    if asset.get("attached_service_account"):
        sa_list.append(
            {
                "email": asset["attached_service_account"],
                "scopes": [
                    "https://www.googleapis.com/auth/devstorage.read_only",
                    "https://www.googleapis.com/auth/logging.write",
                    "https://www.googleapis.com/auth/monitoring.write",
                    "https://www.googleapis.com/auth/servicecontrol",
                    "https://www.googleapis.com/auth/service.management.readonly",
                    "https://www.googleapis.com/auth/trace.append",
                ],
            }
        )
    return {
        "name": f"//compute.googleapis.com/projects/{proj_id}/zones/us-central1-a/instances/{hostname}",
        "assetType": "compute.googleapis.com/Instance",
        "resource": {
            "version": "v1",
            "discoveryDocumentUri": "https://www.googleapis.com/discovery/v1/apis/compute/v1/rest",
            "discoveryName": "Instance",
            "parent": f"//cloudresourcemanager.googleapis.com/projects/{proj_num}",
            "data": {
                "allocationAffinity": {"consumeAllocationType": "ANY_ALLOCATION"},
                "canIpForward": False,
                "confidentialInstanceConfig": {"enableConfidentialCompute": False},
                "cpuPlatform": "Intel Broadwell",
                "creationTimestamp": creation_iso,
                "deletionProtection": False,
                "description": asset["role"],
                "disks": [
                    {
                        "architecture": "X86_64",
                        "autoDelete": True,
                        "boot": True,
                        "deviceName": hostname,
                        "diskSizeGb": "50",
                        "guestOsFeatures": [
                            {"type": "MULTI_IP_SUBNET"},
                            {"type": "UEFI_COMPATIBLE"},
                            {"type": "VIRTIO_SCSI_MULTIQUEUE"},
                            {"type": "GVNIC"},
                            {"type": "WINDOWS"},
                        ],
                        "index": 0,
                        "interface": "SCSI",
                        "licenses": [
                            f"https://www.googleapis.com/compute/v1/{proj_id}/global/licenses/windows-server-2022-dc"
                        ],
                        "mode": "READ_WRITE",
                        "source": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a/disks/{hostname}",
                        "type": "PERSISTENT",
                    }
                ],
                "displayDevice": {"enableDisplay": False},
                "fingerprint": "JSisa2K0zuM=",
                "id": asset["gcp_instance_id"],
                "keyRevocationActionType": "NONE_ON_KEY_REVOCATION",
                "labelFingerprint": "42WmSpB8rSM=",
                "lastStartTimestamp": start_iso,
                "machineType": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a/machineTypes/e2-standard-4",
                "metadata": {"items": [{"key": "enable-oslogin", "value": "true"}]},
                "name": hostname,
                "networkInterfaces": [nic],
                "reservationAffinity": {"consumeReservationType": "ANY_ALLOCATION"},
                "resourceStatus": {},
                "scheduling": {
                    "automaticRestart": True,
                    "onHostMaintenance": "MIGRATE",
                    "preemptible": False,
                    "provisioningModel": "STANDARD",
                },
                "selfLink": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a/instances/{hostname}",
                "serviceAccounts": sa_list,
                "shieldedInstanceConfig": {
                    "enableIntegrityMonitoring": True,
                    "enableSecureBoot": True,
                    "enableVtpm": True,
                },
                "shieldedInstanceIntegrityPolicy": {"updateAutoLearnPolicy": True},
                "startRestricted": False,
                "status": "RUNNING",
                "tags": {"fingerprint": "6smc4R4d39I=", "items": ["fintech-win-server", "https-server"]},
                "zone": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a",
            },
        },
        "ancestors": [f"projects/{proj_num}", f"organizations/{org_id}"],
    }


def build_gcp_iam_context_record(sa: dict, bu: dict, ts_iso: str, org_id: str = "65929162616") -> dict:
    proj_id = bu["gcp_project_id"]
    proj_num = bu["gcp_project_number"]
    uid = sa["unique_id"]
    email = sa["principal_id"]
    return {
        "name": f"//iam.googleapis.com/projects/{proj_id}/serviceAccounts/{uid}",
        "assetType": "iam.googleapis.com/ServiceAccount",
        "resource": {
            "version": "v1",
            "discoveryDocumentUri": "https://iam.googleapis.com/$discovery/rest",
            "discoveryName": "ServiceAccount",
            "parent": f"//cloudresourcemanager.googleapis.com/projects/{proj_num}",
            "data": {
                "displayName": sa["display_name"],
                "email": email,
                "name": f"projects/{proj_id}/serviceAccounts/{email}",
                "oauth2ClientId": uid,
                "projectId": proj_id,
                "uniqueId": uid,
            },
        },
        "ancestors": [f"projects/{proj_num}", f"organizations/{org_id}"],
        "timestamp": ts_iso,
    }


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


def build_udm_entities(
    gce_assets: list,
    active_ws: list,
    active_users: list,
    service_accounts: list,
    ts_iso: str,
) -> list:
    ns = "cymbal-fintech"
    records = []
    for asset in gce_assets:
        ips = [asset["ip"]]
        if asset.get("nat_ip"):
            ips.append(asset["nat_ip"])
        h_hash = hashlib.sha256(asset["hostname"].encode("utf-8")).hexdigest()
        mac = f"02:42:{h_hash[0:2]}:{h_hash[2:4]}:{h_hash[4:6]}:{h_hash[6:8]}"
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "Google Cloud Platform",
                    "product_name": "Compute Engine Inventory",
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "asset": {
                        "hostname": asset["hostname"],
                        "asset_id": f"GCE:{asset['gcp_instance_id']}",
                        "product_object_id": asset["hostname"],
                        "ip": ips,
                        "mac": [mac],
                        "platform_software": {
                            "platform": "WINDOWS",
                            "platform_version": asset["os"],
                        },
                    },
                    "domain": {"name": asset["fqdn"]},
                },
            }
        )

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
        win_sid = u.get("ad_sid") or local_win_sid_for_user(u["uid"])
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
                        "windows_sid": win_sid,
                        "product_object_id": u["okta_id"],
                    }
                },
            }
        )

    for sa in service_accounts:
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "USER",
                    "vendor_name": "Google",
                    "product_name": "GCP IAM",
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "user": {
                        "userid": sa["principal_id"],
                        "user_display_name": sa["display_name"],
                        "email_addresses": [sa["principal_id"]],
                        "product_object_id": sa["unique_id"],
                        "title": sa["type"],
                        "department": [sa["business_unit"]],
                    }
                },
            }
        )

    return records


def build_sysmon_events(
    t0: datetime,
    primary_vm: dict,
    secondary_vm: dict,
    peer_vm: dict,
    primary_u: dict,
    secondary_u: dict,
    peer_u: dict,
    salt: str,
) -> list:
    p_host = primary_vm["hostname"]
    s_host = secondary_vm["hostname"]
    peer_host = peer_vm["hostname"]

    p_uid = primary_u["uid"]
    s_uid = secondary_u["uid"]
    peer_uid = peer_u["uid"]

    miner_exe = f"C:\\ProgramData\\CymbalBuildCache\\xmrig_worker_{salt.lower()}.exe"
    miner_dir = "C:\\ProgramData\\CymbalBuildCache\\"
    miner_cmd = f'"{miner_exe}" --donate-level 1 -o stratum+tcp://xmr-pool.example.net:3333 -u 44AFFq5kSiGBoZ_{salt} -p {p_host} --background'
    driver_sys = f"C:\\Windows\\System32\\drivers\\WinRing0x64_{salt.lower()}.sys"
    svc_name = f"WinRing0_{salt}"
    run_val_name = f"CymbalBuildSync_{salt}"

    sec_miner_sha = hashlib.sha256(f"sec_miner:{salt}:{s_host}".encode("utf-8")).hexdigest().upper()
    sec_miner_md5 = hashlib.md5(f"sec_miner:{salt}:{s_host}".encode("utf-8")).hexdigest().upper()

    events = []

    def add_xml(dt: datetime, xml_str: str):
        events.append((dt, xml_str))

    # 1. Baseline TrustedInstaller on primary VM (t0 + 1m00s)
    dt1 = t0 + timedelta(minutes=1)
    add_xml(
        dt1,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt1, 159636900)}"/><EventRecordID>1366128</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt1)}</Data><Data Name="ProcessGuid">{{C784477D-AB1F-650C-2506-000000004400}}</Data><Data Name="ProcessId">7508</Data><Data Name="Image">C:\\Windows\\servicing\\TrustedInstaller.exe</Data><Data Name="FileVersion">10.0.20348.1 (WinBuild.160101.0800)</Data><Data Name="Description">Windows Modules Installer</Data><Data Name="Product">Microsoft Windows Operating System</Data><Data Name="Company">Microsoft Corporation</Data><Data Name="OriginalFileName">TrustedInstaller.exe</Data><Data Name="CommandLine">C:\\Windows\\servicing\\TrustedInstaller.exe</Data><Data Name="CurrentDirectory">C:\\Windows\\system32\\</Data><Data Name="User">NT AUTHORITY\\SYSTEM</Data><Data Name="LogonGuid">{{C784477D-53E5-647F-E703-000000000000}}</Data><Data Name="LogonId">0x3e7</Data><Data Name="TerminalSessionId">0</Data><Data Name="IntegrityLevel">System</Data><Data Name="Hashes">MD5=F193CA337A2F8DD29750239B62A76EE0,SHA256=37E724BAED587BA290B45945C6574EE097995451B4D5C290B53C163738C9E46B,IMPHASH=3AEE8CBB2A9EB7D05B439075C03D0514</Data><Data Name="ParentProcessGuid">{{C784477D-53E5-647F-0B00-000000004400}}</Data><Data Name="ParentProcessId">652</Data><Data Name="ParentImage">C:\\Windows\\System32\\services.exe</Data><Data Name="ParentCommandLine">C:\\Windows\\system32\\services.exe</Data></EventData></Event>',
    )

    # 2. Baseline clean build script on peer VM cym-fin-sql01 by peer SRE izumi.n (t0 + 2m15s)
    dt2 = t0 + timedelta(minutes=2, seconds=15)
    add_xml(
        dt2,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt2, 412000100)}"/><EventRecordID>1366130</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{peer_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt2)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004402}}</Data><Data Name="ProcessId">5120</Data><Data Name="Image">C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\sqlcmd.exe</Data><Data Name="FileVersion">2019.150.2000.5</Data><Data Name="Description">SQLCMD Command Line Tool</Data><Data Name="Product">Microsoft SQL Server</Data><Data Name="Company">Microsoft Corporation</Data><Data Name="OriginalFileName">SQLCMD.EXE</Data><Data Name="CommandLine">"C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\sqlcmd.exe" -S {peer_host} -E -Q "SELECT @@VERSION"</Data><Data Name="CurrentDirectory">C:\\Users\\{peer_uid}\\</Data><Data Name="User">{peer_host}\\{peer_uid}</Data><Data Name="LogonGuid">{{C784477D-53EB-647F-1CC4-030000000003}}</Data><Data Name="LogonId">0x3c43c</Data><Data Name="TerminalSessionId">1</Data><Data Name="IntegrityLevel">Medium</Data><Data Name="Hashes">MD5=9B11C3B7230CF8CEC1E9684A50DE2034,SHA256=8811C3B7230CF8CEC1E9684A50DE2034BAA3E5E0C7BE564989F279DB3C90AF11,IMPHASH=3D5CD6C20EFE6C9F06340B40DDAA8FB0</Data><Data Name="ParentProcessGuid">{{C784477D-53EC-647F-6B00-000000004401}}</Data><Data Name="ParentProcessId">4886</Data><Data Name="ParentImage">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data><Data Name="ParentCommandLine">powershell.exe -NoProfile</Data></EventData></Event>',
    )

    # 3. Primary VM XMRig cryptominer process launch with GTI SHA256 (t0 + 6m01s)
    dt3 = t0 + timedelta(minutes=6, seconds=1, milliseconds=498)
    add_xml(
        dt3,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt3, 616483700)}"/><EventRecordID>1366168</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt3)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004400}}</Data><Data Name="ProcessId">7336</Data><Data Name="Image">{miner_exe}</Data><Data Name="FileVersion">-</Data><Data Name="Description">-</Data><Data Name="Product">-</Data><Data Name="Company">-</Data><Data Name="OriginalFileName">xmrig.exe</Data><Data Name="CommandLine">{miner_cmd}</Data><Data Name="CurrentDirectory">{miner_dir}</Data><Data Name="User">{p_host}\\{p_uid}</Data><Data Name="LogonGuid">{{C784477D-53EB-647F-1CC4-030000000000}}</Data><Data Name="LogonId">0x3c41c</Data><Data Name="TerminalSessionId">1</Data><Data Name="IntegrityLevel">High</Data><Data Name="Hashes">MD5={GTI_MINER_MD5},SHA256={GTI_MINER_SHA256},IMPHASH=00000000000000000000000000000000</Data><Data Name="ParentProcessGuid">{{C784477D-53EC-647F-6B00-000000004400}}</Data><Data Name="ParentProcessId">4888</Data><Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data><Data Name="ParentCommandLine">cmd.exe /c "{miner_exe}"</Data></EventData></Event>',
    )

    # 4. Primary VM Registry Run Key Persistence (EventID 13) by cryptominer (t0 + 6m08s)
    dt4 = t0 + timedelta(minutes=6, seconds=8, milliseconds=265)
    add_xml(
        dt4,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt4, 265410600)}"/><EventRecordID>1366169</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">T1547.001</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt4)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004400}}</Data><Data Name="ProcessId">7336</Data><Data Name="Image">{miner_exe}</Data><Data Name="TargetObject">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{run_val_name}</Data><Data Name="Details">{miner_cmd}</Data><Data Name="CommandLine">reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v "{run_val_name}" /t REG_SZ /d "{miner_exe} --background" /f</Data></EventData></Event>',
    )

    # 5. Primary VM Registry Service Start modification for WinRing0 kernel driver (t0 + 6m20s)
    dt5 = t0 + timedelta(minutes=6, seconds=20, milliseconds=968)
    add_xml(
        dt5,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt5, 974358300)}"/><EventRecordID>1366170</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">T1031,T1050</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt5)}</Data><Data Name="ProcessGuid">{{C784477D-53E5-647F-0B00-000000004400}}</Data><Data Name="ProcessId">652</Data><Data Name="Image">C:\\Windows\\system32\\services.exe</Data><Data Name="TargetObject">HKLM\\System\\CurrentControlSet\\Services\\{svc_name}\\Start</Data><Data Name="Details">DWORD (0x00000002)</Data></EventData></Event>',
    )

    # 6. Primary VM Unsigned WinRing0 Driver Load (EventID 6) with GTI SHA256 (t0 + 6m21s)
    dt6 = t0 + timedelta(minutes=6, seconds=21, milliseconds=52)
    add_xml(
        dt6,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>6</EventID><Version>4</Version><Level>4</Level><Task>6</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt6, 52567600)}"/><EventRecordID>1366171</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3044"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt6)}</Data><Data Name="ImageLoaded">{driver_sys}</Data><Data Name="Hashes">MD5={GTI_DRIVER_MD5},SHA256={GTI_DRIVER_SHA256},IMPHASH={GTI_DRIVER_IMPHASH}</Data><Data Name="Signed">false</Data><Data Name="Signature">-</Data><Data Name="SignatureStatus">Unavailable</Data></EventData></Event>',
    )

    # 7 & 8. Defender MpKsl service registry entries (t0 + 6m21.6s)
    dt7 = t0 + timedelta(minutes=6, seconds=21, milliseconds=624)
    add_xml(
        dt7,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt7, 631819400)}"/><EventRecordID>1366172</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">T1031,T1050</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt7)}</Data><Data Name="ProcessGuid">{{C784477D-53E5-647F-0B00-000000004400}}</Data><Data Name="ProcessId">652</Data><Data Name="Image">C:\\Windows\\system32\\services.exe</Data><Data Name="TargetObject">HKLM\\System\\CurrentControlSet\\Services\\MpKsl7b5c3944\\Start</Data><Data Name="Details">DWORD (0x00000003)</Data></EventData></Event>',
    )
    dt8 = t0 + timedelta(minutes=6, seconds=21, milliseconds=628)
    add_xml(
        dt8,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt8, 631895500)}"/><EventRecordID>1366173</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">T1031,T1050</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt8)}</Data><Data Name="ProcessGuid">{{C784477D-53E5-647F-0B00-000000004400}}</Data><Data Name="ProcessId">652</Data><Data Name="Image">C:\\Windows\\system32\\services.exe</Data><Data Name="TargetObject">HKLM\\System\\CurrentControlSet\\Services\\MpKsl7b5c3944\\ImagePath</Data><Data Name="Details">\\??\\C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{{FB98DDB0-12A6-4219-939B-AA32BC351C9C}}\\MpKslDrv.sys</Data></EventData></Event>',
    )

    # 9. Defender MpCmdRun (t0 + 6m26s)
    dt9 = t0 + timedelta(minutes=6, seconds=26, milliseconds=83)
    add_xml(
        dt9,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt9, 84446200)}"/><EventRecordID>1366177</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt9)}</Data><Data Name="ProcessGuid">{{C784477D-0D9A-650D-2906-000000004400}}</Data><Data Name="ProcessId">8124</Data><Data Name="Image">C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2102.4-0\\MpCmdRun.exe</Data><Data Name="FileVersion">4.18.2102.4 (WinBuild.160101.0800)</Data><Data Name="Description">Microsoft Malware Protection Command Line Utility</Data><Data Name="Product">Microsoft Windows Operating System</Data><Data Name="Company">Microsoft Corporation</Data><Data Name="OriginalFileName">MpCmdRun.exe</Data><Data Name="CommandLine">"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2102.4-0\\MpCmdRun.exe" GetDeviceTicket -AccessKey 8FA53228-610B-D03A-4003-4B0CD83F4202 </Data><Data Name="CurrentDirectory">C:\\Windows\\system32\\</Data><Data Name="User">NT AUTHORITY\\NETWORK SERVICE</Data><Data Name="LogonGuid">{{C784477D-53E5-647F-E403-000000000000}}</Data><Data Name="LogonId">0x3e4</Data><Data Name="TerminalSessionId">0</Data><Data Name="IntegrityLevel">System</Data><Data Name="Hashes">MD5=F2E5F64CABA5341D1942BB7EB2287436,SHA256=1511C3B7230CF8CEC1E9684A50DE2034BAA3E5E0C7BE564989F279DB3C90AF53,IMPHASH=3D5CD6C20EFE6C9F06340B40DDAA8FB0</Data><Data Name="ParentProcessGuid">{{C784477D-53E6-647F-3C00-000000004400}}</Data><Data Name="ParentProcessId">2348</Data><Data Name="ParentImage">C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2102.4-0\\MsMpEng.exe</Data><Data Name="ParentCommandLine">"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2102.4-0\\MsMpEng.exe"</Data></EventData></Event>',
    )

    # 10 & 11. Cryptominer CPU priority & power throttling registry tweaks (t0 + 6m29s)
    dt10 = t0 + timedelta(minutes=6, seconds=29, milliseconds=265)
    add_xml(
        dt10,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt10, 275410600)}"/><EventRecordID>1366178</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt10)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004400}}</Data><Data Name="ProcessId">7336</Data><Data Name="Image">{miner_exe}</Data><Data Name="TargetObject">HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power\\PowerThrottling\\PowerThrottlingOff</Data><Data Name="Details">DWORD (0x00000001)</Data></EventData></Event>',
    )
    dt11 = t0 + timedelta(minutes=6, seconds=29, milliseconds=270)
    add_xml(
        dt11,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt11, 275521500)}"/><EventRecordID>1366179</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="EventType">SetValue</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt11)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004400}}</Data><Data Name="ProcessId">7336</Data><Data Name="Image">{miner_exe}</Data><Data Name="TargetObject">HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\xmrig_worker_{salt.lower()}.exe\\PerfOptions\\CpuPriorityClass</Data><Data Name="Details">DWORD (0x00000003)</Data></EventData></Event>',
    )

    # 12. CreateRemoteThread EventID 8 (t0 + 6m32s)
    dt12 = t0 + timedelta(minutes=6, seconds=32, milliseconds=171)
    add_xml(
        dt12,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>8</EventID><Version>2</Version><Level>4</Level><Task>8</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt12, 177511200)}"/><EventRecordID>1366181</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{p_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt12)}</Data><Data Name="SourceProcessGuid">{{C784477D-53E6-647F-3C00-000000004400}}</Data><Data Name="SourceProcessId">2348</Data><Data Name="SourceImage">C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2102.4-0\\MsMpEng.exe</Data><Data Name="TargetProcessGuid">{{C784477D-0D9E-650D-2A06-000000004400}}</Data><Data Name="TargetProcessId">7336</Data><Data Name="TargetImage">{miner_exe}</Data><Data Name="NewThreadId">7380</Data><Data Name="StartAddress">0x00007FF6D7830730</Data><Data Name="StartModule">-</Data><Data Name="StartFunction">-</Data></EventData></Event>',
    )

    # 13. Secondary VM lateral cryptominer staging with salted SHA-256 (t0 + 9m15s)
    dt13 = t0 + timedelta(minutes=9, seconds=15, milliseconds=498)
    add_xml(
        dt13,
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Guid="{{5770385F-C22A-43E0-BF4C-06F5698FFBD9}}" Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{fmt_iso_nano(dt13, 616483700)}"/><EventRecordID>1366182</EventRecordID><Correlation/><Execution ProcessID="2292" ThreadID="3012"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{s_host}</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">{fmt_sysmon_utc(dt13)}</Data><Data Name="ProcessGuid">{{C784477D-0D9E-650D-2A06-000000004401}}</Data><Data Name="ProcessId">7337</Data><Data Name="Image">{miner_exe}</Data><Data Name="FileVersion">-</Data><Data Name="Description">-</Data><Data Name="Product">-</Data><Data Name="Company">-</Data><Data Name="OriginalFileName">xmrig.exe</Data><Data Name="CommandLine">"{miner_exe}" --donate-level 1 -o stratum+tcp://xmr-pool.example.net:3333 -u 44AFFq5kSiGBoZ_{salt} -p {s_host} --background</Data><Data Name="CurrentDirectory">{miner_dir}</Data><Data Name="User">{s_host}\\{s_uid}</Data><Data Name="LogonGuid">{{C784477D-53EB-647F-1CC4-030000000002}}</Data><Data Name="LogonId">0x3c42c</Data><Data Name="TerminalSessionId">1</Data><Data Name="IntegrityLevel">High</Data><Data Name="Hashes">MD5={sec_miner_md5},SHA256={sec_miner_sha},IMPHASH=00000000000000000000000000000000</Data><Data Name="ParentProcessGuid">{{C784477D-53EC-647F-6B00-000000004410}}</Data><Data Name="ParentProcessId">4887</Data><Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data><Data Name="ParentCommandLine">cmd.exe /c "{miner_exe}"</Data></EventData></Event>',
    )

    events.sort(key=lambda x: x[0])
    return [x[1] for x in events]


def build_winevtlog_events(
    t0: datetime,
    primary_vm: dict,
    primary_u: dict,
    salt: str,
) -> list:
    p_host = primary_vm["hostname"]
    p_uid = primary_u["uid"]
    p_sid = local_win_sid_for_user(p_uid)
    svc_name = f"WinRing0_{salt}"
    driver_nt_path = f"\\Device\\HarddiskVolume4\\Windows\\System32\\drivers\\WinRing0x64_{salt.lower()}.sys"
    driver_dos_path = f"C:\\Windows\\System32\\drivers\\WinRing0x64_{salt.lower()}.sys"

    with open(os.path.join(LEGACY_DIR, "EVENTS", "WINEVTLOG.log"), "r", encoding="utf-8") as f:
        legacy_lines = [l.strip() for l in f if l.strip()]

    out_events = []

    # 1. Initial NTLM network login (EventID 4624 JSON format at t0 + 5m39s)
    dt_login = t0 + timedelta(minutes=5, seconds=39)
    ep_login = int(dt_login.timestamp())
    login_msg = (
        "An account was successfully logged on.\r\n\r\n"
        "Subject:\r\n\tSecurity ID:\t\tS-1-0-0\r\n\tAccount Name:\t\t-\r\n\tAccount Domain:\t\t-\r\n\tLogon ID:\t\t0x0\r\n\r\n"
        "Logon Information:\r\n\tLogon Type:\t\t3\r\n\tRestricted Admin Mode:\t-\r\n\tVirtual Account:\t\tNo\r\n\tElevated Token:\t\tYes\r\n\r\n"
        "Impersonation Level:\t\tImpersonation\r\n\r\n"
        f"New Logon:\r\n\tSecurity ID:\t\t{p_sid}\r\n\tAccount Name:\t\t{p_uid}\r\n\tAccount Domain:\t\tcymbal.dev\r\n\tLogon ID:\t\t0x3c41c\r\n\tLinked Logon ID:\t\t0x0\r\n\tNetwork Account Name:\t-\r\n\tNetwork Account Domain:\t-\r\n\tLogon GUID:\t\t{{00000000-0000-0000-0000-000000000000}}\r\n\r\n"
        "Process Information:\r\n\tProcess ID:\t\t0x0\r\n\tProcess Name:\t\t-\r\n\r\n"
        f"Network Information:\r\n\tWorkstation Name:\t{p_host}\r\n\tSource Network Address:\t{ATTACKER_RDP_IP}\r\n\tSource Port:\t\t0\r\n\r\n"
        "Detailed Authentication Information:\r\n\tLogon Process:\t\tNtLmSsp \r\n\tAuthentication Package:\tNTLM\r\n\tTransited Services:\t-\r\n\tPackage Name (NTLM only):\tNTLM V2\r\n\tKey Length:\t\t128"
    )
    login_json = {
        "EventTime": ep_login,
        "Hostname": p_host,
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
        "RecordNumber": 2715933,
        "ActivityID": f"{{{det_uuid(f'act4624:{salt}').upper()}}}",
        "ProcessID": 660,
        "ThreadID": 3372,
        "Channel": "Security",
        "Message": login_msg,
        "Category": "Logon",
        "Opcode": "Info",
        "SubjectUserSid": "S-1-0-0",
        "SubjectUserName": "-",
        "SubjectDomainName": "cymbal.dev",
        "SubjectLogonId": "0x0",
        "TargetUserSid": p_sid,
        "TargetUserName": p_uid,
        "TargetDomainName": "cymbal.dev",
        "TargetLogonId": "0x3c41c",
        "LogonType": "3",
        "LogonProcessName": "NtLmSsp ",
        "AuthenticationPackageName": "NTLM",
        "WorkstationName": p_host,
        "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
        "TransmittedServices": "-",
        "LmPackageName": "NTLM V2",
        "KeyLength": "128",
        "ProcessName": "-",
        "IpAddress": ATTACKER_RDP_IP,
        "IpPort": "0",
        "ImpersonationLevel": "%%1833",
        "RestrictedAdminMode": "-",
        "TargetOutboundUserName": "-",
        "TargetOutboundDomainName": "-",
        "VirtualAccount": "%%1843",
        "TargetLinkedLogonId": "0x0",
        "ElevatedToken": "%%1842",
        "EventReceivedTime": ep_login,
        "SourceModuleName": "in_default_channels",
        "SourceModuleType": "im_msvistalog",
    }
    out_events.append((dt_login, json.dumps(login_json)))

    # Remap the 49 XML events cleanly into our 20-minute window
    for idx, raw_line in enumerate(legacy_lines[:49]):
        ts_m = re.search(r'SystemTime="([^"]+)"', raw_line)
        orig_ts = ts_m.group(1) if ts_m else "2023-12-22T05:44:20.000000000Z"
        if "T03:44:" in orig_ts:
            sec_part = float(orig_ts.split("T03:44:")[1].rstrip("Z"))
            dt_ev = t0 + timedelta(minutes=1, seconds=sec_part - 14.0)
        else:
            sec_part = float(orig_ts.split("T05:44:")[1].rstrip("Z"))
            dt_ev = t0 + timedelta(minutes=6, seconds=sec_part)

        new_sys_ts = fmt_iso_nano(dt_ev, int((dt_ev.microsecond) * 1000) + 123400)
        line = re.sub(r'SystemTime="[^"]+"', f'SystemTime="{new_sys_ts}"', raw_line)
        line = line.replace("linminer-01$", f"{p_host}$")
        line = line.replace("<Computer>linminer-01</Computer>", f"<Computer>{p_host}</Computer>")
        line = line.replace("S-1-5-21-1015118539-3749460369-599379286-1001", p_sid)
        line = line.replace("<SubjectUserName>chris</SubjectUserName>", f"<SubjectUserName>{p_uid}</SubjectUserName>")
        line = line.replace("<SubjectDomainName>cymbalfintech.com</SubjectDomainName>", "<SubjectDomainName>cymbal.dev</SubjectDomainName>")
        line = line.replace("\\Users\\chris\\", f"\\Users\\{p_uid}\\")
        line = line.replace("<Data Name=\"DeviceName\">Filetrace</Data>", f"<Data Name=\"DeviceName\">{svc_name}</Data>")
        line = line.replace(
            "\\Device\\HarddiskVolume4\\Windows\\System32\\drivers\\filetrace.sys",
            driver_nt_path,
        )
        line = line.replace(
            "\\Device\\HarddiskVolume4\\Program Files (x86)\\sandbox\\driver\\sandbox-driver.sys",
            driver_nt_path,
        )
        line = line.replace(
            '<Data Name="ServiceName">MpKsl7b5c3944</Data><Data Name="ImagePath">C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{FB98DDB0-12A6-4219-939B-AA32BC351C9C}\\MpKslDrv.sys</Data>',
            f'<Data Name="ServiceName">{svc_name}</Data><Data Name="ImagePath">{driver_dos_path}</Data>',
        )
        line = line.replace(
            "2023-10-30T07:28:31.185892100Z",
            fmt_iso_nano(t0 - timedelta(days=5), 185892100),
        )
        line = re.sub(r'(<Data Name="NewTime">)[^<]+(</Data>)', rf"\g<1>{new_sys_ts}\2", line)
        line = re.sub(r'(<Data Name="OldTime">)[^<]+(</Data>)', rf"\g<1>{new_sys_ts}\2", line)
        out_events.append((dt_ev, line))

    out_events.sort(key=lambda x: x[0])
    return [x[1] for x in out_events]


def build_scc_threat_event(
    t0: datetime,
    primary_vm: dict,
    bu: dict,
    salt: str,
    org_id: str = "65929162616",
) -> str:
    proj_id = bu["gcp_project_id"]
    proj_num = bu["gcp_project_number"]
    p_host = primary_vm["hostname"]
    source_id = "9571806398908373718"
    finding_id = hashlib.md5(f"scc_vmtd_cryptomining:{p_host}:{salt}".encode("utf-8")).hexdigest()

    dt_create = t0 + timedelta(minutes=11, seconds=40, milliseconds=596)
    dt_event = t0 + timedelta(minutes=12, seconds=24)

    record = {
        "name": f"organizations/{org_id}/sources/{source_id}/findings/{finding_id}",
        "parent": f"organizations/{org_id}/sources/{source_id}",
        "resourceName": f"//compute.googleapis.com/projects/{proj_id}/zones/us-central1-a/instances/{p_host}",
        "state": "ACTIVE",
        "category": "Execution: Cryptocurrency Mining YARA Rule",
        "securityMarks": {
            "name": f"organizations/{org_id}/sources/{source_id}/findings/{finding_id}/securityMarks"
        },
        "eventTime": fmt_iso_nano(dt_event, 869157652),
        "createTime": fmt_iso_z(dt_create),
        "severity": "HIGH",
        "canonicalName": f"projects/{proj_num}/sources/{source_id}/findings/{finding_id}",
        "mute": "UNDEFINED",
        "findingClass": "THREAT",
        "indicator": {
            "signatures": [
                {"yaraRuleSignature": {"yaraRule": "YARA_RULE1"}},
                {"yaraRuleSignature": {"yaraRule": "YARA_RULE9"}},
                {"yaraRuleSignature": {"yaraRule": "YARA_RULE10"}},
                {"yaraRuleSignature": {"yaraRule": "YARA_RULE25"}},
            ]
        },
        "mitreAttack": {"version": "9"},
        "parentDisplayName": "Virtual Machine Threat Detection",
    }
    return json.dumps(record)


def build_scc_vmtd_rule() -> str:
    return """rule demoverse_scc_vmtd_cryptocurrency_mining {
  meta:
    author = "Google Cloud Security (Cymbal Fintech Remap)"
    description = "Detects Google Cloud Security Command Center Virtual Machine Threat Detection (VMTD) cryptocurrency mining YARA rule findings on Cymbal Fintech GCE instances."
    type = "alert"
    data_source = "GCP Security Command Center"
    mitre_attack_tactic = "Resource Development, Execution"
    mitre_attack_technique = "T1496"
    mitre_attack_url = "https://attack.mitre.org/techniques/T1496/"
    mitre_attack_version = "v15.1"
    severity = "High"
    priority = "High"

  events:
    $scc.metadata.log_type = "GCP_SECURITYCENTER_THREAT"
    $scc.metadata.event_type = "GENERIC_EVENT"
    $scc.metadata.product_name = "Security Command Center"
    $scc.metadata.product_event_type = "Execution: Cryptocurrency Mining YARA Rule"
    $scc.principal.asset.product_object_id = $vm_name
    $vm_name in %cymbal_asset_criticality.hostname

  match:
    $vm_name over 30m

  outcome:
    $risk_score = max(85)
    $event_count = count_distinct($scc.metadata.id)
    $target_resource = array_distinct($scc.target.resource.name)
    $finding_description = array_distinct($scc.metadata.description)
    $severity = array_distinct($scc.security_result.severity)

  condition:
    $scc
}
"""


def build_sysmon_cryptominer_rule() -> str:
    return """rule demoverse_sysmon_cryptominer_persistence_and_driver_load {
  meta:
    author = "Google Cloud Security (Cymbal Fintech Remap)"
    description = "Correlates Windows Sysmon XMRig cryptominer process creation, CurrentVersion\\\\Run registry persistence, and unsigned WinRing0 kernel driver loading on Cymbal Fintech GCE Windows Servers."
    type = "alert"
    data_source = "Microsoft Windows Sysmon"
    mitre_attack_tactic = "Execution, Persistence, Privilege Escalation"
    mitre_attack_technique = "T1496, T1547.001, T1068"
    mitre_attack_url = "https://attack.mitre.org/techniques/T1496/"
    mitre_attack_version = "v15.1"
    severity = "High"
    priority = "High"

  events:
    $proc.metadata.log_type = "WINDOWS_SYSMON"
    $proc.metadata.event_type = "PROCESS_LAUNCH"
    $proc.principal.hostname = $hostname
    (
      $proc.target.process.file.sha256 = "a605570555620cea6d6be211520525fc95a30961661780da4cc4bafe9864f394" or
      re.regex($proc.target.process.command_line, `(?i)(xmrig|stratum\\+tcp|--donate-level)`)
    )

    $reg.metadata.log_type = "WINDOWS_SYSMON"
    $reg.metadata.event_type = "REGISTRY_MODIFICATION"
    $reg.principal.hostname = $hostname
    re.regex($reg.target.registry.registry_key, `(?i)CurrentVersion\\\\Run\\\\`)

    $drv.metadata.log_type = "WINDOWS_SYSMON"
    $drv.metadata.event_type = "PROCESS_MODULE_LOAD"
    $drv.principal.hostname = $hostname
    $drv.target.process.file.sha256 = "64e8f9ac44b88f8d10bffcb787f071fd992187e237b42eef4506e609b7221a4d"

    $hostname in %cymbal_asset_criticality.hostname

  match:
    $hostname over 30m

  outcome:
    $risk_score = max(90)
    $miner_commands = array_distinct($proc.target.process.command_line)
    $miner_sha256 = array_distinct($proc.target.process.file.sha256)
    $persistence_keys = array_distinct($reg.target.registry.registry_key)
    $driver_paths = array_distinct($drv.principal.process.file.full_path)
    $driver_sha256 = array_distinct($drv.target.process.file.sha256)

  condition:
    $proc and $reg and $drv
}
"""


def build_cross_source_killchain_rule() -> str:
    return """rule demoverse_gcp_cryptominer_and_audit_log_cleared_killchain {
  meta:
    author = "Google Cloud Security (Cymbal Fintech Remap)"
    description = "Multi-stage composite detection correlating Windows Sysmon cryptominer execution, Windows Event Log clearing (EventID 104 / 1102), and Google Cloud Security Command Center VMTD cryptocurrency mining alerts on the same Cymbal Fintech GCE instance."
    type = "alert"
    data_source = "Microsoft Windows Sysmon, Windows Event Log, GCP Security Command Center"
    mitre_attack_tactic = "Execution, Defense Evasion, Impact"
    mitre_attack_technique = "T1496, T1070.001"
    mitre_attack_url = "https://attack.mitre.org/techniques/T1070/001/"
    mitre_attack_version = "v15.1"
    severity = "Critical"
    priority = "High"

  events:
    $miner.metadata.log_type = "WINDOWS_SYSMON"
    $miner.metadata.event_type = "PROCESS_LAUNCH"
    $miner.principal.hostname = $hostname
    (
      $miner.target.process.file.sha256 = "a605570555620cea6d6be211520525fc95a30961661780da4cc4bafe9864f394" or
      re.regex($miner.target.process.command_line, `(?i)(xmrig|stratum\\+tcp|--donate-level)`)
    )

    $wipe.metadata.log_type = "WINEVTLOG"
    (
      $wipe.metadata.product_event_type = "104" or
      $wipe.metadata.product_event_type = "1102"
    )
    $wipe.principal.hostname = $hostname

    $scc.metadata.log_type = "GCP_SECURITYCENTER_THREAT"
    $scc.metadata.product_event_type = "Execution: Cryptocurrency Mining YARA Rule"
    $scc.principal.asset.product_object_id = $hostname

    $hostname in %cymbal_asset_criticality.hostname

  match:
    $hostname over 30m

  outcome:
    $risk_score = max(95)
    $compromised_user = array_distinct($wipe.principal.user.userid)
    $miner_cmd = array_distinct($miner.target.process.command_line)
    $cleared_event_ids = array_distinct($wipe.metadata.product_event_type)
    $scc_resource = array_distinct($scc.target.resource.name)

  condition:
    $miner and $wipe and $scc
}
"""


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"CRYPTOCURRENCY_MINING:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()

    bu_cfg = reg["business_units"]["cymbal-fintech"]
    infra = reg["infrastructure_assets"]
    users = reg["users"]
    ws_map = reg["workstations"]
    sas = reg["service_accounts"]

    if cycle_idx == 1:
        primary_vm = infra["cym-fin-win-build01"]
        secondary_vm = infra["CYM-FIN-WEB02"]
        primary_u = users["hao.l"]
        secondary_u = users["ira.m"]
    else:
        primary_vm = infra["CYM-FIN-WEB02"]
        secondary_vm = infra["cym-fin-win-build01"]
        primary_u = users["ira.m"]
        secondary_u = users["hao.l"]

    peer_vm = infra["cym-fin-sql01"]
    peer_u = users["izumi.n"]

    mgr_uids = ["dani.k", "taylor.j", "alex.a"]
    active_users = [primary_u, secondary_u, peer_u] + [users[m] for m in mgr_uids if m in users]
    active_ws = [ws_map[u["primary_workstation"]] for u in [primary_u, secondary_u, peer_u]]
    gce_assets = [primary_vm, secondary_vm, peer_vm]
    active_sas = [sas["sa-cicd-deployer"], sas["sa-fintech-portal"]]

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "CRYPTOCURRENCY_MINING", cycle_name)
    ent_dir = os.path.join(out_dir, "ENTITIES")
    ev_dir = os.path.join(out_dir, "EVENTS")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    entity_ts = fmt_iso_z(base_dt - timedelta(minutes=15))
    create_ts = fmt_iso_z(base_dt - timedelta(days=14))
    start_ts = fmt_iso_z(base_dt - timedelta(days=2))

    # 1. ENTITIES/GCP_COMPUTE_CONTEXT.log
    compute_path = os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log")
    with open(compute_path, "w", encoding="utf-8") as f:
        for vm in gce_assets:
            rec = build_gcp_compute_context_record(vm, bu_cfg, create_ts, start_ts)
            f.write(json.dumps(rec) + "\n")

    # 2. ENTITIES/GCP_IAM_CONTEXT.log
    iam_path = os.path.join(ent_dir, "GCP_IAM_CONTEXT.log")
    with open(iam_path, "w", encoding="utf-8") as f:
        for sa in active_sas:
            rec = build_gcp_iam_context_record(sa, bu_cfg, entity_ts)
            f.write(json.dumps(rec) + "\n")

    # 3. ENTITIES/WORKSPACE_USERS.log
    ws_users_path = os.path.join(ent_dir, "WORKSPACE_USERS.log")
    with open(ws_users_path, "w", encoding="utf-8") as f:
        for u in active_users:
            rec = build_workspace_user_record(u, users, reg["business_units"], entity_ts)
            f.write(json.dumps(rec) + "\n")

    # 4. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_ent_path = os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl")
    udm_records = build_udm_entities(gce_assets, active_ws, active_users, active_sas, entity_ts)
    with open(udm_ent_path, "w", encoding="utf-8") as f:
        for rec in udm_records:
            f.write(json.dumps(rec) + "\n")

    # 5. EVENTS/WINDOWS_SYSMON.log
    sysmon_lines = build_sysmon_events(
        base_dt,
        primary_vm,
        secondary_vm,
        peer_vm,
        primary_u,
        secondary_u,
        peer_u,
        salt,
    )
    sysmon_path = os.path.join(ev_dir, "WINDOWS_SYSMON.log")
    with open(sysmon_path, "w", encoding="utf-8") as f:
        for line in sysmon_lines:
            f.write(line + "\n")

    # 6. EVENTS/WINEVTLOG.log
    winevt_lines = build_winevtlog_events(base_dt, primary_vm, primary_u, salt)
    winevt_path = os.path.join(ev_dir, "WINEVTLOG.log")
    with open(winevt_path, "w", encoding="utf-8") as f:
        for line in winevt_lines:
            f.write(line + "\n")

    # 7. EVENTS/GCP_SECURITYCENTER_THREAT.log
    scc_line = build_scc_threat_event(base_dt, primary_vm, bu_cfg, salt)
    scc_path = os.path.join(ev_dir, "GCP_SECURITYCENTER_THREAT.log")
    with open(scc_path, "w", encoding="utf-8") as f:
        f.write(scc_line + "\n")

    # 8. rules/
    r1_name = "demoverse_scc_vmtd_cryptocurrency_mining.yaral"
    r2_name = "demoverse_sysmon_cryptominer_persistence_and_driver_load.yaral"
    r3_name = "demoverse_gcp_cryptominer_and_audit_log_cleared_killchain.yaral"
    with open(os.path.join(rules_dir, r1_name), "w", encoding="utf-8") as f:
        f.write(build_scc_vmtd_rule())
    with open(os.path.join(rules_dir, r2_name), "w", encoding="utf-8") as f:
        f.write(build_sysmon_cryptominer_rule())
    with open(os.path.join(rules_dir, r3_name), "w", encoding="utf-8") as f:
        f.write(build_cross_source_killchain_rule())

    # 9. UseCaseDefinition.json
    uc_def = {
        "use_case_id": "CRYPTOCURRENCY_MINING",
        "legacy_folder": "Demo/Cryptocurrency Mining YARA Rule",
        "business_unit": "cymbal-fintech",
        "soar_environment": "Cymbal Fintech",
        "siem_namespace": "cymbal-fintech",
        "cycle": cycle_name,
        "cycle_salt": salt,
        "primary_compromised_vm": primary_vm["hostname"],
        "primary_compromised_vm_ip": primary_vm["ip"],
        "primary_compromised_user": primary_u["email"],
        "secondary_compromised_vm": secondary_vm["hostname"],
        "secondary_compromised_user": secondary_u["email"],
        "peer_vm": peer_vm["hostname"],
        "peer_user": peer_u["email"],
        "preserved_gti_miner_sha256": GTI_MINER_SHA256,
        "preserved_gti_driver_sha256": GTI_DRIVER_SHA256,
        "playbooks": ["CryptoMining - SCC", "Applied Threat Intel IOC Match"],
        "rules": [r1_name, r2_name, r3_name],
    }
    with open(os.path.join(out_dir, "UseCaseDefinition.json"), "w", encoding="utf-8") as f:
        json.dump(uc_def, f, indent=2)

    return {
        "cycle": cycle_name,
        "salt": salt,
        "primary_vm": primary_vm["hostname"],
        "primary_user": primary_u["email"],
        "secondary_vm": secondary_vm["hostname"],
        "secondary_user": secondary_u["email"],
        "sysmon_events": len(sysmon_lines),
        "winevt_events": len(winevt_lines),
        "scc_events": 1,
        "udm_entities": len(udm_records),
        "out_dir": out_dir,
    }


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)

    t_c1 = datetime(2026, 11, 4, 15, 0, 0, tzinfo=timezone.utc)
    t_c2 = datetime(2026, 11, 5, 15, 0, 0, tzinfo=timezone.utc)

    s1 = compile_cycle(reg, 1, t_c1)
    s2 = compile_cycle(reg, 2, t_c2)
    print(json.dumps({"cycle_01": s1, "cycle_02": s2}, indent=2))


if __name__ == "__main__":
    main()
