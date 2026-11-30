#!/usr/bin/env python3
"""Continuous Background Noise Engine for Cymbal Group across 4 Business Units.

Generates and ingests correlated, diurnal, entity-accurate benign background telemetry
across 19 event log types and 5 entity context feeds for:
- Cymbal Group HQ (cymbal-hq)
- Cymbal Bank (cymbal-bank)
- Cymbal Fintech (cymbal-fintech)
- Cymbal Labs & Energy (cymbal-labs)

Modes:
- --mode verify   : Validates all 19 event log templates and 5 entity feeds via runParser on your-gcp-project-id
- --mode tick     : Emits a single real-time window (default 5m) across all 4 BUs
- --mode backfill : Backfills a 24-hour (or custom --hours) diurnal curve across all 4 BUs
- --mode daemon   : Continuous background loop emitting every --interval-seconds (default 60s)
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
import random
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid

PROJECT_ID = os.environ.get("CYMBAL_PROJECT_ID", "your-gcp-project-id")
CUSTOMER_ID = os.environ.get("CYMBAL_CUSTOMER_ID", "00000000-0000-0000-0000-000000000000")
REGION = os.environ.get("CYMBAL_REGION", "us")
FORWARDER_ID = os.environ.get("CYMBAL_FORWARDER_ID", "00000000-0000-0000-0000-000000000000")
ENABLE_DEMO_INGESTION_LABELS = os.environ.get("CYMBAL_ENABLE_DEMO_INGESTION_LABELS", "false").lower() in (
    "1",
    "true",
    "yes",
)

BASE_URL = f"https://{REGION}-chronicle.googleapis.com/v1alpha/projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}"
FORWARDER_RESOURCE = f"projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}/forwarders/{FORWARDER_ID}"

_HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY_PATH = os.environ.get(
    "CYMBAL_REGISTRY_PATH",
    os.path.normpath(os.path.join(_HERE, "..", "..", "config", "cymbal_registry_v1.json")),
)
DIST_DIR = os.environ.get("CYMBAL_DIST_DIR", "/tmp/cymbal_noise_state")


def get_headers() -> dict:
    try:
        import google.auth
        from google.auth.transport.requests import Request as GoogleAuthRequest

        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        if not creds.valid or not creds.token:
            creds.refresh(GoogleAuthRequest())
        if creds.token:
            return {
                "Authorization": f"Bearer {creds.token}",
                "Content-Type": "application/json",
                "x-goog-user-project": PROJECT_ID,
            }
    except Exception:
        pass

    for attempt in range(4):
        try:
            token = (
                subprocess.check_output(
                    ["gcloud", "auth", "application-default", "print-access-token"],
                    stderr=subprocess.DEVNULL,
                )
                .decode("utf-8")
                .strip()
            )
            if token:
                return {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "x-goog-user-project": PROJECT_ID,
                }
        except Exception:
            if attempt == 3:
                raise
            time.sleep(1.0)
    raise RuntimeError("Failed to obtain Google Cloud access token")


def api_request(
    method: str, url: str, headers: dict, payload: dict | None = None, timeout: int = 60
) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} on {method} {url}: {err_body[:600]}") from e


def det_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def diurnal_weight(dt_utc: datetime) -> float:
    """Returns a smooth diurnal multiplier in [0.20, 1.0] peaking at 14:00-19:00 UTC (US/EU workday)."""
    is_weekend = dt_utc.weekday() >= 5
    hour_frac = dt_utc.hour + dt_utc.minute / 60.0
    # Peak around 16.5 UTC (11:30 EST / 10:30 CST / 16:30 GMT)
    wave = 0.5 * (1.0 + math.cos((hour_frac - 16.5) * 2.0 * math.pi / 24.0))
    base = 0.22 + 0.78 * (wave ** 1.4)
    return base * 0.35 if is_weekend else base


# ==============================================================================
# 1. FULL ENTITY CONTEXT GENERATORS (97 Users, 97 Workstations, 15 Infra, 10 SAs)
# ==============================================================================

def build_entity_batches(reg: dict, ts_dt: datetime) -> dict[tuple[str, str], list[dict]]:
    """Builds entity context records across all 4 BUs for 5 entity log types."""
    ts_iso = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    batches: dict[tuple[str, str], list[dict]] = {}

    def add_ent(ns: str, lt: str, obj: dict):
        batches.setdefault((ns, lt), []).append(
            {"raw": json.dumps(obj, separators=(",", ":")), "log_entry_time": ts_iso, "namespace": ns}
        )

    users = reg["users"]
    workstations = reg["workstations"]
    infra = reg["infrastructure_assets"]

    # 1. WORKSPACE_USERS, OKTA_USER_CONTEXT, WINDOWS_AD (users)
    for uid, u in sorted(users.items()):
        ns = u["siem_namespace"]
        num_id = str(int(hashlib.sha256(uid.encode()).hexdigest()[:15], 16)).zfill(21)[:21]
        mgr_email = users[u["manager"]]["email"] if u.get("manager") and u["manager"] in users else "alex.a@cymbalgroup.com"
        ws = workstations.get(u["primary_workstation"], {})

        ws_user_obj = {
            "kind": "admin#directory#user",
            "id": num_id,
            "etag": f'"{hashlib.md5(uid.encode()).hexdigest()[:24]}/cymbal_dir_v1"',
            "primaryEmail": u["email"],
            "name": {
                "givenName": u["given_name"],
                "familyName": u["surname_initial"],
                "fullName": u["display_name"],
            },
            "isAdmin": u["role_pool"] == "hq_it_admins",
            "isDelegatedAdmin": False,
            "creationTime": "2024-01-15T09:00:00.000Z",
            "lastLoginTime": ts_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "suspended": False,
            "orgUnitPath": f"/{u['business_unit']}/{u['department']}",
            "organizations": [
                {
                    "name": "Cymbal Group",
                    "title": u["title"],
                    "primary": True,
                    "type": "work",
                    "department": u["department"],
                }
            ],
            "relations": [{"value": mgr_email, "type": "manager"}],
            "posixAccounts": [
                {
                    "username": uid,
                    "uid": str(1000 + (int(hashlib.md5(uid.encode()).hexdigest()[:4], 16) % 8000)),
                    "gid": "1000",
                    "homeDirectory": f"/home/{uid}",
                    "shell": "/bin/bash",
                    "primary": True,
                }
            ],
        }
        add_ent(ns, "WORKSPACE_USERS", ws_user_obj)

        if u.get("okta_id"):
            okta_obj = {
                "activated": "2024-02-10T21:21:38.000Z",
                "created": "2024-02-10T21:17:46.000Z",
                "id": u["okta_id"],
                "lastLogin": ts_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "lastUpdated": ts_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "passwordChanged": "2026-09-15T12:00:00.000Z",
                "profile": {
                    "displayName": u["display_name"],
                    "email": u["email"],
                    "firstName": u["given_name"],
                    "lastName": u["surname_initial"],
                    "login": u["email"],
                    "mobilePhone": None,
                    "secondEmail": None,
                    "title": u["title"],
                    "department": u["department"],
                    "manager": mgr_email,
                    "userType": u["role_pool"],
                },
                "status": "ACTIVE",
                "statusChanged": "2024-02-10T21:21:38.000Z",
            }
            add_ent(ns, "OKTA_USER_CONTEXT", okta_obj)

        if u.get("ad_sid"):
            ad_domain = {
                "cymbal-hq": "corp.cymbalgroup.com",
                "cymbal-bank": "ad.bank.cymbalgroup.com",
                "cymbal-labs": "ot.labs.cymbalgroup.com",
            }.get(ns, "corp.cymbalgroup.com")
            dc_parts = ",".join(f"DC={p}" for p in ad_domain.split("."))
            ad_user = {
                "ObjectClass": "user",
                "ObjectGUID": det_uuid(f"ad-user-{uid}"),
                "SamAccountName": uid,
                "sAMAccountName": uid,
                "UserPrincipalName": f"{uid}@{ad_domain}",
                "GivenName": u["given_name"],
                "Surname": u["surname_initial"],
                "Name": u["display_name"],
                "DisplayName": u["display_name"],
                "DistinguishedName": f"CN={u['display_name']},OU={u['department']},{dc_parts}",
                "SID": {"Value": u["ad_sid"]},
                "Enabled": True,
                "Department": u["department"],
                "Title": u["title"],
                "EmailAddress": u["email"],
            }
            add_ent(ns, "WINDOWS_AD", ad_user)

            if ws:
                rid = int(u["ad_sid"].split("-")[-1]) + 1000
                comp_sid = "-".join(u["ad_sid"].split("-")[:-1] + [str(rid)])
                ad_comp = {
                    "ObjectClass": "computer",
                    "ObjectGUID": ws.get("asset_uuid", det_uuid(f"ad-ws-{ws['hostname']}")),
                    "SamAccountName": f"{ws['hostname']}$",
                    "Name": ws["hostname"],
                    "DNSHostName": ws["fqdn"],
                    "DistinguishedName": f"CN={ws['hostname']},OU=Workstations,{dc_parts}",
                    "SID": {"Value": comp_sid},
                    "Enabled": True,
                    "OperatingSystem": ws.get("os", "Windows 11 Enterprise"),
                    "IPv4Address": ws["ip"],
                }
                add_ent(ns, "WINDOWS_AD", ad_comp)

    # 2. GCP_COMPUTE_CONTEXT for infrastructure GCE hosts
    gcp_proj_by_ns = {
        "cymbal-hq": ("cymbal-hq-corp", "391048291011"),
        "cymbal-bank": ("cymbal-bank-prod", "918273645011"),
        "cymbal-fintech": ("cymbal-fintech-ai", "482910384712"),
        "cymbal-labs": ("cymbal-labs-ot", "561928374650"),
    }
    for hname, asset in sorted(infra.items()):
        ns = asset["siem_namespace"]
        proj_id, _ = gcp_proj_by_ns.get(ns, ("cymbal-hq-corp", "391048291011"))
        gce_id = str(int(hashlib.md5(hname.encode()).hexdigest()[:12], 16))[:14]
        compute_obj = {
            "name": f"//compute.googleapis.com/projects/{proj_id}/zones/us-central1-a/instances/{hname}",
            "assetType": "compute.googleapis.com/Instance",
            "resource": {
                "version": "v1",
                "discoveryDocumentUri": "https://www.googleapis.com/discovery/v1/apis/compute/v1/rest",
                "discoveryName": "Instance",
                "parent": f"//cloudresourcemanager.googleapis.com/projects/{proj_id}",
                "data": {
                    "id": gce_id,
                    "name": hname,
                    "hostname": asset["fqdn"],
                    "status": "RUNNING",
                    "zone": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a",
                    "networkInterfaces": [
                        {
                            "networkIP": asset["ip"],
                            "name": "nic0",
                        }
                    ],
                    "labels": {
                        "env": "prod",
                        "business_unit": ns,
                        "criticality": asset.get("criticality", "HIGH").lower(),
                    },
                },
            },
            "ancestors": [f"projects/{proj_id}", "organizations/65929162616"],
        }
        add_ent(ns, "GCP_COMPUTE_CONTEXT", compute_obj)

    # 3. GCP_IAM_CONTEXT for GCP Service Accounts
    for sa_key, sa in sorted(reg["service_accounts"].items()):
        if sa.get("type") == "GCP_SERVICE_ACCOUNT" or "@cymbal-" in sa.get("principal_id", ""):
            ns = sa["siem_namespace"]
            proj_id, _ = gcp_proj_by_ns.get(ns, ("cymbal-fintech-ai", "482910384712"))
            uid_num = str(int(hashlib.md5(sa_key.encode()).hexdigest()[:16], 16))[:21]
            iam_obj = {
                "name": f"//iam.googleapis.com/projects/{proj_id}/serviceAccounts/{uid_num}",
                "assetType": "iam.googleapis.com/ServiceAccount",
                "resource": {
                    "version": "v1",
                    "discoveryDocumentUri": "https://iam.googleapis.com/$discovery/rest",
                    "discoveryName": "ServiceAccount",
                    "parent": f"//cloudresourcemanager.googleapis.com/projects/{proj_id}",
                    "data": {
                        "email": sa["principal_id"],
                        "uniqueId": uid_num,
                        "displayName": sa_key,
                        "description": sa.get("purpose", "Production service account"),
                        "projectId": proj_id,
                    },
                },
                "ancestors": [f"projects/{proj_id}", "organizations/65929162616"],
            }
            add_ent(ns, "GCP_IAM_CONTEXT", iam_obj)

    return batches


# ==============================================================================
# 2. BENIGN EVENT MICRO-SEQUENCE GENERATORS (19 Event Log Types Across 4 BUs)
# ==============================================================================

def gen_okta_sso_success(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    app = rng.choice(["Google Workspace", "Slack Enterprise Grid", "Workday", "Concur", "Jira Cloud"])
    uid_val = u["uid"]
    req_id = f"req_{hashlib.md5(f'{uid_val}-{dt.isoformat()}'.encode()).hexdigest()[:16]}"
    obj = {
        "actor": {
            "alternateId": u["email"],
            "detail": None,
            "displayName": u["display_name"],
            "id": u.get("okta_id") or "00u25cf04774c72e416e",
            "type": "User",
        },
        "authenticationContext": {
            "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
            "authenticationStep": 0,
            "credentialProvider": "OKTA_CREDENTIAL_PROVIDER",
            "credentialType": "ASSERTION",
            "externalSessionId": f"idx_{req_id[:12]}",
            "interface": None,
            "issuer": None,
        },
        "client": {
            "device": "Computer",
            "geographicalContext": {
                "city": "Minneapolis" if u["business_unit"] == "cymbal-hq" else "New York",
                "country": "United States",
                "geolocation": {"lat": 44.9778, "lon": -93.2650},
                "postalCode": "55401",
                "state": "Minnesota",
            },
            "id": None,
            "ipAddress": ws["ip"],
            "userAgent": {
                "browser": "CHROME",
                "os": ws.get("os", "Windows 11"),
                "rawUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
            },
            "zone": "CorpNetworkZone",
        },
        "debugContext": {
            "debugData": {
                "requestId": req_id,
                "requestUri": "/app/google/sso/saml",
                "threatSuspected": "false",
                "url": "/app/google/sso/saml?",
            }
        },
        "displayMessage": "User single sign on to app",
        "eventType": "user.authentication.sso",
        "legacyEventType": "app.auth.sso",
        "outcome": {"reason": None, "result": "SUCCESS"},
        "published": dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "request": {
            "ipChain": [
                {
                    "geographicalContext": {
                        "city": "Minneapolis",
                        "country": "United States",
                        "geolocation": {"lat": 44.9778, "lon": -93.2650},
                        "postalCode": "55401",
                        "state": "Minnesota",
                    },
                    "ip": ws["ip"],
                    "source": None,
                    "version": "V4",
                }
            ]
        },
        "securityContext": {"asNumber": 15169, "asOrg": "cymbal-corp", "domain": "cymbalgroup.com", "isProxy": False, "isp": "Cymbal Enterprise WAN"},
        "severity": "INFO",
        "target": [
            {"alternateId": app, "detailEntry": {"signOnModeType": "SAML_2_0"}, "displayName": app, "id": "0oa1234567890", "type": "AppInstance"},
            {"alternateId": u["email"], "detailEntry": None, "displayName": u["display_name"], "id": u.get("okta_id") or "00u25cf04774c72e416e", "type": "AppUser"},
        ],
        "transaction": {"detail": {}, "id": req_id, "type": "WEB"},
        "uuid": det_uuid(f"okta-{req_id}"),
        "version": "0",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_azure_ad_signin(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    app = rng.choice(["Microsoft Teams", "Office 365 SharePoint Online", "Azure Portal", "Microsoft Outlook"])
    ev_id = det_uuid(f"azad-{u['uid']}-{dt.isoformat()}")
    obj = {
        "time": dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "tenantId": "cymbalgroup.onmicrosoft.com",
        "category": "SignInLogs",
        "operationName": "Sign-in activity",
        "resultType": "0",
        "resultDescription": "Sign-in was successful.",
        "activityDisplayName": "Sign-in activity",
        "id": ev_id,
        "correlationId": det_uuid(f"corr-{ev_id}"),
        "properties": {
            "ipAddress": ws["ip"],
            "userPrincipalName": u["email"],
            "userDisplayName": u["display_name"],
            "userId": det_uuid(f"azuser-{u['uid']}"),
            "appDisplayName": app,
            "resourceDisplayName": app,
            "riskLevelDuringSignIn": "none",
            "status": {"errorCode": 0, "failureReason": "MFA completed in Azure AD"},
            "authenticationRequirement": "multiFactorAuthentication",
            "isInteractive": False,
        },
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_workspace_activity_drive(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    doc_titles = {
        "cymbal-hq": ["Q4_2026_Cymbal_Board_Deck", "Corporate_IT_Change_Calendar", "Global_Sales_Pipeline_Tracker", "M_and_A_Compliance_Checklist"],
        "cymbal-bank": ["Treasury_Daily_Liquidity_Summary", "Retail_Credit_Risk_Model_v4", "Basel_III_Capital_Adequacy_Notes", "Wealth_Portfolio_Rebalance_Schedule"],
        "cymbal-fintech": ["Vertex_Dispute_Agent_Architecture_RFC", "Payment_Gateway_SLO_Review", "EKS_MultiCloud_Runbook", "Merchant_Onboarding_API_Spec"],
        "cymbal-labs": ["Bioreactor_Batch_402_Yield_Report", "Purdue_Zone_Firewall_Maintenance_Plan", "Clinical_Assay_Validation_Protocol", "SCADA_Telemetry_Calibration_Log"],
    }
    doc_title = rng.choice(doc_titles.get(u["business_unit"], doc_titles["cymbal-hq"]))
    ev_name = rng.choice(["view", "edit"])
    uq = str(int(hashlib.md5(f"ws-{u['uid']}-{dt.isoformat()}".encode()).hexdigest()[:14], 16))
    obj = {
        "kind": "admin#reports#activity",
        "id": {
            "time": dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "uniqueQualifier": uq,
            "applicationName": "drive",
            "customerId": "C08cymbal01",
        },
        "etag": f'"{uq}/drive_v1"',
        "actor": {
            "callerType": "USER",
            "email": u["email"],
            "profileId": str(int(hashlib.md5(u["uid"].encode()).hexdigest()[:12], 16)),
        },
        "ipAddress": ws["ip"],
        "events": [
            {
                "type": "access",
                "name": ev_name,
                "parameters": [
                    {"name": "primary_event", "boolValue": True},
                    {"name": "billable", "boolValue": True},
                    {"name": "doc_id", "value": f"1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms_{uq[:6]}"},
                    {"name": "doc_type", "value": "document"},
                    {"name": "doc_title", "value": doc_title},
                    {"name": "visibility", "value": "shared_internally"},
                    {"name": "owner", "value": u["email"]},
                ],
            }
        ],
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_chrome_management_benign(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    netbios = {
        "cymbal-hq": "CYMBAL",
        "cymbal-bank": "CYMBANK",
        "cymbal-fintech": "CYMFIN",
        "cymbal-labs": "CYMLABS",
    }.get(u["business_unit"], "CYMBAL")
    aid = ws.get("asset_uuid", det_uuid(ws["hostname"])).replace("-", "")
    obj = {
        "time": round(dt.timestamp(), 2),
        "device_name": ws["hostname"],
        "device_fqdn": ws["fqdn"],
        "local_ips": [ws["ip"]],
        "device_user": f"{netbios}\\{u['uid']}",
        "profile_user": u["email"],
        "profile_identifier": f"C:\\Users\\{u['uid']}\\AppData\\Local\\Google\\Chrome\\User Data\\Default",
        "device_id": ws.get("asset_uuid", det_uuid(ws["hostname"])),
        "directory_device_id": det_uuid(f"dir-{ws['hostname']}"),
        "agents": {"crowdstrike": {"agentId": aid, "customerId": "cymbal_cs_cid_01"}},
        "os_platform": "macOS" if "macOS" in ws.get("os", "") else "Windows",
        "os_version": "15.6.0" if "macOS" in ws.get("os", "") else "10.0.26100.2161",
        "browser_version": "142.0.7420.85",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        "client_type": "CHROME_BROWSER",
        "event": "browserExtensionInstallEvent",
        "extension_id": "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
        "extension_name": "Google Docs Offline",
        "extension_version": "1.82.1",
        "extension_source": "CHROME_WEBSTORE",
        "extension_action": "UPDATE",
        "extension_description": "Edit, create, and view your documents, spreadsheets, and presentations offline.",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_windows_sysmon_benign(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    netbios = {
        "cymbal-hq": "CYMBAL",
        "cymbal-bank": "CYMBANK",
        "cymbal-labs": "CYMLABS",
    }.get(u["business_unit"], "CYMBAL")
    procs = [
        ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "Chrome.exe", "Google Chrome", "Google LLC", "8c30612999e2194c257d077d853e5e40a02f2b2c938c56c2f9d854e6375053e1"),
        ("C:\\Windows\\System32\\svchost.exe", "svchost.exe", "Host Process for Windows Services", "Microsoft Corporation", "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"),
        ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE", "Microsoft Outlook", "Microsoft Corporation", "f0e1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"),
    ]
    img, orig, desc, comp, sha = rng.choice(procs)
    pguid = "{" + det_uuid(f"sysmon-{ws['hostname']}-{dt.isoformat()}").upper() + "}"
    ppguid = "{" + det_uuid(f"parent-{ws['hostname']}").upper() + "}"
    obj = {
        "UtcTime": dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "Hostname": ws["hostname"],
        "EventID": 1,
        "SourceName": "Microsoft-Windows-Sysmon",
        "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
        "Level": "Information",
        "RecordNumber": str(rng.randint(100000, 999999)),
        "RuleName": "-",
        "ProcessGuid": pguid,
        "ProcessId": str(rng.randint(2400, 18000)),
        "Image": img,
        "FileVersion": "142.0.7420.85",
        "Description": desc,
        "Product": desc,
        "Company": comp,
        "OriginalFileName": orig,
        "CommandLine": f'"{img}" --type=renderer',
        "CurrentDirectory": f"C:\\Users\\{u['uid']}\\",
        "User": f"{netbios}\\{u['uid']}",
        "LogonGuid": ppguid,
        "LogonId": "0x3E7",
        "TerminalSessionId": "1",
        "IntegrityLevel": "Medium",
        "Hashes": f"SHA256={sha}",
        "ParentProcessGuid": ppguid,
        "ParentProcessId": "1840",
        "ParentImage": "C:\\Windows\\explorer.exe",
        "ParentCommandLine": "C:\\Windows\\explorer.exe",
        "ParentUser": f"{netbios}\\{u['uid']}",
        "Category": "Process Create (rule: ProcessCreate)",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_winevtlog_benign(host_fqdn: str, dt: datetime, rng: random.Random) -> str:
    rec_id = rng.randint(2000000, 9000000)
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    return (
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        f'<System><Provider Guid="{{06EDCFEB-0FD0-4E53-ACCA-A6F8BBF81BCB}}" Name="Microsoft-Windows-Time-Service"/>'
        f'<EventID>37</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode>'
        f'<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="{ts_str}"/>'
        f'<EventRecordID>{rec_id}</EventRecordID><Correlation/><Execution ProcessID="1420" ThreadID="2816"/>'
        f'<Channel>System</Channel><Computer>{host_fqdn}</Computer><Security UserID="S-1-5-19"/></System>'
        f'<EventData Name="TMP_EVENT_TIME_SOURCE_REACHABLE">'
        f'<Data Name="TimeSource">time.windows.com,0x9 (ntp.m|0x9|0.0.0.0:123-&gt;20.101.57.9:123)</Data>'
        f'</EventData></Event>'
    )


def gen_zscaler_webproxy_benign(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    sites = [
        ("treasury.bank.cymbalgroup.com", "https://treasury.bank.cymbalgroup.com/dashboard", "10.110.20.15", "Financial Services"),
        ("docs.google.com", "https://docs.google.com/spreadsheets/u/0/", "142.250.184.14", "Office/Business Applications"),
        ("www.bloomberg.com", "https://www.bloomberg.com/markets/rates-bonds", "151.101.1.73", "Financial Services"),
    ]
    host, url, sip, cat = rng.choice(sites)
    ts_str = dt.strftime("%Y-%m-%d %H:%M:%S")
    ev_id = rng.randint(1000000000000000000, 1999999999999999999)
    return (
        f"{ts_str}\treason=Allowed\tevent_id={ev_id}\tprotocol=HTTPS\taction=Allowed\t"
        f"transactionsize=42180\tresponsesize=39800\trequestsize=2380\turlcategory={cat}\t"
        f"serverip={sip}\tclienttranstime=120\trequestmethod=GET\trefererURL=Unknown\t"
        f"useragent=Mozilla/5.0\tproduct=NSS\tlocation=CymbalBank-NYC\tstatus=200\t"
        f"url={url}\tvendor=Zscaler\thostname={host}\tclientpublicip=203.0.113.110\t"
        f"threatcategory=None\tthreatname=None\tfiletype=None\tappname=Common Applications\t"
        f"pagerisk=1\tdepartment={u['department']}\turlsupercategory=Business and Economy\t"
        f"appclass=Business\tdlpengine=None\turlclass=Business Use\tthreatclass=None\t"
        f"dlpdictionaries=None\tfileclass=None\tbwthrottle=NO\tservertranstime=180\t"
        f"event_timestamp={ts_str}\tclientIP={ws['ip']}\tuser={u['uid']}"
    )


def gen_windows_dhcp_benign(ws: dict, dt: datetime, rng: random.Random) -> str:
    d_str = dt.strftime("%m/%d/%y")
    t_str = dt.strftime("%H:%M:%S")
    mac_clean = ws["mac"].replace(":", "").upper()
    tx_id = rng.randint(100000000, 999999999)
    return f"11,{d_str},{t_str},Renew,{ws['ip']},{ws['hostname']},{mac_clean},,{tx_id},0,,,,0x7D53516510352D31,MSFT 5.0,,,,0"


def gen_gmail_logs_benign(sender: dict, recipient: dict, dt: datetime, rng: random.Random) -> str:
    usec = str(int(dt.timestamp() * 1_000_000))
    subjects = [
        "Daily Treasury Settlement Reconciliation Status",
        "Updated Liquidity Buffer Sign-off - Cymbal Bank",
        "Afternoon Risk Committee Agenda Notes",
    ]
    suid = sender["uid"]
    msg_id = f"<cymbal.bank.{hashlib.md5(f'{suid}-{usec}'.encode()).hexdigest()[:10]}@bank.cymbalgroup.com>"
    obj = {
        "event_info": {"timestamp_usec": usec, "elapsed_time_usec": "31420", "success": True},
        "message_info": {
            "action_type": "2",
            "rfc2822_message_id": msg_id,
            "subject": rng.choice(subjects),
            "source": {"address": sender["email"], "service": "gmail-ui", "selector": "google"},
            "destination": [{"address": recipient["email"], "service": "gmail-ui", "selector": "google"}],
            "payload_size": 14820,
            "num_message_attachments": 0,
            "connection_info": {
                "client_ip": "10.110.10.10",
                "dkim_pass": True,
                "spf_pass": True,
                "dmarc_pass": True,
                "is_internal": True,
                "tls_required": True,
            },
        },
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_gcp_cloudaudit_benign(ns: str, principal_email: str, caller_ip: str, dt: datetime, rng: random.Random) -> str:
    proj_map = {
        "cymbal-hq": ("cymbal-hq-corp", "391048291011"),
        "cymbal-bank": ("cymbal-bank-prod", "918273645011"),
        "cymbal-fintech": ("cymbal-fintech-ai", "482910384712"),
        "cymbal-labs": ("cymbal-labs-ot", "561928374650"),
    }
    proj_id, _ = proj_map.get(ns, ("cymbal-fintech-ai", "482910384712"))
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    ins_id = f"noise-ca-{hashlib.md5(f'{principal_email}-{ts_str}'.encode()).hexdigest()[:10]}"
    if ns == "cymbal-fintech":
        service = "aiplatform.googleapis.com"
        method = "google.cloud.aiplatform.v1.PredictionService.GenerateContent"
        res_name = f"projects/{proj_id}/locations/us-central1/publishers/google/models/gemini-2.5-flash"
    else:
        service = "bigquery.googleapis.com"
        method = "google.cloud.bigquery.v2.JobService.GetQueryResults"
        res_name = f"projects/{proj_id}/queries/bqjob_{ins_id}"

    obj = {
        "insertId": ins_id,
        "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Fdata_access",
        "timestamp": ts_str,
        "receiveTimestamp": ts_str,
        "severity": "INFO",
        "resource": {"type": "audited_resource", "labels": {"project_id": proj_id, "service": service, "method": method}},
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": service,
            "methodName": method,
            "resourceName": res_name,
            "authenticationInfo": {"principalEmail": principal_email},
            "requestMetadata": {
                "callerIp": caller_ip,
                "callerSuppliedUserAgent": "google-cloud-sdk gcloud/498.0.0",
            },
            "status": {"code": 0, "message": "OK"},
        },
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_github_benign(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    epoch_ms = int(dt.timestamp() * 1000)
    gh_user = u.get("github_handle") or f"{u['uid'].replace('.', '-')}-cymbal"
    repo = rng.choice(["cymbal-dev/fintech-dispute-agent", "cymbal-dev/payment-ledger-core", "cymbal-dev/model-armor-policies"])
    doc_id = base64.urlsafe_b64encode(hashlib.md5(f"gh-{gh_user}-{epoch_ms}".encode()).digest()).decode().rstrip("=")
    obj = {
        "action": "git.push",
        "_document_id": doc_id,
        "actor_location": {"country_code": "US"},
        "transport_protocol": 1,
        "transport_protocol_name": "http",
        "user_agent": "git/2.46.0.cymbal.1",
        "actor_ip": ws["ip"],
        "repository": repo,
        "org": "cymbal-dev",
        "actor": gh_user,
        "user": gh_user,
        "created_at": epoch_ms,
        "@timestamp": epoch_ms,
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_aws_cloudtrail_benign(u: dict, ws: dict, dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    ev_id = det_uuid(f"aws-{u['uid']}-{ts_str}")
    obj = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDASSW5T43AIMD2PZRZA",
            "arn": f"arn:aws:iam::210987654321:user/{u['uid']}",
            "accountId": "210987654321",
            "accessKeyId": "ASIASSW5T433KSP57V44",
            "userName": u["uid"],
            "sessionContext": {"sessionIssuer": {}, "webIdFederationData": {}, "attributes": {"creationDate": ts_str, "mfaAuthenticated": "true"}},
        },
        "eventTime": ts_str,
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "us-east-1",
        "sourceIPAddress": ws["ip"],
        "userAgent": "aws-cli/2.18.4 Python/3.12.6",
        "requestParameters": {"instancesSet": {}, "filterSet": {}},
        "responseElements": None,
        "requestID": det_uuid(f"req-{ev_id}"),
        "eventID": ev_id,
        "readOnly": True,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "210987654321",
        "eventCategory": "Management",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_gcp_loadbalancing_benign(dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    ins_id = f"lb-fin-{hashlib.md5(ts_str.encode()).hexdigest()[:10]}"
    obj = {
        "insertId": ins_id,
        "jsonPayload": {
            "remoteIp": "198.51.100.12",
            "statusDetails": "response_sent_by_backend",
            "@type": "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry",
            "backendTargetProjectNumber": "projects/482910384712",
        },
        "httpRequest": {
            "requestMethod": "GET",
            "requestUrl": "https://portal.fintech.cymbalgroup.com/api/v2/healthz",
            "requestSize": "412",
            "status": 200,
            "responseSize": "1280",
            "userAgent": "GoogleHC/1.0",
            "remoteIp": "198.51.100.12",
            "serverIp": "10.120.20.25",
            "latency": "0.018s",
        },
        "resource": {
            "type": "http_load_balancer",
            "labels": {
                "project_id": "cymbal-fintech-ai",
                "url_map_name": "lb-fintech-portal",
                "forwarding_rule_name": "fr-fintech-https",
                "target_proxy_name": "tp-fintech-https",
                "backend_service_name": "bs-fintech-web",
                "zone": "global",
            },
        },
        "timestamp": ts_str,
        "severity": "INFO",
        "logName": "projects/cymbal-fintech-ai/logs/requests",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_iis_benign(dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%d %H:%M:%S")
    return f"{ts_str} 10.120.20.25 GET /api/v2/healthz - 443 - 198.51.100.12 GoogleHC/1.0 - 200 0 0 18"


def gen_gcp_dns_benign(dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    ins_id = f"dns-fin-{hashlib.md5(ts_str.encode()).hexdigest()[:10]}"
    obj = {
        "insertId": ins_id,
        "jsonPayload": {
            "vmInstanceId": 77102938475610,
            "vmInstanceIdString": "77102938475610",
            "vmInstanceName": "CYM-FIN-WEB01",
            "vmProjectId": "cymbal-fintech-ai",
            "vmZoneName": "us-central1-a",
            "queryName": "aiplatform.googleapis.com.",
            "queryType": "A",
            "responseCode": "NOERROR",
            "rdata": ["142.250.190.42"],
            "sourceIP": "10.120.20.25",
            "protocol": "UDP",
        },
        "resource": {
            "type": "dns_query",
            "labels": {"project_id": "cymbal-fintech-ai", "target_name": "vpc-fintech-prod", "target_type": "vpc", "location": "global"},
        },
        "timestamp": ts_str,
        "severity": "INFO",
        "logName": "projects/cymbal-fintech-ai/logs/dns.googleapis.com%2Fdns_queries",
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_gcp_vpc_flow_benign(dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    ins_id = f"vpc-fin-{hashlib.md5(ts_str.encode()).hexdigest()[:10]}"
    obj = {
        "insertId": ins_id,
        "logName": "projects/cymbal-fintech-ai/logs/compute.googleapis.com%2Fvpc_flows",
        "resource": {
            "type": "gce_subnetwork",
            "labels": {"project_id": "cymbal-fintech-ai", "subnetwork_name": "sb-fintech-us-central1", "subnetwork_id": "48291038471201", "location": "us-central1"},
        },
        "timestamp": ts_str,
        "jsonPayload": {
            "bytes_sent": "2480",
            "packets_sent": "12",
            "start_time": ts_str,
            "end_time": ts_str,
            "reporter": "SRC",
            "connection": {"src_ip": "10.120.20.25", "src_port": rng.randint(40000, 60000), "dest_ip": "10.120.20.28", "dest_port": 1433, "protocol": 6},
            "src_instance": {"project_id": "cymbal-fintech-ai", "vm_name": "CYM-FIN-WEB01", "zone": "us-central1-a", "region": "us-central1"},
            "dest_instance": {"project_id": "cymbal-fintech-ai", "vm_name": "cym-fin-sql01", "zone": "us-central1-a", "region": "us-central1"},
        },
    }
    return json.dumps(obj, separators=(",", ":"))


def gen_auditd_benign(ws: dict, u: dict, dt: datetime, rng: random.Random) -> str:
    syslog_ts = dt.strftime("%b ") + f"{dt.day:2d} " + dt.strftime("%H:%M:%S")
    epoch_str = f"{dt.timestamp():.3f}"
    seq = rng.randint(50000, 99999)
    fqdn = ws["fqdn"]
    return (
        f'<182>{syslog_ts} {fqdn} audispd: node={fqdn} type=SYSCALL msg=audit({epoch_str}:{seq}): '
        f'arch=c000003e syscall=59 success=yes exit=0 a0=55a1b2c3d4e0 a1=55a1b2c3d500 a2=55a1b2c3d520 a3=8 '
        f'items=2 ppid=1420 pid={rng.randint(3000, 19000)} auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 '
        f'fsuid=1001 egid=1001 sgid=1001 fsgid=1001 tty=pts0 ses=4 comm="kubectl" exe="/usr/bin/kubectl" '
        f'key="cymbal_exec"ARCH=x86_64 SYSCALL=execve AUID="{u["uid"]}" UID="{u["uid"]}" GID="{u["uid"]}" '
        f'EUID="{u["uid"]}" SUID="{u["uid"]}" FSUID="{u["uid"]}" EGID="{u["uid"]}" SGID="{u["uid"]}" FSGID="{u["uid"]}"'
        f'\x1dtype=EXECVE msg=audit({epoch_str}:{seq}): argc=3 a0="/usr/bin/kubectl" a1="get" a2="pods"'
    )


def gen_nix_system_benign(ws: dict, u: dict, dt: datetime, rng: random.Random) -> str:
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    return f"<86>1 {ts_str} {ws['fqdn']} systemd-logind 812 - - New session 42 of user {u['uid']}."


def gen_infoblox_dhcp_benign(ws: dict, dt: datetime, rng: random.Random) -> str:
    syslog_ts = dt.strftime("%b ") + f"{dt.day:2d} " + dt.strftime("%H:%M:%S")
    return (
        f"<13> dhcp01.cymbal.dev {syslog_ts} dhcp01.cymbal.dev dhcpd[32270]: "
        f"DHCPACK on {ws['ip']} to {ws['mac']} ({ws['fqdn']}) via 10.120.10.1 relay 10.120.10.1 lease-duration 43200 (RENEW)"
    )


def gen_nozomi_guardian_benign(dt: datetime, rng: random.Random) -> str:
    ms = int(dt.timestamp() * 1000)
    spt = rng.randint(49152, 65000)
    return (
        f"CEF:0|Nozomi Networks|N2OS|24.1.0|flow|Network Flow|Low|"
        f"src=10.130.30.10 dst=10.130.30.20 spt={spt} dpt=502 proto=TCP app=Modbus "
        f"start={ms} cs4Label=transferred_packets cs4=14 cs6Label=transferred_bytes cs6=1120 "
        f"externalId={ms} dvc=10.130.20.15 dvchost=cym-lab-nozomi01.ot.labs.cymbalgroup.com "
        f"smac=02:42:0a:82:1e:0a dmac=02:42:0a:82:1e:14"
    )


# ==============================================================================
# 3. TICK & BACKFILL GENERATOR ACROSS ALL 4 BUSINESS UNITS
# ==============================================================================

def generate_tick_events(
    reg: dict, tick_end_dt: datetime, interval_minutes: int = 5, scale: float = 1.0
) -> dict[tuple[str, str], list[dict]]:
    """Generates a correlated, diurnal-scaled batch of benign events across all 4 BUs."""
    rng = random.Random(int(tick_end_dt.timestamp()))
    w = diurnal_weight(tick_end_dt) * scale
    batches: dict[tuple[str, str], list[dict]] = {}

    def add_ev(ns: str, lt: str, raw: str, ev_dt: datetime):
        entry_dt = ev_dt + timedelta(milliseconds=500)
        entry_str = entry_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        batches.setdefault((ns, lt), []).append(
            {"raw": raw, "log_entry_time": entry_str, "namespace": ns}
        )

    users = reg["users"]
    workstations = reg["workstations"]

    by_bu: dict[str, list[dict]] = {"cymbal-hq": [], "cymbal-bank": [], "cymbal-fintech": [], "cymbal-labs": []}
    for u in users.values():
        by_bu[u["business_unit"]].append(u)

    def rand_dt() -> datetime:
        offset_s = rng.uniform(2.0, max(10.0, interval_minutes * 60.0 - 2.0))
        return tick_end_dt - timedelta(seconds=offset_s)

    # 1. Cymbal Group HQ (cymbal-hq) - guarantee at least 1 Windows workstation in sample
    hq_count = max(2, int(round(6 * w)))
    hq_pool = by_bu["cymbal-hq"]
    hq_sample = rng.sample(hq_pool, min(len(hq_pool), hq_count))
    if not any("Windows" in workstations[u["primary_workstation"]].get("os", "") for u in hq_sample):
        win_hq = [u for u in hq_pool if "Windows" in workstations[u["primary_workstation"]].get("os", "")]
        if win_hq:
            hq_sample[0] = rng.choice(win_hq)
    for u in hq_sample:
        ws = workstations[u["primary_workstation"]]
        t0 = rand_dt()
        add_ev("cymbal-hq", "OKTA", gen_okta_sso_success(u, ws, t0, rng), t0)
        add_ev("cymbal-hq", "AZURE_AD", gen_azure_ad_signin(u, ws, t0 + timedelta(seconds=1), rng), t0 + timedelta(seconds=1))
        add_ev("cymbal-hq", "WORKSPACE_ACTIVITY", gen_workspace_activity_drive(u, ws, t0 + timedelta(seconds=2), rng), t0 + timedelta(seconds=2))
        add_ev("cymbal-hq", "CHROME_MANAGEMENT", gen_chrome_management_benign(u, ws, t0 + timedelta(seconds=3), rng), t0 + timedelta(seconds=3))
        if "Windows" in ws.get("os", ""):
            add_ev("cymbal-hq", "WINDOWS_SYSMON", gen_windows_sysmon_benign(u, ws, t0 + timedelta(seconds=4), rng), t0 + timedelta(seconds=4))
            add_ev("cymbal-hq", "WINEVTLOG", gen_winevtlog_benign(ws["fqdn"], t0 + timedelta(seconds=4), rng), t0 + timedelta(seconds=4))

    # 2. Cymbal Bank (cymbal-bank)
    bnk_count = max(2, int(round(5 * w)))
    bnk_sample = rng.sample(by_bu["cymbal-bank"], min(len(by_bu["cymbal-bank"]), bnk_count))
    for idx, u in enumerate(bnk_sample):
        ws = workstations[u["primary_workstation"]]
        t0 = rand_dt()
        add_ev("cymbal-bank", "WINDOWS_DHCP", gen_windows_dhcp_benign(ws, t0, rng), t0)
        add_ev("cymbal-bank", "ZSCALER_WEBPROXY", gen_zscaler_webproxy_benign(u, ws, t0 + timedelta(seconds=1), rng), t0 + timedelta(seconds=1))
        add_ev("cymbal-bank", "WORKSPACE_ACTIVITY", gen_workspace_activity_drive(u, ws, t0 + timedelta(seconds=2), rng), t0 + timedelta(seconds=2))
        add_ev("cymbal-bank", "CHROME_MANAGEMENT", gen_chrome_management_benign(u, ws, t0 + timedelta(seconds=3), rng), t0 + timedelta(seconds=3))
        peer = bnk_sample[(idx + 1) % len(bnk_sample)]
        add_ev("cymbal-bank", "GMAIL_LOGS", gen_gmail_logs_benign(u, peer, t0 + timedelta(seconds=4), rng), t0 + timedelta(seconds=4))
    t_bq = rand_dt()
    add_ev("cymbal-bank", "GCP_CLOUDAUDIT", gen_gcp_cloudaudit_benign("cymbal-bank", "sa-bq-treasury-etl@cymbal-bank-prod.iam.gserviceaccount.com", "10.110.20.20", t_bq, rng), t_bq)

    # 3. Cymbal Fintech (cymbal-fintech) - guarantee at least 1 Ubuntu workstation in sample
    fin_count = max(2, int(round(5 * w)))
    fin_pool = by_bu["cymbal-fintech"]
    fin_sample = rng.sample(fin_pool, min(len(fin_pool), fin_count))
    if not any("Ubuntu" in workstations[u["primary_workstation"]].get("os", "") for u in fin_sample):
        ubu_fin = [u for u in fin_pool if "Ubuntu" in workstations[u["primary_workstation"]].get("os", "")]
        if ubu_fin:
            fin_sample[0] = rng.choice(ubu_fin)
    for u in fin_sample:
        ws = workstations[u["primary_workstation"]]
        t0 = rand_dt()
        add_ev("cymbal-fintech", "GITHUB", gen_github_benign(u, ws, t0, rng), t0)
        add_ev("cymbal-fintech", "AWS_CLOUDTRAIL", gen_aws_cloudtrail_benign(u, ws, t0 + timedelta(seconds=1), rng), t0 + timedelta(seconds=1))
        add_ev("cymbal-fintech", "GCP_CLOUDAUDIT", gen_gcp_cloudaudit_benign("cymbal-fintech", u["email"], ws["ip"], t0 + timedelta(seconds=2), rng), t0 + timedelta(seconds=2))
        if "Ubuntu" in ws.get("os", ""):
            add_ev("cymbal-fintech", "INFOBLOX_DHCP", gen_infoblox_dhcp_benign(ws, t0, rng), t0)
            add_ev("cymbal-fintech", "AUDITD", gen_auditd_benign(ws, u, t0 + timedelta(seconds=2), rng), t0 + timedelta(seconds=2))
            add_ev("cymbal-fintech", "NIX_SYSTEM", gen_nix_system_benign(ws, u, t0 + timedelta(seconds=3), rng), t0 + timedelta(seconds=3))
    t_portal = rand_dt()
    add_ev("cymbal-fintech", "GCP_LOADBALANCING", gen_gcp_loadbalancing_benign(t_portal, rng), t_portal)
    add_ev("cymbal-fintech", "IIS", gen_iis_benign(t_portal, rng), t_portal)
    add_ev("cymbal-fintech", "GCP_DNS", gen_gcp_dns_benign(t_portal + timedelta(seconds=1), rng), t_portal + timedelta(seconds=1))
    add_ev("cymbal-fintech", "GCP_VPC_FLOW", gen_gcp_vpc_flow_benign(t_portal + timedelta(seconds=2), rng), t_portal + timedelta(seconds=2))

    # 4. Cymbal Labs & Energy (cymbal-labs)
    lab_count = max(2, int(round(4 * w)))
    for u in rng.sample(by_bu["cymbal-labs"], min(len(by_bu["cymbal-labs"]), lab_count)):
        ws = workstations[u["primary_workstation"]]
        t0 = rand_dt()
        add_ev("cymbal-labs", "NOZOMI_GUARDIAN", gen_nozomi_guardian_benign(t0, rng), t0)
        add_ev("cymbal-labs", "WINEVTLOG", gen_winevtlog_benign(ws["fqdn"], t0 + timedelta(seconds=1), rng), t0 + timedelta(seconds=1))
        add_ev("cymbal-labs", "WORKSPACE_ACTIVITY", gen_workspace_activity_drive(u, ws, t0 + timedelta(seconds=2), rng), t0 + timedelta(seconds=2))
        add_ev("cymbal-labs", "CHROME_MANAGEMENT", gen_chrome_management_benign(u, ws, t0 + timedelta(seconds=3), rng), t0 + timedelta(seconds=3))

    return batches


def import_batches(
    headers: dict, batches: dict[tuple[str, str], list[dict]], dry_run: bool = False
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for (ns, lt), entries in sorted(batches.items()):
        if not entries:
            continue
        key = f"{ns}:{lt}"
        if dry_run:
            counts[key] = counts.get(key, 0) + len(entries)
            continue
        url = f"{BASE_URL}/logTypes/{lt}/logs:import"
        chunk_size = 200
        for i in range(0, len(entries), chunk_size):
            chunk = entries[i : i + chunk_size]
            logs_payload = []
            for item in chunk:
                entry = {
                    "data": base64.b64encode(item["raw"].encode("utf-8")).decode("ascii"),
                    "log_entry_time": item["log_entry_time"],
                    "environment_namespace": item["namespace"],
                }
                if ENABLE_DEMO_INGESTION_LABELS:
                    entry["labels"] = {
                        "replayedFrom": {"value": "CymbalNoiseEngine"},
                        "sourceUsecase": {"value": "BACKGROUND_NOISE"},
                        "sourceFolder": {"value": "CymbalGroup"},
                    }
                logs_payload.append(entry)
            payload = {
                "inline_source": {
                    "forwarder": FORWARDER_RESOURCE,
                    "logs": logs_payload,
                }
            }
            api_request("POST", url, headers, payload, timeout=60)
            counts[key] = counts.get(key, 0) + len(chunk)
    return counts


# ==============================================================================
# 4. RUNPARSER VERIFICATION ACROSS ALL 19 EVENT & 5 ENTITY LOG TYPES
# ==============================================================================

def get_active_cbn(headers: dict, lt: str) -> str:
    if lt == "GITHUB":
        with open(f"{CBN_ROOT}/configs/GITHUB/default/github.conf", "r", encoding="utf-8") as f:
            txt = f.read()

        def repl(m):
            inc_name = (m.group(1) or m.group(2)).strip()
            for sub in ["configs/libs", "include", "configs/GITHUB/default"]:
                p = f"{CBN_ROOT}/{sub}/{inc_name}"
                try:
                    with open(p, "r", encoding="utf-8") as inf:
                        return inf.read()
                except FileNotFoundError:
                    pass
            return m.group(0)

        inlined = re.sub(r'@include\s*(?:\[\s*"([^"]+)"\s*\]|([^\s\n]+))', repl, txt)
        return base64.b64encode(inlined.encode()).decode()

    res = api_request("GET", f"{BASE_URL}/logTypes/{lt}/parsers?pageSize=20", headers)
    parsers = res.get("parsers", [])
    for p in parsers:
        if p.get("state") == "ACTIVE":
            return p.get("cbn")
    return parsers[0].get("cbn")


def verify_all_templates_via_runparser(reg: dict, headers: dict):
    print("=== Verifying All 19 Event & 5 Entity Log Types via runParser on your-gcp-project-id ===")
    now_dt = datetime.now(timezone.utc) - timedelta(seconds=30)
    ev_batches = generate_tick_events(reg, now_dt, interval_minutes=5, scale=2.0)
    ent_batches = build_entity_batches(reg, now_dt)

    samples_by_lt: dict[str, list[str]] = {}
    for (_, lt), items in list(ev_batches.items()) + list(ent_batches.items()):
        for it in items[:2]:
            samples_by_lt.setdefault(lt, []).append(it["raw"])

    all_passed = True
    for lt, lines in sorted(samples_by_lt.items()):
        cbn = get_active_cbn(headers, lt)
        body = {
            "parser": {"cbn": cbn},
            "log": [base64.b64encode(l.encode()).decode() for l in lines[:3]],
            "statedump_allowed": False,
        }
        res = api_request("POST", f"{BASE_URL}/logTypes/{lt}:runParser", headers, body)
        results = res.get("runParserResults", [])
        ok_cnt = 0
        errs = []
        for r in results:
            if "error" in r:
                errs.append(r["error"])
            elif r.get("parsedEvents", {}).get("events") or r.get("parsedEntities", {}).get("entities"):
                ok_cnt += 1
            else:
                errs.append("Empty parsed output")
        status = "PASS" if len(errs) == 0 and ok_cnt == len(results) else "FAIL"
        if status != "PASS":
            all_passed = False
        print(f"  [{status}] {lt:22s}: {ok_cnt}/{len(results)} parsed cleanly | errors={len(errs)}")
        if errs:
            print("    Sample error:", errs[0])

    if not all_passed:
        raise RuntimeError("One or more noise templates failed runParser verification")
    print(f"[+] All {len(samples_by_lt)} log types passed runParser with 0 errors!")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["verify", "tick", "backfill", "daemon"], default="tick")
    parser.add_argument("--interval-minutes", type=int, default=5)
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--interval-seconds", type=int, default=60)
    parser.add_argument("--refresh-entities", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)

    headers = {} if args.dry_run else get_headers()

    if args.mode == "verify":
        verify_all_templates_via_runparser(reg, headers)
        return

    now_utc = datetime.now(timezone.utc)
    manifest = {
        "executed_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": args.mode,
        "dry_run": args.dry_run,
        "entity_counts": {},
        "event_counts": {},
    }

    if args.refresh_entities or args.mode == "backfill":
        print("=== Refreshing Cymbal Group Entity Context Across All 4 BUs ===")
        ent_batches = build_entity_batches(reg, now_utc - timedelta(minutes=2))
        ent_counts = import_batches(headers, ent_batches, dry_run=args.dry_run)
        manifest["entity_counts"] = ent_counts
        for k, v in sorted(ent_counts.items()):
            print(f"  [ENTITY] {k:34s}: {v} records hydrated")

    if args.mode == "tick":
        print(f"\n=== Emitting Real-Time Background Noise Tick ({args.interval_minutes}m window) ===")
        ev_batches = generate_tick_events(reg, now_utc - timedelta(seconds=10), interval_minutes=args.interval_minutes, scale=1.5)
        ev_counts = import_batches(headers, ev_batches, dry_run=args.dry_run)
        manifest["event_counts"] = ev_counts
        for k, v in sorted(ev_counts.items()):
            print(f"  [EVENT]  {k:34s}: {v} events ingested")

    elif args.mode == "backfill":
        print(f"\n=== Backfilling {args.hours}-Hour Diurnal Background Noise Curve Across All 4 BUs ===")
        combined_batches: dict[tuple[str, str], list[dict]] = {}
        # Emit 1 tick per hour across args.hours
        for h_back in range(args.hours, 0, -1):
            slice_end = now_utc - timedelta(hours=h_back - 1, seconds=15)
            tick_b = generate_tick_events(reg, slice_end, interval_minutes=55, scale=1.0)
            for k, items in tick_b.items():
                combined_batches.setdefault(k, []).extend(items)
        ev_counts = import_batches(headers, combined_batches, dry_run=args.dry_run)
        manifest["event_counts"] = ev_counts
        total_evs = sum(ev_counts.values())
        print(f"[+] Ingested {total_evs} diurnal background events across {len(ev_counts)} BU/log-type streams:")
        for k, v in sorted(ev_counts.items()):
            print(f"  [BACKFILL] {k:34s}: {v} events ingested")

    elif args.mode == "daemon":
        os.makedirs(DIST_DIR, exist_ok=True)
        ticks_jsonl_path = os.path.join(DIST_DIR, "cymbal_noise_daemon_ticks.jsonl")
        state_json_path = os.path.join(DIST_DIR, "cymbal_noise_daemon_state.json")
        tick_win_min = max(1, int(round(args.interval_seconds / 60.0)))
        started_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(
            f"=== Starting Continuous Cymbal Noise Daemon (pid={os.getpid()}, interval={args.interval_seconds}s, window={tick_win_min}m) ===",
            flush=True,
        )
        state = {
            "pid": os.getpid(),
            "started_at_utc": started_str,
            "interval_seconds": args.interval_seconds,
            "tick_window_minutes": tick_win_min,
            "last_tick_at_utc": None,
            "last_entity_refresh_at_utc": None,
            "total_ticks_completed": 0,
            "total_events_ingested": 0,
            "total_entities_hydrated": 0,
            "total_errors": 0,
            "by_namespace_totals": {},
            "by_log_type_totals": {},
        }
        if os.path.exists(state_json_path):
            try:
                with open(state_json_path, "r", encoding="utf-8") as sf:
                    prev = json.load(sf)
                for k in ["total_ticks_completed", "total_events_ingested", "total_entities_hydrated", "total_errors", "by_namespace_totals", "by_log_type_totals"]:
                    if k in prev:
                        state[k] = prev[k]
                state["pid"] = os.getpid()
                state["restarted_at_utc"] = started_str
            except Exception:
                pass

        last_entity_refresh = 0.0
        while True:
            t_start = time.time()
            t_now = datetime.now(timezone.utc)
            t_now_str = t_now.strftime("%Y-%m-%dT%H:%M:%SZ")
            tick_record = {
                "tick_at_utc": t_now_str,
                "diurnal_weight": round(diurnal_weight(t_now), 3),
                "entity_refresh": False,
                "entity_counts": {},
                "event_counts": {},
                "total_events": 0,
                "duration_ms": 0,
                "error": None,
            }
            try:
                headers = {} if args.dry_run else get_headers()
                if time.time() - last_entity_refresh >= 6 * 3600:
                    ent_batches = build_entity_batches(reg, t_now - timedelta(seconds=30))
                    ent_counts = import_batches(headers, ent_batches, dry_run=args.dry_run)
                    last_entity_refresh = time.time()
                    tick_record["entity_refresh"] = True
                    tick_record["entity_counts"] = ent_counts
                    state["last_entity_refresh_at_utc"] = t_now_str
                    state["total_entities_hydrated"] += sum(ent_counts.values())
                    print(
                        f"[{t_now.strftime('%Y-%m-%d %H:%M:%SZ')}] Hydrated {sum(ent_counts.values())} entity context records across 4 BUs",
                        flush=True,
                    )

                ev_batches = generate_tick_events(
                    reg, t_now - timedelta(seconds=5), interval_minutes=tick_win_min, scale=1.5
                )
                ev_counts = import_batches(headers, ev_batches, dry_run=args.dry_run)
                tot_ev = sum(ev_counts.values())
                tick_record["event_counts"] = ev_counts
                tick_record["total_events"] = tot_ev
                tick_record["duration_ms"] = int((time.time() - t_start) * 1000)

                state["last_tick_at_utc"] = t_now_str
                state["total_ticks_completed"] += 1
                state["total_events_ingested"] += tot_ev
                for k, cnt in ev_counts.items():
                    ns, lt = k.split(":", 1)
                    state["by_namespace_totals"][ns] = state["by_namespace_totals"].get(ns, 0) + cnt
                    state["by_log_type_totals"][lt] = state["by_log_type_totals"].get(lt, 0) + cnt

                print(
                    f"[{t_now.strftime('%Y-%m-%d %H:%M:%SZ')}] Tick #{state['total_ticks_completed']}: emitted {tot_ev} events across {len(ev_counts)} streams (w={tick_record['diurnal_weight']}, {tick_record['duration_ms']}ms)",
                    flush=True,
                )
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                tick_record["error"] = err_msg
                tick_record["duration_ms"] = int((time.time() - t_start) * 1000)
                state["total_errors"] += 1
                print(f"[{t_now.strftime('%Y-%m-%d %H:%M:%SZ')}] [ERROR] Daemon tick failed: {err_msg}", flush=True)

            with open(ticks_jsonl_path, "a", encoding="utf-8") as tf:
                tf.write(json.dumps(tick_record) + "\n")
            with open(state_json_path, "w", encoding="utf-8") as sf:
                json.dump(state, sf, indent=2)

            # Sync daemon state and tick ledger to gs://your-cymbal-demoverse-2026-bucket/state/
            if not args.dry_run:
                try:
                    for local_p, gcs_obj in [
                        (state_json_path, "state/daemon_state.json"),
                        (ticks_jsonl_path, "state/daemon_ticks.jsonl"),
                    ]:
                        with open(local_p, "rb") as gf:
                            raw_bytes = gf.read()
                        gcs_url = f"https://storage.googleapis.com/upload/storage/v1/b/your-cymbal-demoverse-2026-bucket/o?uploadType=media&name={gcs_obj}"
                        greq = urllib.request.Request(gcs_url, data=raw_bytes, headers=headers, method="POST")
                        with urllib.request.urlopen(greq, timeout=30) as gresp:
                            gresp.read()
                except Exception as gexc:
                    print(f"[{t_now.strftime('%Y-%m-%d %H:%M:%SZ')}] [WARN] GCS state sync warning: {gexc}", flush=True)

            elapsed = time.time() - t_start
            sleep_sec = max(5.0, args.interval_seconds - elapsed)
            time.sleep(sleep_sec)

    os.makedirs(DIST_DIR, exist_ok=True)
    out_path = os.path.join(DIST_DIR, "cymbal_noise_engine_manifest.json")
    existing = {}
    if os.path.exists(out_path):
        try:
            with open(out_path, "r", encoding="utf-8") as f:
                existing = json.load(f)
        except Exception:
            existing = {}
    existing.setdefault("runs", {})[args.mode] = manifest
    existing["latest_mode"] = args.mode
    existing["updated_at_utc"] = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(existing, f, indent=2)
    print(f"\n[+] Saved noise execution manifest to {out_path}")


if __name__ == "__main__":
    main()
