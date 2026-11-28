#!/usr/bin/env python3
"""Compiles Use Case 24 (EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD) in Cymbal Bank.

Synthesizes Log Jammer-guided raw telemetry for 2026 Risk 10 (Cyber-Enabled
Financial Fraud & Executive Impersonation) in Cymbal Bank (cymbal-bank, GCP
project cymbal-bank-prod, domain bank.cymbalgroup.com).
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os

PROTO_DIR = "."


def fmt_iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fmt_iso_nano(dt: datetime, nanos: int = 519283746) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_insert_id(seed_str: str) -> str:
    return hashlib.sha256(f"insert:{seed_str}".encode("utf-8")).hexdigest()[:16]


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def ad_dn_dc_parts(ad_domain: str) -> str:
    return ",".join(f"DC={part}" for part in ad_domain.split("."))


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
    sa_list = []
    if asset.get("attached_service_account"):
        sa_list.append(
            {
                "email": asset["attached_service_account"],
                "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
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
                "canIpForward": False,
                "cpuPlatform": "Intel Cascade Lake",
                "creationTimestamp": creation_iso,
                "deletionProtection": False,
                "description": asset["role"],
                "id": asset["gcp_instance_id"],
                "lastStartTimestamp": start_iso,
                "machineType": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a/machineTypes/n2-standard-4",
                "name": hostname,
                "networkInterfaces": [nic],
                "serviceAccounts": sa_list,
                "status": "RUNNING",
                "zone": f"https://www.googleapis.com/compute/v1/projects/{proj_id}/zones/us-central1-a",
            },
        },
        "ancestors": [f"projects/{proj_num}", f"organizations/{org_id}"],
    }


def build_gcp_iam_context_record(
    sa: dict,
    bu: dict,
    admin_emails: list[str],
    org_id: str = "65929162616",
) -> dict:
    proj_id = bu["gcp_project_id"]
    proj_num = bu["gcp_project_number"]
    sa_email = sa["principal_id"]
    return {
        "name": f"//iam.googleapis.com/projects/{proj_id}/serviceAccounts/{sa_email}",
        "assetType": "iam.googleapis.com/ServiceAccount",
        "resource": {
            "version": "v1",
            "discoveryDocumentUri": "https://www.googleapis.com/discovery/v1/apis/iam/v1/rest",
            "discoveryName": "ServiceAccount",
            "parent": f"//cloudresourcemanager.googleapis.com/projects/{proj_num}",
            "data": {
                "displayName": sa["display_name"],
                "email": sa_email,
                "name": f"projects/{proj_id}/serviceAccounts/{sa_email}",
                "oauth2ClientId": sa["unique_id"],
                "projectId": proj_id,
                "uniqueId": sa["unique_id"],
            },
        },
        "iamPolicy": {
            "bindings": [
                {
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": [f"user:{e}" for e in admin_emails],
                }
            ]
        },
        "ancestors": [f"projects/{proj_num}", f"organizations/{org_id}"],
    }


def build_workspace_user_record(u: dict, all_users: dict, business_units: dict, ts_iso: str, is_admin: bool = False) -> dict:
    uid = u["uid"]
    bu_cfg = business_units[u["business_unit"]]
    ws_id = det_workspace_numeric_id(uid)
    etag_hash = hashlib.sha256(f"etag:{uid}:{ts_iso}".encode("utf-8")).hexdigest()[:28]
    mgr_uid = u.get("manager")
    mgr_email = all_users[mgr_uid]["email"] if mgr_uid and mgr_uid in all_users else "amal.c@bank.cymbalgroup.com"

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
        "isDelegatedAdmin": False,
        "lastLoginTime": ts_iso,
        "creationTime": "2024-06-15T12:00:00.000Z",
        "agreedToTerms": True,
        "suspended": False,
        "archived": False,
        "changePasswordAtNextLogin": False,
        "ipWhitelisted": False,
        "languages": [{"languageCode": "en", "preference": "preferred"}],
        "customerId": "C08cymbalbnk",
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
        "addresses": [{"type": "work", "formatted": formatted_addr, "country": hq_loc["country"], "primary": True}],
        "relations": [{"value": mgr_email, "type": "manager"}],
    }


def build_ad_user_record(u: dict, all_users: dict, bu_cfg: dict) -> dict:
    ad_dom = bu_cfg["ad_domain"]
    dc_str = ad_dn_dc_parts(ad_dom)
    sid = u["ad_sid"]
    dom_sid = "-".join(sid.split("-")[:-1])
    mgr_uid = u.get("manager")
    mgr_cn = all_users[mgr_uid]["display_name"] if mgr_uid and mgr_uid in all_users else "Amal C."
    mgr_dept = all_users[mgr_uid]["department"] if mgr_uid and mgr_uid in all_users else "Executive"
    return {
        "ObjectClass": "user",
        "ObjectGUID": det_uuid(f"ad_user_guid:{u['uid']}"),
        "SamAccountName": u["ad_samaccountname"],
        "sAMAccountName": u["ad_samaccountname"],
        "UserPrincipalName": u["email"],
        "userPrincipalName": u["email"],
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
        "objectCategory": f"CN=Person,CN=Schema,CN=Configuration,{dc_str}",
        "DistinguishedName": f"CN={u['display_name']},OU={u['department']},{dc_str}",
        "Manager": f"CN={mgr_cn},OU={mgr_dept},{dc_str}",
        "SID": {
            "BinaryLength": 28,
            "AccountDomainSid": {
                "BinaryLength": 24,
                "AccountDomainSid": dom_sid,
                "Value": dom_sid,
            },
            "Value": sid,
        },
    }


def build_ad_computer_record(ws: dict, dom_sid: str, bu_cfg: dict) -> dict:
    ad_dom = bu_cfg["ad_domain"]
    dc_str = ad_dn_dc_parts(ad_dom)
    comp_rid = 3000 + int(ws["hostname"].split("-")[-1])
    comp_sid = f"{dom_sid}-{comp_rid}"
    return {
        "ObjectClass": "computer",
        "ObjectGUID": ws["asset_uuid"],
        "DNSHostName": ws["fqdn"],
        "Name": ws["hostname"],
        "CN": ws["hostname"],
        "cn": ws["hostname"],
        "SamAccountName": f"{ws['hostname']}$",
        "UserPrincipalName": None,
        "Enabled": True,
        "IPv4Address": ws["ip"],
        "OperatingSystem": ws["os"],
        "OperatingSystemVersion": "11.0.26100",
        "objectCategory": f"CN=Computer,CN=Schema,CN=Configuration,{dc_str}",
        "DistinguishedName": f"CN={ws['hostname']},OU=Workstations,{dc_str}",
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


def build_yaral_rules() -> dict[str, str]:
    r1 = r"""rule demoverse_bec_executive_impersonation_and_forwarding_rule {
  meta:
    author = "Cymbal Bank Detection Engineering"
    description = "Detects inbound executive impersonation and vendor billing thread hijacking in GMAIL_LOGS followed by Google Workspace out-of-domain email forwarding and Gmail setting modification in Cymbal Bank Wealth & Treasury Operations."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Initial Access, Persistence, Collection"
    mitre_attack_technique = "T1566.002, T1114.003, T1098"
    use_case = "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $gmail.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-bank"
    $gmail.metadata.log_type = "GMAIL_LOGS"
    $gmail.network.email.subject = /URGENT:.*Escrow\s*Wire|Updated\s*SWIFT\s*Beneficiary/ nocase

    $fwd.metadata.base_labels.namespaces = $ns
    $fwd.metadata.log_type = "WORKSPACE_ACTIVITY"
    (
      $fwd.metadata.product_event_type = "email_forwarding_out_of_domain" or
      $fwd.metadata.product_event_type = "CREATE_GMAIL_SETTING" or
      $fwd.metadata.product_event_type = "CHANGE_GMAIL_SETTING"
    )

  match:
    $ns over 30m

  outcome:
    $risk_score = max(92)
    $treasury_targets = array_distinct($fwd.principal.user.email_addresses)
    $spoofed_subjects = array_distinct($gmail.network.email.subject)
    $attacker_ips = array_distinct($fwd.principal.ip)

  condition:
    $gmail and $fwd
}
"""

    r2 = r"""rule demoverse_bec_tooglebox_recall_and_alert_center_evasion {
  meta:
    author = "Cymbal Bank Detection Engineering"
    description = "Detects a compromised Cymbal Bank Treasury analyst authorizing ToogleBox Recall OAuth application to retract wire confirmation emails and deleting Google Workspace Alert Center security alerts."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Persistence, Defense Evasion"
    mitre_attack_technique = "T1671, T1685.002"
    use_case = "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $recall.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-bank"
    $recall.metadata.log_type = "WORKSPACE_ACTIVITY"
    $recall.metadata.product_name = "token"
    $recall.metadata.product_event_type = "authorize"
    $recall.principal.user.email_addresses = $user_email
    $recall.target.resource.name = /ToogleBox Recall/ nocase

    $alert_del.metadata.base_labels.namespaces = $ns
    $alert_del.metadata.log_type = "WORKSPACE_ACTIVITY"
    $alert_del.metadata.product_name = "admin"
    $alert_del.metadata.product_event_type = /ALERT_CENTER.*DELETE_ALERT|DELETE_ALERT/
    $alert_del.principal.user.email_addresses = $user_email

  match:
    $ns, $user_email over 30m

  outcome:
    $risk_score = max(95)
    $compromised_analysts = array_distinct($user_email)
    $oauth_apps = array_distinct($recall.target.resource.name)
    $attacker_ips = array_distinct($recall.principal.ip)

  condition:
    $recall and $alert_del
}
"""

    r3 = r"""rule demoverse_bec_unauthorized_treasury_swift_wire_settlement {
  meta:
    author = "Cymbal Bank Detection Engineering"
    description = "Correlates GCP Cloud Audit emailForwardingOutOfDomain and BigQuery swift_wire_settlements ledger mutation with Secret Manager SWIFT signing key access in cymbal-bank-prod."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Collection, Credential Access, Impact"
    mitre_attack_technique = "T1114.003, T1555.006, T1565.001"
    use_case = "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $email_fwd.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-bank"
    $email_fwd.metadata.log_type = "GCP_CLOUDAUDIT"
    $email_fwd.metadata.product_event_type = /emailForwardingOutOfDomain/ nocase

    $swift_wire.metadata.base_labels.namespaces = $ns
    $swift_wire.metadata.log_type = "GCP_CLOUDAUDIT"
    (
      $swift_wire.metadata.product_event_type = /GetSecret/ nocase or
      $swift_wire.metadata.product_event_type = "google.cloud.bigquery.v2.JobService.InsertJob"
    )
    $swift_wire.target.resource.name = /swift-wire-hsm-signing-key|swift_wire_settlements/ nocase

  match:
    $ns over 30m

  outcome:
    $risk_score = max(99)
    $authorized_actors = array_distinct($swift_wire.principal.user.email_addresses)
    $target_resources = array_distinct($swift_wire.target.resource.name)
    $attacker_ips = array_distinct($swift_wire.principal.ip)

  condition:
    $email_fwd and $swift_wire
}
"""
    return {
        "demoverse_bec_executive_impersonation_and_forwarding_rule.yaral": r1,
        "demoverse_bec_tooglebox_recall_and_alert_center_evasion.yaral": r2,
        "demoverse_bec_unauthorized_treasury_swift_wire_settlement.yaral": r3,
    }


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()

    bu_cfg = reg["business_units"]["cymbal-bank"]
    proj_id = bu_cfg["gcp_project_id"]
    proj_num = bu_cfg["gcp_project_number"]
    org_id = "65929162616"

    cohort_uids = ["amal.c", "bola.e", "charlie.f", "cruz.g"]
    all_users = reg["users"]
    all_ws = reg["workstations"]

    vp_u = all_users["amal.c"]
    victim_uid = "bola.e" if cycle_idx == 1 else "charlie.f"
    sec_uid = "charlie.f" if cycle_idx == 1 else "cruz.g"
    victim_u = all_users[victim_uid]
    sec_u = all_users[sec_uid]
    victim_ws = all_ws[victim_u["primary_workstation"]]

    bq_runner = reg["infrastructure_assets"]["cym-bank-bq-runner01"]
    treasury_sa = reg["service_accounts"]["sa-bq-treasury-etl"]

    bec_ip = "198.51.100.204" if cycle_idx == 1 else "198.51.100.219"
    spoof_exec_sender = f"alex.a-ceo-{salt_lower}@my-own-personal-domain.com"
    spoof_vendor_sender = f"billing-settlement-{salt_lower}@myownpersonaldomain.com"
    ext_fwd_dest = f"wire-settlement-audit-{salt_lower}@my-own-personal-domain.com"
    recall_client_id = f"882910492018-{salt_lower}.apps.googleusercontent.com"
    swift_secret_name = f"projects/{proj_id}/secrets/swift-wire-hsm-signing-key-{salt_lower}"
    bq_wire_table = f"projects/{proj_id}/datasets/treasury_core/tables/swift_wire_settlements_{salt_lower}"

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD", cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    # 1. EVENTS/GMAIL_LOGS.log (2 events)
    t_gm1 = int(base_dt.timestamp() * 1_000_000)
    t_gm2 = int((base_dt + timedelta(seconds=12)).timestamp() * 1_000_000)
    gmail_events = [
        {
            "event_info": {
                "timestamp_usec": str(t_gm1),
                "elapsed_time_usec": "48210",
                "success": True,
            },
            "message_info": {
                "action_type": "2",
                "rfc2822_message_id": f"<bec.exec.{salt_lower}.01@mx.my-own-personal-domain.com>",
                "subject": f"URGENT: Project Northstar M&A Escrow Wire Authorization ($14,850,000) [{salt}]",
                "payload_size": "4892",
                "source": {
                    "address": spoof_exec_sender,
                    "service": "smtp-inbound",
                    "from_header_address": spoof_exec_sender,
                    "from_header_displayname": "Alex A. (CEO - Cymbal Group)",
                },
                "destination": [
                    {
                        "address": victim_u["email"],
                        "service": "gmail-ui",
                        "selector": "gmail",
                    },
                    {
                        "address": vp_u["email"],
                        "service": "gmail-ui",
                        "selector": "gmail",
                    },
                ],
                "flattened_destinations": f"gmail-ui:gmail:{victim_u['email']},gmail-ui:gmail:{vp_u['email']}",
                "connection_info": {
                    "client_ip": bec_ip,
                    "failed_smtp_out_connect_ip": [],
                    "smtp_tls_state": "1",
                    "smtp_reply_code": "250",
                    "smtp_user_agent_ip": bec_ip,
                    "is_intra_domain": False,
                    "authenticated_domain": [],
                    "is_internal": False,
                    "dkim_pass": False,
                    "spf_pass": False,
                },
                "is_policy_check_for_sender": False,
                "num_message_attachments": "1",
                "message_set": [{"type": "1"}, {"type": "11"}],
                "triggered_rule_info": [],
                "smime_content_type": "0",
                "link_domain": ["my-own-personal-domain.com"],
                "attachment": [
                    {
                        "file_extension_type": "pdf",
                        "sha256": hashlib.sha256(f"swift_escrow_instr:{salt}".encode()).hexdigest(),
                        "malware_family": "ATTACHMENT_UNSCANNED",
                    }
                ],
            },
        },
        {
            "event_info": {
                "timestamp_usec": str(t_gm2),
                "elapsed_time_usec": "41920",
                "success": True,
            },
            "message_info": {
                "action_type": "2",
                "rfc2822_message_id": f"<bec.vendor.{salt_lower}.02@mx.myownpersonaldomain.com>",
                "subject": f"RE: Updated SWIFT Beneficiary Account & Clearing Routing Instructions [{salt}]",
                "payload_size": "5640",
                "source": {
                    "address": spoof_vendor_sender,
                    "service": "smtp-inbound",
                    "from_header_address": spoof_vendor_sender,
                    "from_header_displayname": "Northstar Escrow Settlement Desk",
                },
                "destination": [
                    {
                        "address": victim_u["email"],
                        "service": "gmail-ui",
                        "selector": "gmail",
                    }
                ],
                "flattened_destinations": f"gmail-ui:gmail:{victim_u['email']}",
                "connection_info": {
                    "client_ip": bec_ip,
                    "failed_smtp_out_connect_ip": [],
                    "smtp_tls_state": "1",
                    "smtp_reply_code": "250",
                    "smtp_user_agent_ip": bec_ip,
                    "is_intra_domain": False,
                    "authenticated_domain": [],
                    "is_internal": False,
                    "dkim_pass": False,
                    "spf_pass": False,
                },
                "is_policy_check_for_sender": False,
                "num_message_attachments": "1",
                "message_set": [{"type": "1"}, {"type": "11"}],
                "triggered_rule_info": [],
                "smime_content_type": "0",
                "link_domain": ["myownpersonaldomain.com"],
                "attachment": [
                    {
                        "file_extension_type": "pdf",
                        "sha256": hashlib.sha256(f"updated_swift_routing:{salt}".encode()).hexdigest(),
                        "malware_family": "ATTACHMENT_UNSCANNED",
                    }
                ],
            },
        },
    ]
    with open(os.path.join(ev_dir, "GMAIL_LOGS.log"), "w", encoding="utf-8") as f:
        for ev in gmail_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 2. EVENTS/WORKSPACE_ACTIVITY.log (6 events)
    v_prof_id = det_workspace_numeric_id(victim_u["uid"])
    ws_act_events = [
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=25)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws1".encode()).hexdigest()[:12], 16)),
                "applicationName": "user_accounts",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "email_forwarding_change",
                    "name": "email_forwarding_out_of_domain",
                    "parameters": [
                        {"name": "email_forwarding_destination_address", "value": ext_fwd_dest}
                    ],
                }
            ],
        },
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=38)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws2".encode()).hexdigest()[:12], 16)),
                "applicationName": "admin",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "EMAIL_SETTINGS",
                    "name": "CREATE_GMAIL_SETTING",
                    "parameters": [
                        {"name": "SETTING_NAME", "value": f"AutoForwardingRule_{salt}"},
                        {"name": "NEW_VALUE", "value": ext_fwd_dest},
                        {"name": "ORG_UNIT_NAME", "value": "Cymbal Bank/Wealth & Treasury Operations"},
                    ],
                }
            ],
        },
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=50)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws3".encode()).hexdigest()[:12], 16)),
                "applicationName": "admin",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "EMAIL_SETTINGS",
                    "name": "CHANGE_GMAIL_SETTING",
                    "parameters": [
                        {"name": "SETTING_NAME", "value": f"InboundFilterSuppressSWIFTAlerts_{salt}"},
                        {"name": "OLD_VALUE", "value": "INBOX_NOTIFY"},
                        {"name": "NEW_VALUE", "value": "ARCHIVE_AND_MARK_READ"},
                        {"name": "ORG_UNIT_NAME", "value": "Cymbal Bank/Wealth & Treasury Operations"},
                    ],
                }
            ],
        },
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=65)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws4".encode()).hexdigest()[:12], 16)),
                "applicationName": "token",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "authorize",
                    "name": "authorize",
                    "parameters": [
                        {"name": "client_id", "value": recall_client_id},
                        {"name": "app_name", "value": f"ToogleBox Recall Enterprise {salt}"},
                        {"name": "client_type", "value": "WEB"},
                        {"name": "scope", "multiValue": ["https://mail.google.com/"]},
                    ],
                }
            ],
        },
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=80)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws5".encode()).hexdigest()[:12], 16)),
                "applicationName": "admin",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "USER_SETTINGS",
                    "name": "DOWNLOAD_USERLIST_CSV",
                    "parameters": [
                        {"name": "USER_EMAIL", "value": victim_u["email"]},
                    ],
                }
            ],
        },
        {
            "kind": "admin#reports#activity",
            "id": {
                "time": fmt_iso_ms(base_dt + timedelta(seconds=95)),
                "uniqueQualifier": str(int(hashlib.sha256(f"{salt}:bec_ws6".encode()).hexdigest()[:12], 16)),
                "applicationName": "admin",
                "customerId": "C08cymbalbnk",
            },
            "actor": {
                "callerType": "USER",
                "email": victim_u["email"],
                "profileId": v_prof_id,
            },
            "ipAddress": bec_ip,
            "events": [
                {
                    "type": "ALERT_CENTER",
                    "name": "ALERT_CENTER_DELETE_ALERT",
                    "parameters": [
                        {"name": "ALERT_ID", "value": f"bec-wire-anomaly-{salt_lower}"},
                    ],
                }
            ],
        },
    ]
    with open(os.path.join(ev_dir, "WORKSPACE_ACTIVITY.log"), "w", encoding="utf-8") as f:
        for ev in ws_act_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 3. EVENTS/GCP_CLOUDAUDIT.log (3 events)
    ca_events = [
        {
            "insertId": det_insert_id(f"{salt}:bec_ca1"),
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
            "operation": {
                "first": True,
                "id": f"op-emailfwd-{salt_lower}",
                "last": True,
                "producer": "admin.googleapis.com",
            },
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {
                    "principalEmail": victim_u["email"],
                },
                "authorizationInfo": [
                    {
                        "granted": True,
                        "permission": "admin.directory.users.update",
                        "resource": f"projects/{proj_id}/users/{victim_u['email']}",
                    }
                ],
                "methodName": "google.admin.AdminService.emailForwardingOutOfDomain",
                "request": {
                    "destinationAddress": ext_fwd_dest,
                    "sourceUser": victim_u["email"],
                },
                "requestMetadata": {
                    "callerIp": bec_ip,
                    "callerSuppliedUserAgent": "python-requests/2.32.3,gzip(gfe)",
                },
                "resourceName": f"projects/{proj_id}/users/{victim_u['email']}",
                "serviceName": "admin.googleapis.com",
                "status": {"code": 0},
            },
            "receiveTimestamp": fmt_iso_nano(base_dt + timedelta(seconds=111)),
            "resource": {
                "labels": {"project_id": proj_id},
                "type": "audited_resource",
            },
            "severity": "NOTICE",
            "timestamp": fmt_iso_nano(base_dt + timedelta(seconds=110)),
        },
        {
            "insertId": det_insert_id(f"{salt}:bec_ca2"),
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
            "operation": {
                "first": True,
                "id": f"op-swift-key-{salt_lower}",
                "last": True,
                "producer": "secretmanager.googleapis.com",
            },
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {
                    "principalEmail": victim_u["email"],
                },
                "authorizationInfo": [
                    {
                        "granted": True,
                        "permission": "secretmanager.secrets.get",
                        "resource": swift_secret_name,
                    }
                ],
                "methodName": "google.cloud.secretmanager.v1.SecretManagerService.GetSecret",
                "request": {
                    "@type": "type.googleapis.com/google.cloud.secretmanager.v1.GetSecretRequest",
                    "name": swift_secret_name,
                },
                "requestMetadata": {
                    "callerIp": bec_ip,
                    "callerSuppliedUserAgent": "python-requests/2.32.3,gzip(gfe)",
                },
                "resourceName": swift_secret_name,
                "serviceName": "secretmanager.googleapis.com",
                "status": {"code": 0},
            },
            "receiveTimestamp": fmt_iso_nano(base_dt + timedelta(seconds=126)),
            "resource": {
                "labels": {"project_id": proj_id},
                "type": "audited_resource",
            },
            "severity": "NOTICE",
            "timestamp": fmt_iso_nano(base_dt + timedelta(seconds=125)),
        },
        {
            "insertId": det_insert_id(f"{salt}:bec_ca3"),
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Fdata_access",
            "operation": {
                "first": True,
                "id": f"op-bq-swift-wire-{salt_lower}",
                "last": True,
                "producer": "bigquery.googleapis.com",
            },
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {
                    "principalEmail": victim_u["email"],
                },
                "authorizationInfo": [
                    {
                        "granted": True,
                        "permission": "bigquery.tables.updateData",
                        "resource": bq_wire_table,
                    }
                ],
                "methodName": "google.cloud.bigquery.v2.JobService.InsertJob",
                "request": {
                    "query": f"INSERT INTO `{proj_id}.treasury_core.swift_wire_settlements_{salt_lower}` (wire_id, beneficiary_iban, amount_usd, approved_by, status) VALUES ('WIRE-ESCROW-{salt}', 'CH9300762011623852957', 14850000.00, '{victim_u['email']}', 'RELEASED_IMMEDIATE')"
                },
                "requestMetadata": {
                    "callerIp": bec_ip,
                    "callerSuppliedUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0",
                },
                "resourceName": bq_wire_table,
                "serviceName": "bigquery.googleapis.com",
                "status": {"code": 0},
            },
            "receiveTimestamp": fmt_iso_nano(base_dt + timedelta(seconds=141)),
            "resource": {
                "labels": {"project_id": proj_id},
                "type": "bigquery_dataset",
            },
            "severity": "NOTICE",
            "timestamp": fmt_iso_nano(base_dt + timedelta(seconds=140)),
        },
    ]
    with open(os.path.join(ev_dir, "GCP_CLOUDAUDIT.log"), "w", encoding="utf-8") as f:
        for ev in ca_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 4. ENTITIES
    ent_ts = fmt_iso_ms(base_dt - timedelta(minutes=30))
    gce_rec = build_gcp_compute_context_record(
        bq_runner,
        bu_cfg,
        "2025-04-12T09:00:00.000-07:00",
        "2026-10-01T09:00:00.000-07:00",
        org_id,
    )
    with open(os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(gce_rec, separators=(",", ":")) + "\n")

    iam_rec = build_gcp_iam_context_record(
        treasury_sa,
        bu_cfg,
        [all_users[u]["email"] for u in cohort_uids],
        org_id,
    )
    with open(os.path.join(ent_dir, "GCP_IAM_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(iam_rec, separators=(",", ":")) + "\n")

    ws_user_lines = []
    ad_lines = []
    dom_sid = "-".join(victim_u["ad_sid"].split("-")[:-1])
    for uid in cohort_uids:
        u = all_users[uid]
        w = all_ws[u["primary_workstation"]]
        ws_user_lines.append(
            json.dumps(
                build_workspace_user_record(u, all_users, reg["business_units"], ent_ts, is_admin=(uid == "amal.c")),
                separators=(",", ":"),
            )
        )
        ad_lines.append(json.dumps(build_ad_user_record(u, all_users, bu_cfg), separators=(",", ":")))
        ad_lines.append(json.dumps(build_ad_computer_record(w, dom_sid, bu_cfg), separators=(",", ":")))

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_user_lines) + "\n")
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    snap_path = os.path.join(PROTO_DIR, "dist", "entity_context", "udm_entity_snapshot.jsonl")
    cohort_emails = {all_users[u]["email"] for u in cohort_uids} | {treasury_sa["principal_id"]}
    cohort_hosts = {all_ws[all_users[u]["primary_workstation"]]["hostname"] for u in cohort_uids} | {bq_runner["hostname"]}
    udm_out = []
    with open(snap_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            ent = obj.get("entity", {})
            if "user" in ent:
                if set(ent["user"].get("email_addresses", [])) & cohort_emails or ent["user"].get("userid") in cohort_uids:
                    udm_out.append(line)
            elif "asset" in ent:
                if ent["asset"].get("hostname") in cohort_hosts:
                    udm_out.append(line)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(udm_out) + "\n")

    # 5. Rules
    rules = build_yaral_rules()
    for rname, rtext in rules.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rtext)

    manifest = {
        "use_case": "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "gcp_project_id": proj_id,
        "gcp_project_number": proj_num,
        "impersonated_executive": "Alex A. (CEO - Cymbal Group)",
        "spoofed_sender": spoof_exec_sender,
        "compromised_treasury_analyst": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "workstation": victim_ws["hostname"],
            "ip": victim_ws["ip"],
        },
        "secondary_analyst": {
            "uid": sec_u["uid"],
            "email": sec_u["email"],
        },
        "treasury_vp": vp_u["email"],
        "bec_attacker_ip": bec_ip,
        "external_forwarding_destination": ext_fwd_dest,
        "swift_secret_name": swift_secret_name,
        "bq_wire_table": bq_wire_table,
        "wire_amount_usd": 14850000.00,
        "counts": {
            "GMAIL_LOGS": len(gmail_events),
            "WORKSPACE_ACTIVITY": len(ws_act_events),
            "GCP_CLOUDAUDIT": len(ca_events),
            "GCP_COMPUTE_CONTEXT": 1,
            "GCP_IAM_CONTEXT": 1,
            "WORKSPACE_USERS": len(ws_user_lines),
            "WINDOWS_AD": len(ad_lines),
            "UDM_ENTITY_CONTEXT": len(udm_out),
            "rules": len(rules),
        },
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main() -> None:
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    c1_dt = datetime(2026, 11, 8, 16, 20, 0, tzinfo=timezone.utc)
    c2_dt = datetime(2026, 11, 14, 16, 20, 0, tzinfo=timezone.utc)
    m1 = compile_cycle(reg, 1, c1_dt)
    m2 = compile_cycle(reg, 2, c2_dt)
    print(json.dumps({"cycle_01": m1, "cycle_02": m2}, indent=2))


if __name__ == "__main__":
    main()
