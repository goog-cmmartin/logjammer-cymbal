#!/usr/bin/env python3
"""Compiler for Use Case 16: EXFILTRATION (LogStory/usecases/EXFILTRATION).

Remaps legacy base-production / base-analytics / data-collection-project logs
into Cymbal Bank (cymbal-bank-prod, project number 918273645011, organization
65929162616, domain bank.cymbalgroup.com) across cycle_01 and cycle_02.
"""

import hashlib
import json
import os
import re

BASE_DIR = "."
RAW_DIR = os.path.join(BASE_DIR, "scratch/content/LogStory/usecases/EXFILTRATION")
PROTO_DIR = os.path.join(BASE_DIR, "scratch/prototype")
REG_PATH = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
DIST_UC_DIR = os.path.join(PROTO_DIR, "dist/use_cases/EXFILTRATION")
SNAP_PATH = os.path.join(PROTO_DIR, "dist/entity_context/udm_entity_snapshot.jsonl")

ORG_ID = "65929162616"
PROJ_ID = "cymbal-bank-prod"
PROJ_NUM = "918273645011"
DEFAULT_SA_EMAIL = f"{PROJ_NUM}-compute@developer.gserviceaccount.com"
DEFAULT_SA_UID = "104720023962864196622"
ETL_SA_EMAIL = f"sa-bq-treasury-etl@{PROJ_ID}.iam.gserviceaccount.com"
ETL_SA_UID = "109482716503928174620"


def shift_iso_ts(ts_str: str, base_epoch_offset: int = 120028800) -> str:
    # Shift Jan 2023 timestamps (~2023-01-19) by ~3.8 years into Nov 2026 (~2026-11-08)
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?Z$", ts_str)
    if not m:
        return ts_str
    import datetime
    frac = m.group(7) or ""
    dt = datetime.datetime(
        int(m.group(1)), int(m.group(2)), int(m.group(3)),
        int(m.group(4)), int(m.group(5)), int(m.group(6)),
        tzinfo=datetime.timezone.utc,
    )
    new_dt = dt + datetime.timedelta(seconds=base_epoch_offset)
    return new_dt.strftime("%Y-%m-%dT%H:%M:%S") + frac + "Z"


def build_rules() -> dict:
    r1 = """rule demoverse_exfiltration_leaked_sa_key_and_scoutsuite_recon {
  meta:
    author = "Google Cloud Security (Demoverse)"
    description = "Detects a compromised GCP Compute Engine default service account key reported via Gmail support notification or used with Scout Suite for IAM self-investigation and rogue Editor role binding in Cymbal Bank."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Initial Access, Discovery, Persistence"
    mitre_attack_technique = "T1078.004, T1069.003, T1098.001"
    scenario = "EXFILTRATION"
    business_unit = "cymbal-bank"

  events:
    $recon_or_alert.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-bank"
    (
      (
        $recon_or_alert.metadata.log_type = "GMAIL_LOGS" and
        $recon_or_alert.network.email.subject = /Compromised GCP Service Account Key: 918273645011-compute@developer\\.gserviceaccount\\.com/
      ) or
      (
        $recon_or_alert.metadata.log_type = "GCP_SECURITYCENTER_THREAT" and
        $recon_or_alert.metadata.product_event_type = "Discovery: Service Account Self-Investigation" and
        $recon_or_alert.principal.user.email_addresses = "918273645011-compute@developer.gserviceaccount.com"
      )
    )

    $iam_grant.metadata.base_labels.namespaces = $ns
    $iam_grant.principal.user.email_addresses = "918273645011-compute@developer.gserviceaccount.com"
    (
      (
        $iam_grant.metadata.log_type = "GCP_SECURITYCENTER_THREAT" and
        $iam_grant.metadata.product_event_type = "Persistence: IAM Anomalous Grant"
      ) or
      (
        $iam_grant.metadata.log_type = "GCP_CLOUDAUDIT" and
        $iam_grant.metadata.product_event_type = "SetIamPolicy"
      )
    )

  match:
    $ns over 2h

  outcome:
    $risk_score = max(85)
    $compromised_service_account = array_distinct($iam_grant.principal.user.email_addresses)
    $attacker_ips = array_distinct($iam_grant.principal.ip)
    $email_subjects = array_distinct($recon_or_alert.network.email.subject)
    $scc_categories = array_distinct($iam_grant.metadata.product_event_type)

  condition:
    $recon_or_alert and $iam_grant
}
"""

    r2 = """rule demoverse_exfiltration_bigquery_cloudsql_export_and_deletion {
  meta:
    author = "Google Cloud Security (Demoverse)"
    description = "Detects Security Command Center BigQuery data extraction, cross-project BigQuery table exfiltration, and Cloud SQL export to a public GCS bucket followed by destructive Cloud SQL instance deletion in Cymbal Bank."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Exfiltration, Impact"
    mitre_attack_technique = "T1567.002, T1485"
    scenario = "EXFILTRATION"
    business_unit = "cymbal-bank"

  events:
    $exfil.metadata.base_labels.namespaces = "cymbal-bank"
    $exfil.metadata.log_type = "GCP_SECURITYCENTER_THREAT"
    $exfil.principal.user.email_addresses = $sa_email
    (
      $exfil.metadata.product_event_type = "Exfiltration: BigQuery Data Extraction" or
      $exfil.metadata.product_event_type = "Exfiltration: BigQuery Data Exfiltration" or
      $exfil.metadata.product_event_type = "Exfiltration: CloudSQL Data Exfiltration"
    )

    $destroy.metadata.base_labels.namespaces = "cymbal-bank"
    $destroy.metadata.log_type = "GCP_CLOUDAUDIT"
    $destroy.metadata.product_event_type = "cloudsql.instances.delete"
    $destroy.principal.user.email_addresses = $sa_email

  match:
    $sa_email over 2h

  outcome:
    $risk_score = max(95)
    $exfil_categories = array_distinct($exfil.metadata.product_event_type)
    $target_resources = array_distinct($exfil.target.resource.name)
    $deleted_sql_instance = array_distinct($destroy.target.resource.name)
    $attacker_ips = array_distinct($exfil.principal.ip)

  condition:
    $exfil and $destroy
}
"""

    r3 = """rule demoverse_exfiltration_rogue_gce_creation_and_cryptomining {
  meta:
    author = "Google Cloud Security (Demoverse)"
    description = "Detects unauthorized GCE virtual machine provisioning via a compromised service account followed by Security Command Center Malware: Cryptomining Bad Domain DNS detections in Cymbal Bank."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Execution, Impact"
    mitre_attack_technique = "T1578.002, T1496"
    scenario = "EXFILTRATION"
    business_unit = "cymbal-bank"

  events:
    $vm_create.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-bank"
    $vm_create.metadata.log_type = "GCP_CLOUDAUDIT"
    $vm_create.metadata.product_event_type = "v1.compute.instances.insert"

    $miner_dns.metadata.base_labels.namespaces = $ns
    $miner_dns.metadata.log_type = "GCP_SECURITYCENTER_THREAT"
    $miner_dns.metadata.product_event_type = "Malware: Cryptomining Bad Domain"

  match:
    $ns over 2h

  outcome:
    $risk_score = max(80)
    $created_instances = array_distinct($vm_create.target.resource.name)
    $mining_domains = array_distinct($miner_dns.network.dns.questions.name)
    $scc_target_vms = array_distinct($miner_dns.target.resource.name)

  condition:
    #vm_create >= 3 and $miner_dns
}
"""
    return {
        "demoverse_exfiltration_leaked_sa_key_and_scoutsuite_recon.yaral": r1,
        "demoverse_exfiltration_bigquery_cloudsql_export_and_deletion.yaral": r2,
        "demoverse_exfiltration_rogue_gce_creation_and_cryptomining.yaral": r3,
    }


def compile_cycle(cycle_name: str, admin_uid: str, sec_uid: str, reg: dict, udm_snap_lines: list):
    salt = hashlib.sha256(f"EXFILTRATION:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    salt_l = salt.lower()

    out_dir = os.path.join(DIST_UC_DIR, cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    admin_user = reg["users"][admin_uid]
    sec_user = reg["users"][sec_uid]
    admin_email = admin_user["email"]
    sec_email = sec_user["email"]

    rogue_sa = f"sa-retail-sync-{salt_l}@{PROJ_ID}.iam.gserviceaccount.com"
    export_bucket = f"cymbal-bank-analytics-export-{salt_l}"
    ext_proj = f"ext-exfil-staging-{salt_l}"
    sql_inst = "sql-retail-customers"
    miner_vms = [
        f"cym-bank-rogue-miner01-{salt_l}",
        f"cym-bank-rogue-miner02-{salt_l}",
        f"cym-bank-rogue-miner03-{salt_l}",
    ]
    miner_domain = "xmr-eu1.my-own-personal-domain.com"
    gce_runner = reg["infrastructure_assets"]["cym-bank-bq-runner01"]

    # 1. EVENTS/GMAIL_LOGS.log
    with open(os.path.join(RAW_DIR, "EVENTS/GMAIL_LOGS.log"), "r", encoding="utf-8") as f:
        gm_obj = json.loads(f.read().strip())
    gm_obj["event_info"]["timestamp_usec"] = "1762629654144925"
    gm_obj["message_info"]["rfc2822_message_id"] = f"<63fcbe6a.3333333.22222.{salt_l}@mx.google.com>"
    gm_obj["message_info"]["subject"] = f"Compromised GCP Service Account Key: {DEFAULT_SA_EMAIL}"
    gm_obj["message_info"]["destination"] = [
        {"address": "gcp.support@google.com", "service": "smtp-outbound", "selector": "gmail"},
        {"address": admin_email, "service": "smtp-outbound", "selector": "gmail"},
    ]
    gm_obj["message_info"]["flattened_destinations"] = (
        f"smtp-outbound:gmail:gcp.support@google.com,smtp-outbound:gmail:{admin_email}"
    )
    with open(os.path.join(ev_dir, "GMAIL_LOGS.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(gm_obj, separators=(",", ":")) + "\n")

    # 2. EVENTS/GCP_SECURITYCENTER_THREAT.log
    with open(os.path.join(RAW_DIR, "EVENTS/GCP_SECURITYCENTER_THREAT.log"), "r", encoding="utf-8") as f:
        raw_scc = [line.strip() for line in f if line.strip()]

    out_scc = []
    for idx, line in enumerate(raw_scc):
        s = line
        s = s.replace("939833807722", ORG_ID)
        s = s.replace("294955789222-compute@developer.gserviceaccount.com", DEFAULT_SA_EMAIL)
        s = s.replace("service-294955789222@compute-system.iam.gserviceaccount.com", f"service-{PROJ_NUM}@compute-system.iam.gserviceaccount.com")
        s = s.replace("294955789222", PROJ_NUM)
        s = s.replace("409447875000", PROJ_NUM)
        s = s.replace("hello@base-production.iam.gserviceaccount.com", rogue_sa)
        s = s.replace("data-collection-project", ext_proj)
        s = s.replace("base-production", PROJ_ID)
        s = s.replace("base-analytics", PROJ_ID)
        s = s.replace("prod_dataset", "retail_banking")
        s = s.replace("analytics-bucket", export_bucket)
        s = s.replace("prod-customers", sql_inst)
        s = s.replace("production-do-not-delete1", miner_vms[0])
        s = s.replace("production-do-not-delete2", miner_vms[1])
        s = s.replace("production-do-not-delete3", miner_vms[2])
        s = s.replace("europe-west1-b", "us-central1-a")
        s = s.replace("europe-west1", "us-central1")
        s = s.replace("eth-eu1.nanopool.org", miner_domain)
        s = s.replace("10.1.0.207", gce_runner["ip"])
        s = s.replace('"vpcName": "default"', '"vpcName": "cymbal-bank-vpc"')

        obj = json.loads(s)
        # Shift timestamps and make findingId unique per line & cycle
        fid = hashlib.md5(f"EXFIL_SCC:{cycle_name}:{idx}".encode("utf-8")).hexdigest()
        obj["findingId"] = fid
        obj["name"] = f"organizations/{ORG_ID}/sources/1182097869582934022/findings/{fid}"
        obj["securityMarks"]["name"] = f"{obj['name']}/securityMarks"
        if obj.get("canonicalName", "").startswith("projects/"):
            obj["canonicalName"] = f"projects/{PROJ_NUM}/sources/1182097869582934022/findings/{fid}"
        else:
            obj["canonicalName"] = obj["name"]
        obj["eventTime"] = shift_iso_ts(obj["eventTime"])
        obj["createTime"] = shift_iso_ts(obj["createTime"])
        if "sourceProperties" in obj and "evidence" in obj["sourceProperties"]:
            for ev in obj["sourceProperties"]["evidence"]:
                if "sourceLogId" in ev and "timestamp" in ev["sourceLogId"]:
                    old_sec = int(ev["sourceLogId"]["timestamp"]["seconds"])
                    ev["sourceLogId"]["timestamp"]["seconds"] = str(old_sec + 120028800)
        out_scc.append(json.dumps(obj, separators=(",", ":")))

    with open(os.path.join(ev_dir, "GCP_SECURITYCENTER_THREAT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(out_scc) + "\n")

    # 3. EVENTS/GCP_CLOUDAUDIT.log
    with open(os.path.join(RAW_DIR, "EVENTS/GCP_CLOUDAUDIT.log"), "r", encoding="utf-8") as f:
        raw_ca = [line.strip() for line in f if line.strip()]

    out_ca = []
    for idx, line in enumerate(raw_ca):
        s = line
        s = s.replace("294955789222-compute@developer.gserviceaccount.com", DEFAULT_SA_EMAIL)
        s = s.replace("service-294955789222@compute-system.iam.gserviceaccount.com", f"service-{PROJ_NUM}@compute-system.iam.gserviceaccount.com")
        s = s.replace("294955789222", PROJ_NUM)
        s = s.replace("hello@base-production.iam.gserviceaccount.com", rogue_sa)
        s = s.replace("grant-sa@base-production.iam.gserviceaccount.com", ETL_SA_EMAIL)
        s = s.replace("donothing@base-analytics.iam.gserviceaccount.com", ETL_SA_EMAIL)
        s = s.replace("secretmanager-admin@base-production.iam.gserviceaccount.com", ETL_SA_EMAIL)
        s = s.replace("grantvs@gcp-example-domain.com", admin_email)
        s = s.replace("rs@gcp-example-domain.com", sec_email)
        s = s.replace("base-production", PROJ_ID)
        s = s.replace("base-analytics", PROJ_ID)
        s = s.replace("prod-customers", sql_inst)
        s = s.replace("production-do-not-delete1", miner_vms[0])
        s = s.replace("production-do-not-delete2", miner_vms[1])
        s = s.replace("production-do-not-delete3", miner_vms[2])
        s = s.replace("4596161230951970322", "88102938475611")
        s = s.replace("4596161230951970333", "88102938475612")
        s = s.replace("4596161230951970344", "88102938475613")
        s = s.replace("europe-west1-b", "us-central1-a")

        obj = json.loads(s)
        obj["timestamp"] = shift_iso_ts(obj["timestamp"])
        obj["receiveTimestamp"] = shift_iso_ts(obj["receiveTimestamp"])
        rm = obj.get("protoPayload", {}).get("requestMetadata", {})
        if "requestAttributes" in rm and "time" in rm["requestAttributes"]:
            rm["requestAttributes"]["time"] = shift_iso_ts(rm["requestAttributes"]["time"])
        out_ca.append(json.dumps(obj, separators=(",", ":")))

    with open(os.path.join(ev_dir, "GCP_CLOUDAUDIT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(out_ca) + "\n")

    # 4. ENTITIES/GCP_IAM_CONTEXT.log (both 918273645011-compute and sa-bq-treasury-etl)
    iam_records = [
        {
            "name": f"//iam.googleapis.com/projects/{PROJ_ID}/serviceAccounts/{DEFAULT_SA_UID}",
            "assetType": "iam.googleapis.com/ServiceAccount",
            "resource": {
                "version": "v1",
                "discoveryDocumentUri": "https://iam.googleapis.com/$discovery/rest",
                "discoveryName": "ServiceAccount",
                "parent": f"//cloudresourcemanager.googleapis.com/projects/{PROJ_NUM}",
                "data": {
                    "displayName": "Compute Engine default service account",
                    "email": DEFAULT_SA_EMAIL,
                    "name": f"projects/{PROJ_ID}/serviceAccounts/{DEFAULT_SA_EMAIL}",
                    "oauth2ClientId": DEFAULT_SA_UID,
                    "projectId": PROJ_ID,
                    "uniqueId": DEFAULT_SA_UID,
                },
            },
            "ancestors": [f"projects/{PROJ_NUM}", f"organizations/{ORG_ID}"],
        },
        {
            "name": f"//iam.googleapis.com/projects/{PROJ_ID}/serviceAccounts/{ETL_SA_UID}",
            "assetType": "iam.googleapis.com/ServiceAccount",
            "resource": {
                "version": "v1",
                "discoveryDocumentUri": "https://iam.googleapis.com/$discovery/rest",
                "discoveryName": "ServiceAccount",
                "parent": f"//cloudresourcemanager.googleapis.com/projects/{PROJ_NUM}",
                "data": {
                    "displayName": "Cymbal Bank BigQuery Treasury ETL Service Account",
                    "email": ETL_SA_EMAIL,
                    "name": f"projects/{PROJ_ID}/serviceAccounts/{ETL_SA_EMAIL}",
                    "oauth2ClientId": ETL_SA_UID,
                    "projectId": PROJ_ID,
                    "uniqueId": ETL_SA_UID,
                },
            },
            "ancestors": [f"projects/{PROJ_NUM}", f"organizations/{ORG_ID}"],
        },
    ]
    with open(os.path.join(ent_dir, "GCP_IAM_CONTEXT.log"), "w", encoding="utf-8") as f:
        for r in iam_records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    # 5. ENTITIES/GCP_COMPUTE_CONTEXT.log
    compute_rec = {
        "name": f"//compute.googleapis.com/projects/{PROJ_ID}/zones/us-central1-a/instances/{gce_runner['hostname']}",
        "assetType": "compute.googleapis.com/Instance",
        "resource": {
            "version": "v1",
            "discoveryDocumentUri": "https://www.googleapis.com/discovery/v1/apis/compute/v1/rest",
            "discoveryName": "Instance",
            "parent": f"//cloudresourcemanager.googleapis.com/projects/{PROJ_NUM}",
            "data": {
                "id": gce_runner["gcp_instance_id"],
                "name": gce_runner["hostname"],
                "machineType": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/zones/us-central1-a/machineTypes/n2-standard-4",
                "status": "RUNNING",
                "zone": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/zones/us-central1-a",
                "networkInterfaces": [
                    {
                        "name": "nic0",
                        "network": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/global/networks/cymbal-bank-vpc",
                        "networkIP": gce_runner["ip"],
                        "subnetwork": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/regions/us-central1/subnetworks/cymbal-bank-us-central1",
                    }
                ],
                "serviceAccounts": [
                    {
                        "email": ETL_SA_EMAIL,
                        "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                    }
                ],
                "selfLink": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/zones/us-central1-a/instances/{gce_runner['hostname']}",
            },
        },
        "ancestors": [f"projects/{PROJ_NUM}", f"organizations/{ORG_ID}"],
    }
    with open(os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(compute_rec, separators=(",", ":")) + "\n")

    # 6. ENTITIES/GCP_DLP_CONTEXT.log (reuse first line of CDIR DLP context remapped to retail_banking.customers)
    cdir_dlp_path = os.path.join(PROTO_DIR, "dist/use_cases/CDIR/cycle_01/ENTITIES/GCP_DLP_CONTEXT.log")
    with open(cdir_dlp_path, "r", encoding="utf-8") as f:
        dlp_line = f.readline().strip()
    dlp_line = dlp_line.replace("treasury_core", "retail_banking")
    with open(os.path.join(ent_dir, "GCP_DLP_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(dlp_line + "\n")

    # 7. ENTITIES/WORKSPACE_USERS.log and WINDOWS_AD.log
    cohort_uids = ["mahan.a", "noam.b", "rosario.f", "sasha.g", "tal.h"]
    ws_lines = []
    ad_lines = []
    cohort_emails = set()
    cohort_hosts = set()
    for uid in cohort_uids:
        u = reg["users"][uid]
        w = reg["workstations"][u["primary_workstation"]]
        mgr_email = reg["users"][u["manager"]]["email"] if u.get("manager") in reg["users"] else "amal.c@bank.cymbalgroup.com"
        cohort_emails.add(u["email"])
        cohort_hosts.add(w["hostname"])
        ws_lines.append(
            json.dumps(
                {
                    "kind": "admin#directory#user",
                    "id": u["ad_sid"].split("-")[-1] + "918273645011",
                    "primaryEmail": u["email"],
                    "name": {
                        "givenName": u["given_name"],
                        "familyName": u["surname_initial"],
                        "fullName": u["display_name"],
                    },
                    "isAdmin": True,
                    "isDelegatedAdmin": False,
                    "creationTime": "2024-01-15T09:00:00.000Z",
                    "lastLoginTime": "2026-11-08T18:30:00.000Z",
                    "Suspended": False,
                    "orgUnitPath": "/Cymbal Bank/Core Banking Cloud Platform",
                    "organizations": [
                        {
                            "title": u["title"],
                            "primary": True,
                            "department": u["department"],
                            "description": "Cymbal Bank",
                        }
                    ],
                    "relations": [{"value": mgr_email, "type": "manager"}],
                    "emails": [
                        {"address": u["email"], "primary": True},
                        {"address": u["corporate_alias"]},
                    ],
                },
                separators=(",", ":"),
            )
        )
        sid_val = u["ad_sid"]
        dom_sid = "-".join(sid_val.split("-")[:-1])
        user_guid_hex = hashlib.sha256(f"ad_user_guid:{u['uid']}".encode("utf-8")).hexdigest()[:32]
        user_guid = f"{user_guid_hex[:8]}-{user_guid_hex[8:12]}-{user_guid_hex[12:16]}-{user_guid_hex[16:20]}-{user_guid_hex[20:32]}"
        comp_rid = 2000 + int(w["hostname"].split("-")[-1])
        comp_sid = f"{dom_sid}-{comp_rid}"
        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "user",
                    "ObjectGUID": user_guid,
                    "SamAccountName": u["ad_samaccountname"],
                    "sAMAccountName": u["ad_samaccountname"],
                    "UserPrincipalName": u["email"],
                    "userPrincipalName": u["email"],
                    "GivenName": u["given_name"],
                    "Surname": u["surname_initial"],
                    "DisplayName": f"CYMBALBANK\\{u['uid']}",
                    "Name": u["display_name"],
                    "EmailAddress": u["email"],
                    "mail": u["email"],
                    "Department": u["department"],
                    "Title": u["title"],
                    "Company": "Cymbal Bank",
                    "Office": u["office"],
                    "Enabled": True,
                    "objectCategory": "CN=Person,CN=Schema,CN=Configuration,DC=ad,DC=bank,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={u['display_name']},OU=CloudOps,DC=ad,DC=bank,DC=cymbalgroup,DC=com",
                    "Manager": f"CN=Omar B.,OU=CloudOps,DC=ad,DC=bank,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": dom_sid,
                            "Value": dom_sid,
                        },
                        "Value": sid_val,
                    },
                },
                separators=(",", ":"),
            )
        )
        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "computer",
                    "ObjectGUID": w["asset_uuid"],
                    "DNSHostName": w["fqdn"],
                    "Name": w["hostname"],
                    "CN": w["hostname"],
                    "cn": w["hostname"],
                    "SamAccountName": f"{w['hostname']}$",
                    "UserPrincipalName": None,
                    "Enabled": True,
                    "IPv4Address": w["ip"],
                    "OperatingSystem": w["os"],
                    "OperatingSystemVersion": "15.6 (24G84)",
                    "objectCategory": "CN=Computer,CN=Schema,CN=Configuration,DC=ad,DC=bank,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={w['hostname']},OU=Workstations,DC=ad,DC=bank,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": dom_sid,
                            "Value": dom_sid,
                        },
                        "Value": comp_sid,
                    },
                },
                separators=(",", ":"),
            )
        )

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 8. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    cohort_emails.update({DEFAULT_SA_EMAIL, ETL_SA_EMAIL})
    cohort_hosts.add(gce_runner["hostname"])
    udm_out = []
    for line in udm_snap_lines:
        obj = json.loads(line)
        ent = obj.get("entity", {})
        if "user" in ent:
            emails = set(ent["user"].get("email_addresses", []))
            uid_val = ent["user"].get("userid", "")
            if emails & cohort_emails or uid_val in cohort_emails:
                udm_out.append(line)
        elif "asset" in ent:
            h = ent["asset"].get("hostname", "")
            if h in cohort_hosts:
                udm_out.append(line)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(udm_out) + "\n")

    # 9. Rules
    rules_map = build_rules()
    for rname, rtext in rules_map.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rtext)

    # 10. UseCaseDefinition.json & manifest.json
    uc_def = {
        "use_case_id": "EXFILTRATION",
        "display_name": "EXFILTRATION (Leaked GCP Service Account Key, BigQuery/CloudSQL Exfiltration & Deletion)",
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "cycle": cycle_name,
        "salt": salt,
        "compromised_service_account": DEFAULT_SA_EMAIL,
        "primary_oncall_admin": admin_email,
        "secondary_cloud_admin": sec_email,
        "rogue_service_account": rogue_sa,
        "exfil_bucket": export_bucket,
        "external_exfil_project": ext_proj,
        "deleted_cloudsql_instance": sql_inst,
        "rogue_miner_vms": miner_vms,
        "miner_domain": miner_domain,
        "log_types": [
            "GMAIL_LOGS",
            "GCP_SECURITYCENTER_THREAT",
            "GCP_CLOUDAUDIT",
            "GCP_IAM_CONTEXT",
            "GCP_COMPUTE_CONTEXT",
            "GCP_DLP_CONTEXT",
            "WORKSPACE_USERS",
            "WINDOWS_AD",
        ],
        "rules": list(rules_map.keys()),
    }
    with open(os.path.join(out_dir, "UseCaseDefinition.json"), "w", encoding="utf-8") as f:
        json.dump(uc_def, f, indent=2)
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(uc_def, f, indent=2)

    print(f"[+] Compiled EXFILTRATION/{cycle_name} (salt={salt}, admin={admin_email}, sec={sec_email}, bucket={export_bucket})")


def main():
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(SNAP_PATH, "r", encoding="utf-8") as f:
        udm_snap_lines = [line.strip() for line in f if line.strip()]

    compile_cycle("cycle_01", "rosario.f", "sasha.g", reg, udm_snap_lines)
    compile_cycle("cycle_02", "sasha.g", "tal.h", reg, udm_snap_lines)


if __name__ == "__main__":
    main()
