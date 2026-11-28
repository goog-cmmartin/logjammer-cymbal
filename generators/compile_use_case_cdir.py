#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 15 (CDIR) against Cymbal Bank v1 entities."""

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
RAW_CDIR_DIR = "./content/LogStory/usecases/CDIR"


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def fmt_iso_nano(dt: datetime, nanos: int = 234819201) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def fmt_iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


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
                "scopes": [
                    "https://www.googleapis.com/auth/cloud-platform",
                    "https://www.googleapis.com/auth/logging.write",
                    "https://www.googleapis.com/auth/monitoring.write",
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
                            {"type": "UEFI_COMPATIBLE"},
                            {"type": "VIRTIO_SCSI_MULTIQUEUE"},
                            {"type": "GVNIC"},
                        ],
                        "index": 0,
                        "interface": "SCSI",
                        "licenses": [
                            "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12-bookworm"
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
                "tags": {"fingerprint": "6smc4R4d39I=", "items": ["bank-bq-runner", "internal-ssh"]},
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


def build_workspace_user_record(u: dict, all_users: dict, business_units: dict, ts_iso: str, is_admin: bool = False) -> dict:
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
        "isAdmin": is_admin,
        "isDelegatedAdmin": is_admin,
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
        "OperatingSystem": ws["os"],
        "OperatingSystemVersion": "15.6 (24G84)",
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
    gce_asset: dict,
    active_ws: list,
    active_users: list,
    sa: dict,
    ts_iso: str,
) -> list:
    ns = "cymbal-bank"
    records = []
    h_hash = hashlib.sha256(gce_asset["hostname"].encode("utf-8")).hexdigest()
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
                    "hostname": gce_asset["hostname"],
                    "asset_id": f"GCE:{gce_asset['gcp_instance_id']}",
                    "product_object_id": gce_asset["hostname"],
                    "ip": [gce_asset["ip"]],
                    "mac": [mac],
                    "platform_software": {
                        "platform": "LINUX",
                        "platform_version": gce_asset["os"],
                    },
                },
                "domain": {"name": gce_asset["fqdn"]},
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
                            "platform": "MAC",
                            "platform_version": w["os"],
                        },
                    },
                    "domain": {"name": w["fqdn"]},
                },
            }
        )

    for u in active_users:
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
                        "windows_sid": u["ad_sid"],
                        "product_object_id": u["okta_id"],
                    }
                },
            }
        )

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
                    "title": sa["type"],
                    "department": ["cymbal-bank"],
                    "product_object_id": sa["unique_id"],
                }
            },
        }
    )
    return records


def build_yaral_rules() -> dict:
    r1 = """rule demoverse_cdir_scc_iam_discovery_and_vpcsc_evasion {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects Security Command Center Service Account self-investigation or anomalous IAM role grants correlated with VPC Service Controls perimeter modification or anonymizing proxy access in cymbal-bank-prod."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Discovery, Persistence, Defense Evasion"
    mitre_attack_technique = "T1069.003, T1078.004, T1556, T1090.003"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $iam.metadata.vendor_name = "Google"
    $iam.metadata.product_name = "Security Command Center"
    (
      $iam.metadata.product_event_type = "Discovery: Service Account Self-Investigation" or
      $iam.metadata.product_event_type = "Persistence: IAM Anomalous Grant"
    )
    $iam.principal.user.email_addresses = $sa_email

    $evasion.metadata.vendor_name = "Google"
    $evasion.metadata.product_name = "Security Command Center"
    (
      $evasion.metadata.product_event_type = "Defense Evasion: Modify VPC Service Control" or
      $evasion.metadata.product_event_type = "Evasion: Access from Anonymizing Proxy"
    )
    $evasion.principal.user.email_addresses = $sa_email

  match:
    $sa_email over 1h

  outcome:
    $risk_score = max(89)
    $service_accounts = array_distinct($sa_email)
    $findings = array_distinct($evasion.metadata.product_event_type)
    $caller_ips = array_distinct($evasion.principal.ip)

  condition:
    $iam and $evasion
}
"""

    r2 = """rule demoverse_cdir_bigquery_and_cloudsql_exfiltration {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects Security Command Center BigQuery or Cloud SQL treasury data exfiltration findings correlated with Cloud Audit dataset deletion or IAM policy modification in cymbal-bank-prod."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Exfiltration, Impact"
    mitre_attack_technique = "T1567.002, T1485"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $exfil.metadata.vendor_name = "Google"
    $exfil.metadata.product_name = "Security Command Center"
    (
      $exfil.metadata.product_event_type = "Exfiltration: BigQuery Data Extraction" or
      $exfil.metadata.product_event_type = "Exfiltration: BigQuery Data Exfiltration" or
      $exfil.metadata.product_event_type = "Exfiltration: CloudSQL Data Exfiltration"
    )
    $exfil.principal.user.email_addresses = $sa_email

    $audit.metadata.vendor_name = "Google Cloud Platform"
    (
      $audit.metadata.product_event_type = "google.cloud.bigquery.v2.DatasetService.DeleteDataset" or
      $audit.metadata.product_event_type = "SetIamPolicy"
    )
    $audit.principal.user.email_addresses = $sa_email

  match:
    $sa_email over 1h

  outcome:
    $risk_score = max(96)
    $compromised_service_account = array_distinct($sa_email)
    $exfil_categories = array_distinct($exfil.metadata.product_event_type)
    $target_resources = array_distinct($exfil.target.resource.name)
    $audit_methods = array_distinct($audit.metadata.product_event_type)
    $caller_ips = array_distinct($audit.principal.ip)

  condition:
    #exfil >= 2 and $audit
}
"""

    r3 = """rule demoverse_cdir_gke_rbac_escalation_and_cluster_destruction {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects Security Command Center GKE RBAC privilege escalation findings correlated with Kubernetes secret patching or GKE cluster deletion in cymbal-bank-prod."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Privilege Escalation, Credential Access, Impact"
    mitre_attack_technique = "T1078.004, T1552.007, T1485"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $scc_k8s.metadata.vendor_name = "Google"
    $scc_k8s.metadata.product_name = "Security Command Center"
    (
      $scc_k8s.metadata.product_event_type = "Privilege Escalation: Creation of sensitive Kubernetes bindings" or
      $scc_k8s.metadata.product_event_type = "Privilege Escalation: Changes to sensitive Kubernetes RBAC objects" or
      $scc_k8s.metadata.product_event_type = "Discovery: Can get sensitive Kubernetes object check"
    )
    $scc_k8s.principal.user.email_addresses = $admin_email

    $audit_k8s.metadata.vendor_name = "Google Cloud Platform"
    (
      $audit_k8s.metadata.product_event_type = "io.k8s.core.v1.secrets.patch" or
      $audit_k8s.metadata.product_event_type = "google.container.v1.ClusterManager.DeleteCluster"
    )
    $audit_k8s.principal.user.email_addresses = $admin_email

  match:
    $admin_email over 1h

  outcome:
    $risk_score = max(94)
    $compromised_admins = array_distinct($admin_email)
    $gke_clusters = array_distinct($scc_k8s.target.resource.name)
    $scc_findings = array_distinct($scc_k8s.metadata.product_event_type)
    $audit_actions = array_distinct($audit_k8s.metadata.product_event_type)

  condition:
    $scc_k8s and $audit_k8s
}
"""

    return {
        "demoverse_cdir_scc_iam_discovery_and_vpcsc_evasion.yaral": r1,
        "demoverse_cdir_bigquery_and_cloudsql_exfiltration.yaral": r2,
        "demoverse_cdir_gke_rbac_escalation_and_cluster_destruction.yaral": r3,
    }


def apply_cdir_replacements(
    text: str,
    proj_id: str,
    proj_num: str,
    org_id: str,
    vpc_name: str,
    subnet_name: str,
    admin_email: str,
    k8s_admin_email: str,
    peer_emails: list,
    sa_email: str,
    sa_uid: str,
    gce_host: str,
    gce_id: str,
    gce_ip: str,
    exfil_bucket: str,
) -> str:
    # 1. Replace legacy emails and service accounts
    email_map = [
        ("prodadmin@myexample-domain.com", admin_email),
        ("prodadmin@myexample-company.com", admin_email),
        ("admin@myproject.com", k8s_admin_email),
        ("294955789211-compute@developer.gserviceaccount.com", sa_email),
        ("analyticsworkload@production.iam.gserviceaccount.com", sa_email),
        ("prod-analytics@analytics-project.iam.gserviceaccount.com", sa_email),
        ("prod-svc-acc@prod-infra.iam.gserviceaccount.com", sa_email),
        ("grant-testsa2@production.iam.gserviceaccount.com", sa_email),
        ("grant-testsa@production.iam.gserviceaccount.com", sa_email),
        ("donothing@analytics.iam.gserviceaccount.com", sa_email),
        ("secretmanager-admin@production.iam.gserviceaccount.com", sa_email),
        ("production@appspot.gserviceaccount.com", f"{proj_id}@appspot.gserviceaccount.com"),
        ("294955789211@cloudservices.gserviceaccount.com", f"{proj_num}@cloudservices.gserviceaccount.com"),
        ("294955789211@cloudbuild.gserviceaccount.com", f"{proj_num}@cloudbuild.gserviceaccount.com"),
        ("gcpt@myexample-company.com", peer_emails[0]),
        ("cmm@myexample-company.com", peer_emails[0]),
        ("ob@myexample-company.com", peer_emails[1]),
        ("jha@myexample-company.com", peer_emails[0]),
        ("rkc@myexample-company.com", peer_emails[1]),
        ("dva@myexample-company.com", peer_emails[2]),
        ("ffa@myexample-company.com", peer_emails[0]),
        ("abt@myexample-company.com", peer_emails[1]),
        ("tse@myexample-company.com", peer_emails[2]),
        ("sg@mycompany.example.net", admin_email),
        ("gd@mycompany.example.net", k8s_admin_email),
        ("rn@mycompany.example.net", peer_emails[0]),
        ("ac@mycompany.example.net", peer_emails[1]),
        ("cg@mycompany.example.net", peer_emails[2]),
        ("gv@mycompany.example.net", peer_emails[0]),
        ("prodworkload@mycompany.example.net", peer_emails[1]),
        ("vg@mycompany.example.net", peer_emails[2]),
    ]
    for old_e, new_e in email_map:
        text = text.replace(old_e, new_e)

    # 2. Replace service-294955789211 robot accounts, org ID, and project numbers
    text = text.replace("service-294955789211@", f"service-{proj_num}@")
    text = text.replace("939833807711", org_id)
    text = text.replace("294955789211", proj_num)
    text = text.replace("409447875000", proj_num)
    text = text.replace("107744446437701338711", sa_uid)

    # 3. Replace legacy GCP project names
    proj_replacements = [
        ("prod-analytics-project", proj_id),
        ("analytics-project", proj_id),
        ("prod-project", proj_id),
        ("prod-infra", proj_id),
        ("prod-k8s", proj_id),
        ("projects/production", f"projects/{proj_id}"),
        ("projects/analytics", f"projects/{proj_id}"),
        ('"projectId":"production"', f'"projectId":"{proj_id}"'),
        ('"projectId": "production"', f'"projectId": "{proj_id}"'),
        ('"projectId":"analytics"', f'"projectId":"{proj_id}"'),
        ('"projectId": "analytics"', f'"projectId": "{proj_id}"'),
        ('"datasetProjectId":"analytics"', f'"datasetProjectId":"{proj_id}"'),
        ('"project_id":"production"', f'"project_id":"{proj_id}"'),
        ('"project_id": "production"', f'"project_id": "{proj_id}"'),
        ('"resource":"production"', f'"resource":"{proj_id}"'),
        ("project\\u003dproduction", f"project\\u003d{proj_id}"),
        ("project=production", f"project={proj_id}"),
        ("p\\u003danalytics", f"p\\u003d{proj_id}"),
        ("p=analytics", f"p={proj_id}"),
    ]
    for old_p, new_p in proj_replacements:
        text = text.replace(old_p, new_p)

    # 4. Replace GCE instances, IDs, internal IPs, and VPC/subnetwork names
    asset_replacements = [
        ("instances/test-server-2", f"instances/{gce_host}"),
        ("instances/test-server", f"instances/{gce_host}"),
        ("instances/test-instance", f"instances/{gce_host}"),
        ("instances/prod-instance", f"instances/{gce_host}"),
        ("instances/prod-vm", f"instances/{gce_host}"),
        ("disks/prod-vm", f"disks/{gce_host}"),
        ('"name": "prod-vm"', f'"name": "{gce_host}"'),
        ('"deviceName": "prod-vm"', f'"deviceName": "{gce_host}"'),
        ("instances/workload-12345", f"instances/{gce_host}"),
        ("disks/workload-12345", f"disks/{gce_host}"),
        ('"name":"workload-12345"', f'"name":"{gce_host}"'),
        ("instances/1036152192211", f"instances/{gce_host}"),
        ('"vmName": "analytics-ubuntu"', f'"vmName": "{gce_host}"'),
        ("6208644747333329711", gce_id),
        ("2419310404762228495", gce_id),
        ("4094894807575530644", gce_id),
        ("10.12.13.44", gce_ip),
        ("10.12.13.45", gce_ip),
        ("10.166.0.3", gce_ip),
        ("10.166.0.11", gce_ip),
        ("10.4.0.11", gce_ip),
        ("vpc-production", vpc_name),
        ("networks/default", f"networks/{vpc_name}"),
        ('"vpcName": "default"', f'"vpcName": "{vpc_name}"'),
        ("subnetworks/default", f"subnetworks/{subnet_name}"),
        ('"subnetworkName": "default"', f'"subnetworkName": "{subnet_name}"'),
        ("zones/europe-west1-b", "zones/us-central1-a"),
        ("zones/europe-north1-a", "zones/us-central1-a"),
        ('"location": "europe-west1-b"', '"location": "us-central1-a"'),
        ('"location": "europe-north1"', '"location": "us-central1"'),
        ('"zone": "europe-west1-b"', '"zone": "us-central1-a"'),
        ("locations/europe-west1", "locations/us-central1"),
    ]
    for old_a, new_a in asset_replacements:
        text = text.replace(old_a, new_a)

    # 5. Replace GKE clusters, BigQuery datasets, Cloud SQL instances, GCS buckets, VPC-SC perimeters, and IOCs
    resource_replacements = [
        ("clusters/prod-clusters", "clusters/cymbal-bank-gke-settlement"),
        ('"cluster_name": "prod-clusters"', '"cluster_name": "cymbal-bank-gke-settlement"'),
        ("clusters/my-cluster", "clusters/cymbal-bank-gke-settlement"),
        ('"cluster_name":"my-cluster"', '"cluster_name":"cymbal-bank-gke-settlement"'),
        ("datasets/claims", "datasets/treasury_core"),
        ('"datasetId":"claims"', '"datasetId":"treasury_core"'),
        ('"dataset_id": "claims"', '"dataset_id": "treasury_core"'),
        ("d\\u003dclaims", "d\\u003dtreasury_core"),
        ("d=claims", "d=treasury_core"),
        ("datasets/criticaldataset/tables/patients", "datasets/treasury_core/tables/customers_staging"),
        ('"datasetId":"criticaldataset"', '"datasetId":"treasury_core"'),
        ('"tableId":"patients"', '"tableId":"customers_staging"'),
        ("d\\u003dcriticaldataset\\u0026t\\u003dpatients", "d\\u003dtreasury_core\\u0026t\\u003dcustomers_staging"),
        ("instances/sql-prod-instance", "instances/sql-treasury-prod"),
        ("instances/postgres-prod-instance", "instances/postgres-treasury-prod"),
        ("postgres-prod-instance", "postgres-treasury-prod"),
        ("DATABASE patients", "DATABASE settlements"),
        ('"displayName": "patients"', '"displayName": "settlements"'),
        ("prod-analytics-bucket-sg", exfil_bucket),
        ("prod-infra-bucket", exfil_bucket),
        ("prod-bucket", exfil_bucket),
        ("servicePerimeters/prod_perimeter", "servicePerimeters/cymbal_bank_treasury_perimeter"),
        ("eth-eu1.nanopool.org", "xmr-pool.my-own-personal-domain.com"),
        ("au-ledger.com", "c2-beacon.myownpersonaldomain.com"),
        ("lb.myexample-company.com", "api.bank.cymbalgroup.com"),
        ("7961a494574c37b3fcdb422439664394ba89c3986ed857fe59d46fb3.t.cb.goog", "c2-beacon.myownpersonaldomain.com:1389"),
        ("urlMaps/lb-test", "urlMaps/lb-cymbal-bank-api"),
        ('"loadBalancerName": "lb-test"', '"loadBalancerName": "lb-cymbal-bank-api"'),
        ("104.198.226.161", "198.51.100.88"),
        ("104.198.226.160", "198.51.100.88"),
        ("66.69.237.98", "203.0.113.74"),
        ("77.137.11.194", "203.0.113.74"),
        ("34.66.147.48", "203.0.113.74"),
        ("34.66.147.47", "192.0.2.119"),
        ("104.154.66.60", "192.0.2.119"),
    ]
    for old_r, new_r in resource_replacements:
        text = text.replace(old_r, new_r)

    return text


def retime_json_line(raw_line: str, ev_dt: datetime) -> str:
    obj = json.loads(raw_line)
    ev_iso = fmt_iso_z(ev_dt)
    create_iso = fmt_iso_ms(ev_dt + timedelta(milliseconds=420))
    recv_iso = fmt_iso_nano(ev_dt + timedelta(milliseconds=780))
    epoch_sec = str(int(ev_dt.timestamp()))

    if "eventTime" in obj:
        obj["eventTime"] = ev_iso
    if "createTime" in obj:
        obj["createTime"] = create_iso
    if "timestamp" in obj:
        obj["timestamp"] = ev_iso
    if "receiveTimestamp" in obj:
        obj["receiveTimestamp"] = recv_iso

    if "sourceProperties" in obj and isinstance(obj["sourceProperties"], dict):
        ev_list = obj["sourceProperties"].get("evidence", [])
        if isinstance(ev_list, list):
            for ev_item in ev_list:
                if isinstance(ev_item, dict) and "sourceLogId" in ev_item:
                    ts_obj = ev_item["sourceLogId"].get("timestamp")
                    if isinstance(ts_obj, dict) and "seconds" in ts_obj:
                        ts_obj["seconds"] = epoch_sec

    if "protoPayload" in obj and isinstance(obj["protoPayload"], dict):
        pp = obj["protoPayload"]
        req_meta = pp.get("requestMetadata", {})
        if isinstance(req_meta, dict):
            req_attr = req_meta.get("requestAttributes", {})
            if isinstance(req_attr, dict) and "time" in req_attr:
                req_attr["time"] = ev_iso
        resp = pp.get("response", {})
        if isinstance(resp, dict):
            if "insertTime" in resp:
                resp["insertTime"] = ev_iso
            if "startTime" in resp:
                resp["startTime"] = ev_iso

    if "tableDataProfile" in obj and isinstance(obj["tableDataProfile"], dict):
        tdp = obj["tableDataProfile"]
        tdp["lastModifiedTime"] = create_iso
        tdp["createTime"] = create_iso
        tdp["profileLastGenerated"] = ev_iso
        if "profileStatus" in tdp and isinstance(tdp["profileStatus"], dict):
            tdp["profileStatus"]["timestamp"] = ev_iso

    return json.dumps(obj, separators=(",", ":"))


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"CDIR:{cycle_name}:{base_dt.isoformat()}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "CDIR", cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    users = reg["users"]
    workstations = reg["workstations"]
    infra_assets = reg["infrastructure_assets"]
    service_accounts = reg["service_accounts"]
    business_units = reg["business_units"]
    bu_bank = business_units["cymbal-bank"]

    cloud_pool = reg["role_pools"]["bank_cloud_ops"]
    # Rotate across indices 2 and 3 (nur.c and quinn.d) for primary cloud admin, and 3 and 4 (quinn.d and raha.e) for secondary GKE admin
    primary_uid = cloud_pool[2 + (cycle_idx - 1) % 2]
    secondary_uid = cloud_pool[3 + (cycle_idx - 1) % 2]
    peer_uids = [cloud_pool[5], cloud_pool[6], cloud_pool[7]]

    primary_u = users[primary_uid]
    secondary_u = users[secondary_uid]
    peer_users = [users[u] for u in peer_uids]

    active_users = [primary_u, secondary_u] + peer_users
    active_ws = [workstations[u["primary_workstation"]] for u in active_users]

    gce_worker = infra_assets["cym-bank-bq-runner01"]
    sa_bq = service_accounts["sa-bq-treasury-etl"]

    proj_id = bu_bank["gcp_project_id"]  # cymbal-bank-prod
    proj_num = bu_bank["gcp_project_number"]  # 918273645011
    org_id = "65929162616"
    vpc_name = bu_bank["gcp_vpc_name"]  # cymbal-bank-vpc
    subnet_name = bu_bank["gcp_subnetwork_name"]  # cymbal-bank-us-central1
    exfil_bucket = f"cymbal-bank-exfil-staging-{salt_lower}"

    entity_ts_iso = fmt_iso_ms(base_dt - timedelta(hours=2))
    gce_create_iso = fmt_iso_ms(base_dt - timedelta(days=45))
    gce_start_iso = fmt_iso_ms(base_dt - timedelta(days=5))

    # 1. ENTITIES/GCP_DLP_CONTEXT.log
    raw_dlp_path = os.path.join(RAW_CDIR_DIR, "ENTITIES", "GCP_DLP_CONTEXT.log")
    with open(raw_dlp_path, "r", encoding="utf-8") as f:
        raw_dlp_lines = [line.strip() for line in f if line.strip()]
    dlp_out = []
    for idx, line in enumerate(raw_dlp_lines):
        remapped = apply_cdir_replacements(
            line,
            proj_id,
            proj_num,
            org_id,
            vpc_name,
            subnet_name,
            primary_u["email"],
            secondary_u["email"],
            [u["email"] for u in peer_users],
            sa_bq["principal_id"],
            sa_bq["unique_id"],
            gce_worker["hostname"],
            gce_worker["gcp_instance_id"],
            gce_worker["ip"],
            exfil_bucket,
        )
        dlp_out.append(retime_json_line(remapped, base_dt - timedelta(minutes=30 - idx * 2)))
    with open(os.path.join(ent_dir, "GCP_DLP_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(dlp_out) + "\n")

    # 2. ENTITIES/GCP_COMPUTE_CONTEXT.log
    compute_ctx = build_gcp_compute_context_record(gce_worker, bu_bank, gce_create_iso, gce_start_iso, org_id)
    with open(os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(compute_ctx, separators=(",", ":")) + "\n")

    # 3. ENTITIES/GCP_IAM_CONTEXT.log
    iam_ctx = build_gcp_iam_context_record(sa_bq, bu_bank, entity_ts_iso, org_id)
    with open(os.path.join(ent_dir, "GCP_IAM_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(iam_ctx, separators=(",", ":")) + "\n")

    # 4. ENTITIES/WORKSPACE_USERS.log
    ws_lines = []
    for u in active_users:
        rec = build_workspace_user_record(
            u, users, business_units, entity_ts_iso, is_admin=(u["uid"] in (primary_uid, secondary_uid))
        )
        ws_lines.append(json.dumps(rec, separators=(",", ":")))
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")

    # 5. ENTITIES/WINDOWS_AD.log
    ad_lines = []
    for u in active_users:
        ad_lines.append(json.dumps(build_windows_ad_user_record(u, users, business_units), separators=(",", ":")))
    for w, u in zip(active_ws, active_users):
        ad_lines.append(json.dumps(build_windows_ad_computer_record(w, u, business_units), separators=(",", ":")))
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 6. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(gce_worker, active_ws, active_users, sa_bq, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    # Process EVENTS/ files
    event_counts = {}
    event_files = [
        ("GCP_SECURITYCENTER_MISCONFIGURATION.log", 60.0, 30.0),
        ("GCP_CLOUDAUDIT.log", 120.0, 25.0),
        ("GCP_SECURITYCENTER_THREAT.log", 180.0, 15.0),
    ]
    for fname, start_sec, step_sec in event_files:
        raw_path = os.path.join(RAW_CDIR_DIR, "EVENTS", fname)
        with open(raw_path, "r", encoding="utf-8") as f:
            raw_lines = [line.strip() for line in f if line.strip()]
        out_lines = []
        for idx, line in enumerate(raw_lines):
            remapped = apply_cdir_replacements(
                line,
                proj_id,
                proj_num,
                org_id,
                vpc_name,
                subnet_name,
                primary_u["email"],
                secondary_u["email"],
                [u["email"] for u in peer_users],
                sa_bq["principal_id"],
                sa_bq["unique_id"],
                gce_worker["hostname"],
                gce_worker["gcp_instance_id"],
                gce_worker["ip"],
                exfil_bucket,
            )
            ev_dt = base_dt + timedelta(seconds=start_sec + idx * step_sec)
            out_lines.append(retime_json_line(remapped, ev_dt))
        with open(os.path.join(ev_dir, fname), "w", encoding="utf-8") as f:
            f.write("\n".join(out_lines) + "\n")
        event_counts[fname] = len(out_lines)

    # Write YARA-L rules
    rules = build_yaral_rules()
    for r_name, r_body in rules.items():
        with open(os.path.join(rules_dir, r_name), "w", encoding="utf-8") as f:
            f.write(r_body)

    manifest = {
        "use_case": "CDIR",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "gcp_project_id": proj_id,
        "gcp_project_number": proj_num,
        "gcp_organization_id": org_id,
        "compromised_cloud_admin": {
            "uid": primary_u["uid"],
            "email": primary_u["email"],
            "workstation": primary_u["primary_workstation"],
            "ip": workstations[primary_u["primary_workstation"]]["ip"],
        },
        "secondary_gke_admin": {
            "uid": secondary_u["uid"],
            "email": secondary_u["email"],
            "workstation": secondary_u["primary_workstation"],
            "ip": workstations[secondary_u["primary_workstation"]]["ip"],
        },
        "compromised_service_account": {
            "email": sa_bq["principal_id"],
            "unique_id": sa_bq["unique_id"],
            "gce_hostname": gce_worker["hostname"],
            "gce_instance_id": gce_worker["gcp_instance_id"],
            "gce_ip": gce_worker["ip"],
        },
        "exfiltration_staging_bucket": exfil_bucket,
        "events": event_counts,
        "entities": {
            "GCP_DLP_CONTEXT.log": len(dlp_out),
            "GCP_COMPUTE_CONTEXT.log": 1,
            "GCP_IAM_CONTEXT.log": 1,
            "WORKSPACE_USERS.log": len(ws_lines),
            "WINDOWS_AD.log": len(ad_lines),
            "UDM_ENTITY_CONTEXT.jsonl": len(udm_records),
        },
        "rules": list(rules.keys()),
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


def main():
    reg_path = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
    with open(reg_path, "r", encoding="utf-8") as f:
        reg = json.load(f)

    base_c1 = datetime(2026, 11, 5, 16, 0, 0, tzinfo=timezone.utc)
    base_c2 = datetime(2026, 11, 6, 16, 0, 0, tzinfo=timezone.utc)

    m1 = compile_cycle(reg, 1, base_c1)
    m2 = compile_cycle(reg, 2, base_c2)
    print("Compiled CDIR cycles:")
    print("  Cycle 1:", json.dumps(m1, indent=2))
    print("  Cycle 2:", json.dumps(m2, indent=2))


if __name__ == "__main__":
    main()
