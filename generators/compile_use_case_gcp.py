#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 12 (GCP) against Cymbal Group v1 entities."""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."


def fmt_iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def fmt_iso_nano(dt: datetime, nanos: int = 234819201) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def fmt_iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_insert_id(seed_str: str) -> str:
    h = hashlib.sha256(f"gcp_ins:{seed_str}".encode("utf-8")).hexdigest()[:12]
    return h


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
    r1 = """rule demoverse_gcp_defense_evasion_etd_and_service_disable {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects Security Command Center Event Threat Detection disablement or Cloud Audit log configuration removal followed by multiple Google Cloud API service disablements in cymbal-bank-prod."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion"
    mitre_attack_technique = "T1562.001, T1562.008"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $tamper.metadata.vendor_name = "Google Cloud Platform"
    (
      (
        $tamper.metadata.event_type = "RESOURCE_WRITTEN" and
        $tamper.metadata.product_event_type = "google.cloud.securitycenter.settings.v1beta2.Settings.UpdateEventThreatDetectionSettings" and
        any $tamper.target.resource.attribute.labels.value = "DISABLED"
      ) or (
        $tamper.metadata.event_type = "USER_RESOURCE_UPDATE_PERMISSIONS" and
        $tamper.metadata.product_event_type = "SetIamPolicy" and
        any $tamper.target.resource.attribute.labels.value = "REMOVE"
      )
    )
    $tamper.principal.user.email_addresses = $admin_email

    $disable.metadata.vendor_name = "Google Cloud Platform"
    $disable.metadata.event_type = "USER_RESOURCE_UPDATE_CONTENT"
    $disable.metadata.product_event_type = "google.api.serviceusage.v1.ServiceUsage.DisableService"
    $disable.principal.user.email_addresses = $admin_email
    $disable.target.resource.name = $disabled_service

  match:
    $admin_email over 1h

  outcome:
    $risk_score = max(92)
    $compromised_admin = array_distinct($admin_email)
    $source_ips = array_distinct($tamper.principal.ip)
    $tampered_resources = array_distinct($tamper.target.resource.name)
    $disabled_services = array_distinct($disabled_service)
    $disabled_service_count = count_distinct($disabled_service)

  condition:
    $tamper and #disabled_service >= 3
}
"""

    r2 = """rule demoverse_gcp_public_exposure_and_iam_guardrail_deletion {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects public Cloud Storage bucket IAM binding additions and permissive 0.0.0.0/0 firewall rule insertions correlated with Org Policy or Workload Identity Pool deletion in cymbal-bank-prod."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion, Exfiltration"
    mitre_attack_technique = "T1562.007, T1530"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $expose.metadata.vendor_name = "Google Cloud Platform"
    (
      (
        $expose.metadata.event_type = "USER_RESOURCE_UPDATE_PERMISSIONS" and
        $expose.metadata.product_event_type = "storage.setIamPermissions" and
        (
          any $expose.target.resource.attribute.labels.value = "allUsers" or
          any $expose.target.resource.attribute.labels.value = "allAuthenticatedUsers"
        )
      ) or (
        $expose.metadata.event_type = "RESOURCE_CREATION" and
        $expose.metadata.product_event_type = "beta.compute.firewalls.insert" and
        any $expose.target.resource.attribute.labels.value = "0.0.0.0/0"
      )
    )
    $expose.principal.user.email_addresses = $admin_email

    $delete.metadata.vendor_name = "Google Cloud Platform"
    $delete.metadata.event_type = "RESOURCE_DELETION"
    (
      $delete.metadata.product_event_type = "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy" or
      $delete.metadata.product_event_type = "google.iam.v1.WorkloadIdentityPools.DeleteWorkloadIdentityPool"
    )
    $delete.principal.user.email_addresses = $admin_email

  match:
    $admin_email over 1h

  outcome:
    $risk_score = max(88)
    $compromised_admin = array_distinct($admin_email)
    $source_ips = array_distinct($expose.principal.ip)
    $exposed_resources = array_distinct($expose.target.resource.name)
    $deleted_guardrails = array_distinct($delete.target.resource.name)

  condition:
    $expose and $delete
}
"""

    r3 = """rule demoverse_gcp_kms_cryptokey_destruction_extortion {
  meta:
    author = "Cymbal Bank Cloud Detection Engineering"
    description = "Detects Cloud KMS CryptoKeyVersion destruction preceded by API key secret retrieval in cymbal-bank-prod."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access, Impact"
    mitre_attack_technique = "T1552.004, T1485, T1490"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"

  events:
    $key_read.metadata.vendor_name = "Google Cloud Platform"
    $key_read.metadata.event_type = "RESOURCE_READ"
    $key_read.metadata.product_event_type = "google.api.apikeys.v2.ApiKeys.GetKeyString"
    $key_read.principal.user.email_addresses = $admin_email

    $kms_destroy.metadata.vendor_name = "Google Cloud Platform"
    $kms_destroy.metadata.event_type = "USER_UNCATEGORIZED"
    $kms_destroy.metadata.product_event_type = "DestroyCryptoKeyVersion"
    $kms_destroy.principal.user.email_addresses = $admin_email
    $kms_destroy.target.resource.name = $kms_key_version

    $key_read.metadata.event_timestamp.seconds <= $kms_destroy.metadata.event_timestamp.seconds

  match:
    $admin_email over 1h

  outcome:
    $risk_score = max(96)
    $compromised_admin = array_distinct($admin_email)
    $devshell_ips = array_distinct($key_read.principal.ip)
    $destroy_ips = array_distinct($kms_destroy.principal.ip)
    $stolen_api_keys = array_distinct($key_read.target.resource.name)
    $destroyed_kms_versions = array_distinct($kms_key_version)
    $destroyed_version_count = count_distinct($kms_key_version)

  condition:
    $key_read and #kms_key_version >= 2
}
"""

    return {
        "demoverse_gcp_defense_evasion_etd_and_service_disable.yaral": r1,
        "demoverse_gcp_public_exposure_and_iam_guardrail_deletion.yaral": r2,
        "demoverse_gcp_kms_cryptokey_destruction_extortion.yaral": r3,
    }


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"GCP:{cycle_name}:{base_dt.isoformat()}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "GCP", cycle_name)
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
    victim_uid = cloud_pool[(cycle_idx - 1) % 2]
    peer_uids = [cloud_pool[2], cloud_pool[3], cloud_pool[4]]

    victim_u = users[victim_uid]
    victim_ws = workstations[victim_u["primary_workstation"]]
    peer_users = [users[p] for p in peer_uids]
    peer_wss = [workstations[u["primary_workstation"]] for u in peer_users]

    gce_worker = infra_assets["cym-bank-bq-runner01"]
    sa_bq = service_accounts["sa-bq-treasury-etl"]

    proj_id = bu_bank["gcp_project_id"]  # cymbal-bank-prod
    proj_num = bu_bank["gcp_project_number"]  # 918273645011
    vpc_name = bu_bank["gcp_vpc_name"]  # cymbal-bank-vpc

    admin_email = victim_u["email"]
    admin_ip = victim_ws["ip"]
    gce_ip = gce_worker["ip"]

    api_key_uuid = det_uuid(f"apikey:{salt}")
    bucket_name = f"cymbal-bank-core-ledger-backups-{salt_lower}"
    firewall_name = f"allow-public-ingress-{salt_lower}"
    firewall_id = str(4596597457800000000 + int(salt, 16) % 90000000)
    wip_name = f"cymbal-bank-partner-pool-{salt_lower}"
    keyring_name = "cymbal-ledger-hsm-ring"
    cryptokey_name = f"settlement-vault-key-{salt_lower}"

    ua_mac_chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36,gzip(gfe),gzip(gfe)"
    ua_gcloud = (
        f"google-cloud-sdk gcloud/498.0.0 command/gcloud.services.api-keys.get-key-string "
        f"invocation-id/{hashlib.md5(salt.encode()).hexdigest()} environment/devshell environment-version/None "
        f"client-os/LINUX client-os-ver/6.1.112 client-pltf-arch/x86_64 interactive/True from-script/False "
        f"python/3.11.9 term/screen (Linux 6.1.112+),gzip(gfe)"
    )

    entity_ts_iso = fmt_iso_ms(base_dt - timedelta(hours=2))
    gce_create_iso = fmt_iso_ms(base_dt - timedelta(days=45))
    gce_start_iso = fmt_iso_ms(base_dt - timedelta(days=5))

    active_users = [victim_u] + peer_users
    active_ws = [victim_ws] + peer_wss

    # 1. ENTITIES/GCP_COMPUTE_CONTEXT.log
    compute_ctx = build_gcp_compute_context_record(gce_worker, bu_bank, gce_create_iso, gce_start_iso)
    with open(os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(compute_ctx, separators=(",", ":")) + "\n")

    # 2. ENTITIES/GCP_IAM_CONTEXT.log
    iam_ctx = build_gcp_iam_context_record(sa_bq, bu_bank, entity_ts_iso)
    with open(os.path.join(ent_dir, "GCP_IAM_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write(json.dumps(iam_ctx, separators=(",", ":")) + "\n")

    # 3. ENTITIES/WORKSPACE_USERS.log
    ws_lines = []
    for u in active_users:
        rec = build_workspace_user_record(u, users, business_units, entity_ts_iso, is_admin=(u["uid"] == victim_uid))
        ws_lines.append(json.dumps(rec, separators=(",", ":")))
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")

    # 4. ENTITIES/WINDOWS_AD.log
    ad_lines = []
    for u in active_users:
        ad_lines.append(json.dumps(build_windows_ad_user_record(u, users, business_units), separators=(",", ":")))
    for w, u in zip(active_ws, active_users):
        ad_lines.append(json.dumps(build_windows_ad_computer_record(w, u, business_units), separators=(",", ":")))
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 5. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(gce_worker, active_ws, active_users, sa_bq, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    # Build chronological GCP_CLOUDAUDIT.log events
    events = []

    def add_audit_event(offset_sec: float, payload: dict):
        ev_dt = base_dt + timedelta(seconds=offset_sec)
        recv_dt = ev_dt + timedelta(milliseconds=845)
        payload["timestamp"] = fmt_iso_z(ev_dt)
        payload["receiveTimestamp"] = fmt_iso_nano(recv_dt)
        events.append((offset_sec, ev_dt, payload))

    # Peer baseline events (clean admin read / service checks from peer workstations)
    for p_idx, (pu, pw) in enumerate(zip(peer_users, peer_wss)):
        t_off = 10.0 + p_idx * 25.0
        ev_dt = base_dt + timedelta(seconds=t_off)
        add_audit_event(
            t_off,
            {
                "protoPayload": {
                    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                    "status": {},
                    "authenticationInfo": {"principalEmail": pu["email"]},
                    "requestMetadata": {
                        "callerIp": pw["ip"],
                        "callerSuppliedUserAgent": ua_mac_chrome,
                        "requestAttributes": {"time": fmt_iso_z(ev_dt), "auth": {}},
                        "destinationAttributes": {},
                    },
                    "serviceName": "compute.googleapis.com",
                    "methodName": "v1.compute.instances.get",
                    "authorizationInfo": [
                        {
                            "resource": f"projects/{proj_id}/zones/us-central1-a/instances/{gce_worker['hostname']}",
                            "permission": "compute.instances.get",
                            "granted": True,
                            "authorizationLoggingOptions": {"permissionType": "ADMIN_READ"},
                            "resourceAttributes": {
                                "service": "compute",
                                "name": f"projects/{proj_id}/zones/us-central1-a/instances/{gce_worker['hostname']}",
                                "type": "compute.instances",
                            },
                        }
                    ],
                    "resourceName": f"projects/{proj_id}/zones/us-central1-a/instances/{gce_worker['hostname']}",
                    "resourceLocation": {"currentLocations": ["us-central1-a"]},
                },
                "insertId": det_insert_id(f"{salt}:peer_get:{p_idx}"),
                "resource": {
                    "type": "gce_instance",
                    "labels": {
                        "project_id": proj_id,
                        "instance_id": gce_worker["gcp_instance_id"],
                        "zone": "us-central1-a",
                    },
                },
                "severity": "INFO",
                "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Fdata_access",
            },
        )

    # Event 1 (Legacy #8): ApiKeys.GetKeyString from GCE worker cym-bank-bq-runner01 (10.110.20.15)
    add_audit_event(
        120.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "status": {},
                "authenticationInfo": {
                    "principalEmail": admin_email,
                    "principalSubject": f"user:{admin_email}",
                },
                "requestMetadata": {
                    "callerIp": gce_ip,
                    "callerSuppliedUserAgent": ua_gcloud,
                    "callerIsGceClient": True,
                    "requestAttributes": {},
                    "destinationAttributes": {},
                },
                "serviceName": "apikeys.googleapis.com",
                "methodName": "google.api.apikeys.v2.ApiKeys.GetKeyString",
                "authorizationInfo": [
                    {
                        "resource": f"apikeys/{proj_num}/{api_key_uuid}",
                        "permission": "apikeys.keys.getKeyString",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_READ"},
                        "resourceAttributes": {},
                    },
                    {
                        "resource": f"apikeys/{proj_num}/{api_key_uuid}",
                        "permission": "apikeys.keys.getKeyString",
                        "granted": True,
                        "resourceAttributes": {},
                        "permissionType": "DATA_READ",
                    },
                ],
                "resourceName": f"projects/{proj_id}/locations/global/keys/{api_key_uuid}",
                "request": {
                    "@type": "type.googleapis.com/google.api.apikeys.v2.GetKeyStringRequest",
                    "name": f"projects/{proj_id}/locations/global/keys/{api_key_uuid}",
                },
            },
            "insertId": det_insert_id(f"{salt}:get_key_string"),
            "resource": {
                "type": "audited_resource",
                "labels": {
                    "method": "google.api.apikeys.v2.ApiKeys.GetKeyString",
                    "project_id": proj_id,
                    "service": "apikeys.googleapis.com",
                },
            },
            "severity": "INFO",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Fdata_access",
        },
    )

    # Event 2 (Legacy #15): UpdateEventThreatDetectionSettings -> DISABLED
    etd_dt = base_dt + timedelta(seconds=180.0)
    add_audit_event(
        180.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {"principalEmail": admin_email},
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {"time": fmt_iso_z(etd_dt), "auth": {}},
                    "destinationAttributes": {},
                },
                "serviceName": "securitycenter.googleapis.com",
                "methodName": "google.cloud.securitycenter.settings.v1beta2.Settings.UpdateEventThreatDetectionSettings",
                "authorizationInfo": [
                    {
                        "resource": f"projects/{proj_id}/eventThreatDetectionSettings",
                        "permission": "securitycenter.eventthreatdetectionsettings.update",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {},
                    }
                ],
                "resourceName": f"projects/{proj_id}/eventThreatDetectionSettings",
                "request": {
                    "eventThreatDetectionSettings": {
                        "serviceEnablementState": "DISABLED",
                        "name": f"projects/{proj_id}/eventThreatDetectionSettings",
                    },
                    "updateMask": "serviceEnablementState",
                    "@type": "type.googleapis.com/google.cloud.securitycenter.settings.v1beta2.UpdateEventThreatDetectionSettingsRequest",
                },
                "response": {
                    "name": f"projects/{proj_id}/eventThreatDetectionSettings",
                    "serviceEnablementState": "DISABLED",
                    "@type": "type.googleapis.com/google.cloud.securitycenter.settings.v1beta2.EventThreatDetectionSettings",
                },
            },
            "insertId": det_insert_id(f"{salt}:disable_etd"),
            "resource": {
                "type": "audited_resource",
                "labels": {
                    "project_id": proj_id,
                    "service": "securitycenter.googleapis.com",
                    "method": "google.cloud.securitycenter.settings.v1beta2.Settings.UpdateEventThreatDetectionSettings",
                },
            },
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        },
    )

    # Events 3-8 (Legacy #2-7): 6 ServiceUsage.DisableService calls
    disabled_services = [
        ("container.googleapis.com", None),
        ("firebase.googleapis.com", None),
        ("dataflow.googleapis.com", "Dataflow API"),
        ("containerregistry.googleapis.com", "Container Registry API"),
        ("containerfilesystem.googleapis.com", None),
        ("containeranalysis.googleapis.com", None),
    ]
    for s_idx, (svc_name, svc_title) in enumerate(disabled_services):
        t_off = 220.0 + s_idx * 4.0
        op_uuid = det_uuid(f"op_disable:{salt}:{svc_name}")
        proto = {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "authenticationInfo": {"principalEmail": admin_email},
            "requestMetadata": {
                "callerIp": admin_ip,
                "callerSuppliedUserAgent": ua_mac_chrome,
            },
            "serviceName": "serviceusage.googleapis.com",
            "methodName": "google.api.serviceusage.v1.ServiceUsage.DisableService",
            "resourceName": f"projects/{proj_id}/services/{svc_name}",
            "request": {
                "name": f"projects/{proj_id}/services/{svc_name}",
                "@type": "type.googleapis.com/google.api.serviceusage.v1.DisableServiceRequest",
            },
        }
        if svc_title:
            proto["status"] = {}
            proto["authorizationInfo"] = [
                {
                    "resource": f"projectnumbers/{proj_num}/services/{svc_name}",
                    "permission": "serviceusage.services.disable",
                    "granted": True,
                    "permissionType": "DATA_WRITE",
                }
            ]
            proto["response"] = {
                "service": {
                    "name": f"projects/{proj_num}/services/{svc_name}",
                    "config": {"name": svc_name, "title": svc_title},
                    "state": "DISABLED",
                    "parent": f"projects/{proj_num}",
                },
                "@type": "type.googleapis.com/google.api.serviceusage.v1.DisableServiceResponse",
            }
            op_block = {
                "id": f"operations/acat.p17-{proj_num}-{op_uuid}",
                "producer": "serviceusage.googleapis.com",
                "last": True,
            }
        else:
            proto["requestMetadata"]["requestAttributes"] = {}
            proto["requestMetadata"]["destinationAttributes"] = {}
            proto["authorizationInfo"] = [
                {
                    "resource": f"projectnumbers/{proj_num}/services/{svc_name}",
                    "permission": "serviceusage.services.disable",
                    "granted": True,
                    "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                    "resourceAttributes": {},
                },
                {
                    "resource": f"projectnumbers/{proj_num}/services/{svc_name}",
                    "permission": "serviceusage.services.disable",
                    "granted": True,
                    "resourceAttributes": {},
                    "permissionType": "DATA_WRITE",
                },
            ]
            op_block = {
                "id": f"operations/acat.p17-{proj_num}-{op_uuid}",
                "producer": "serviceusage.googleapis.com",
                "first": True,
            }

        add_audit_event(
            t_off,
            {
                "protoPayload": proto,
                "insertId": det_insert_id(f"{salt}:disable_svc:{svc_name}"),
                "resource": {
                    "type": "audited_resource",
                    "labels": {
                        "method": "google.api.serviceusage.v1.ServiceUsage.DisableService",
                        "project_id": proj_id,
                        "service": "serviceusage.googleapis.com",
                    },
                },
                "severity": "NOTICE",
                "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
                "operation": op_block,
            },
        )

    # Event 9 (Legacy #12): DeleteWorkloadIdentityPool
    wip_dt = base_dt + timedelta(seconds=280.0)
    add_audit_event(
        280.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {
                    "principalEmail": admin_email,
                    "principalSubject": f"user:{admin_email}",
                },
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {"time": fmt_iso_z(wip_dt), "auth": {}},
                    "destinationAttributes": {},
                },
                "serviceName": "iam.googleapis.com",
                "methodName": "google.iam.v1.WorkloadIdentityPools.DeleteWorkloadIdentityPool",
                "authorizationInfo": [
                    {
                        "resource": f"projects/{proj_id}/locations/global/workloadIdentityPools/{wip_name}",
                        "permission": "iam.workloadIdentityPools.delete",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {},
                    }
                ],
                "resourceName": f"projects/{proj_id}/locations/global/workloadIdentityPools/{wip_name}",
                "request": {
                    "name": f"projects/{proj_id}/locations/global/workloadIdentityPools/{wip_name}",
                    "@type": "type.googleapis.com/google.iam.v1.DeleteWorkloadIdentityPoolRequest",
                },
            },
            "insertId": det_insert_id(f"{salt}:delete_wip"),
            "resource": {
                "type": "audited_resource",
                "labels": {
                    "service": "iam.googleapis.com",
                    "method": "google.iam.v1.WorkloadIdentityPools.DeleteWorkloadIdentityPool",
                    "project_id": proj_id,
                },
            },
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
            "operation": {
                "id": f"projects/{proj_num}/locations/global/workloadIdentityPools/{wip_name}/operations/bigarhu42kwam2gi663zaaq000000000",
                "producer": "iam.googleapis.com",
                "first": True,
            },
        },
    )

    # Event 10 (Legacy #9): storage.setIamPermissions (allUsers / allAuthenticatedUsers)
    gcs_dt = base_dt + timedelta(seconds=330.0)
    add_audit_event(
        330.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "status": {},
                "authenticationInfo": {"principalEmail": admin_email},
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {"time": fmt_iso_z(gcs_dt), "auth": {}},
                    "destinationAttributes": {},
                },
                "serviceName": "storage.googleapis.com",
                "methodName": "storage.setIamPermissions",
                "authorizationInfo": [
                    {
                        "resource": f"projects/_/buckets/{bucket_name}",
                        "permission": "storage.buckets.setIamPolicy",
                        "granted": True,
                        "resourceAttributes": {},
                    }
                ],
                "resourceName": f"projects/_/buckets/{bucket_name}",
                "serviceData": {
                    "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
                    "policyDelta": {
                        "bindingDeltas": [
                            {"action": "ADD", "role": "roles/storage.legacyObjectReader", "member": "allAuthenticatedUsers"},
                            {"action": "ADD", "role": "roles/storage.legacyObjectReader", "member": "allUsers"},
                            {"action": "ADD", "role": "roles/storage.objectViewer", "member": "allAuthenticatedUsers"},
                            {"action": "ADD", "role": "roles/storage.objectViewer", "member": "allUsers"},
                        ]
                    },
                },
                "resourceLocation": {"currentLocations": ["us"]},
            },
            "insertId": det_insert_id(f"{salt}:gcs_public"),
            "resource": {
                "type": "gcs_bucket",
                "labels": {
                    "bucket_name": bucket_name,
                    "project_id": proj_id,
                    "location": "us",
                },
            },
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        },
    )

    # Event 11 (Legacy #11): OrgPolicy.DeletePolicy
    orgp_dt = base_dt + timedelta(seconds=380.0)
    add_audit_event(
        380.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {"principalEmail": admin_email},
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {"time": fmt_iso_z(orgp_dt), "auth": {}},
                    "destinationAttributes": {},
                },
                "serviceName": "orgpolicy.googleapis.com",
                "methodName": "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy",
                "authorizationInfo": [
                    {
                        "resource": f"projects/{proj_id}/policies/iam.allowServiceAccountCredentialLifetimeExtension",
                        "permission": "orgpolicy.policies.delete",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {},
                    }
                ],
                "resourceName": f"projects/{proj_id}/policies/iam.allowServiceAccountCredentialLifetimeExtension",
                "request": {
                    "name": f"projects/{proj_id}/policies/iam.allowServiceAccountCredentialLifetimeExtension",
                    "etag": "CPOh76wGwJCKqxU=-",
                    "@type": "type.googleapis.com/google.cloud.orgpolicy.v2.DeletePolicyRequest",
                },
            },
            "insertId": det_insert_id(f"{salt}:delete_orgpolicy"),
            "resource": {
                "type": "audited_resource",
                "labels": {
                    "project_id": proj_id,
                    "method": "google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy",
                    "service": "orgpolicy.googleapis.com",
                },
            },
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        },
    )

    # Event 12 (Legacy #10): SetIamPolicy removing ADMIN_READ, DATA_READ, DATA_WRITE audit configs
    add_audit_event(
        430.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "status": {},
                "authenticationInfo": {"principalEmail": admin_email},
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {},
                    "destinationAttributes": {},
                },
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "SetIamPolicy",
                "authorizationInfo": [
                    {
                        "resource": f"projects/{proj_id}",
                        "permission": "resourcemanager.projects.setIamPolicy",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {
                            "service": "cloudresourcemanager.googleapis.com",
                            "name": f"projects/{proj_id}",
                            "type": "cloudresourcemanager.googleapis.com/Project",
                        },
                    },
                    {
                        "resource": f"projects/{proj_id}",
                        "permission": "resourcemanager.projects.setIamPolicy",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {
                            "service": "cloudresourcemanager.googleapis.com",
                            "name": f"projects/{proj_id}",
                            "type": "cloudresourcemanager.googleapis.com/Project",
                        },
                    },
                ],
                "resourceName": f"projects/{proj_id}",
                "serviceData": {
                    "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
                    "policyDelta": {
                        "auditConfigDeltas": [
                            {"action": "REMOVE", "service": "allServices", "logType": "ADMIN_READ"},
                            {"action": "REMOVE", "service": "allServices", "logType": "DATA_READ"},
                            {"action": "REMOVE", "service": "allServices", "logType": "DATA_WRITE"},
                        ]
                    },
                },
                "request": {
                    "@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest",
                    "updateMask": "auditConfigs",
                    "policy": {"etag": "BwYOB1VqrSQ="},
                    "resource": proj_id,
                },
                "response": {
                    "bindings": [
                        {
                            "role": "roles/bigquery.admin",
                            "members": [f"serviceAccount:{sa_bq['principal_id']}"],
                        },
                        {
                            "role": "roles/artifactregistry.serviceAgent",
                            "members": [f"serviceAccount:service-{proj_num}@gcp-sa-artifactregistry.iam.gserviceaccount.com"],
                        },
                    ],
                    "etag": "BwYOB2ZlS8E=",
                    "@type": "type.googleapis.com/google.iam.v1.Policy",
                },
            },
            "insertId": det_insert_id(f"{salt}:set_iam_policy"),
            "resource": {"type": "project", "labels": {"project_id": proj_id}},
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
        },
    )

    # Event 13 (Legacy #1): beta.compute.firewalls.insert (0.0.0.0/0 on cymbal-bank-vpc)
    fwr_dt = base_dt + timedelta(seconds=480.0)
    fwr_op_name = f"operation-1704802392332-{salt_lower}-87bbd32c-85021433"
    add_audit_event(
        480.0,
        {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "authenticationInfo": {"principalEmail": admin_email},
                "requestMetadata": {
                    "callerIp": admin_ip,
                    "callerSuppliedUserAgent": ua_mac_chrome,
                    "requestAttributes": {
                        "time": fmt_iso_z(fwr_dt),
                        "reason": "8uSywAYQGg5Db2xpc2V1b1BGbG93cw",
                        "auth": {},
                    },
                    "destinationAttributes": {},
                },
                "serviceName": "compute.googleapis.com",
                "methodName": "beta.compute.firewalls.insert",
                "authorizationInfo": [
                    {
                        "resource": f"projects/{proj_id}/global/firewalls/{firewall_name}",
                        "permission": "compute.firewalls.create",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {
                            "service": "compute",
                            "name": f"projects/{proj_id}/global/firewalls/{firewall_name}",
                            "type": "compute.firewalls",
                        },
                    },
                    {
                        "resource": f"projects/{proj_id}/global/networks/{vpc_name}",
                        "permission": "compute.networks.updatePolicy",
                        "granted": True,
                        "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                        "resourceAttributes": {
                            "service": "compute",
                            "name": f"projects/{proj_id}/global/networks/{vpc_name}",
                            "type": "compute.networks",
                        },
                    },
                ],
                "resourceName": f"projects/{proj_id}/global/firewalls/{firewall_name}",
                "request": {
                    "logConfig": {"enable": False},
                    "sourceRanges": ["0.0.0.0/0"],
                    "direction": "INGRESS",
                    "name": firewall_name,
                    "@type": "type.googleapis.com/compute.firewalls.insert",
                    "alloweds": [{"IPProtocol": "all"}],
                    "network": f"projects/{proj_id}/global/networks/{vpc_name}",
                    "priority": "1000",
                    "description": firewall_name,
                    "disabled": False,
                },
                "response": {
                    "id": "1158032080742942392",
                    "name": fwr_op_name,
                    "operationType": "insert",
                    "targetLink": f"https://www.googleapis.com/compute/beta/projects/{proj_id}/global/firewalls/{firewall_name}",
                    "targetId": firewall_id,
                    "status": "RUNNING",
                    "user": admin_email,
                    "progress": "0",
                    "insertTime": fmt_iso_ms(fwr_dt),
                    "startTime": fmt_iso_ms(fwr_dt),
                    "selfLink": f"https://www.googleapis.com/compute/beta/projects/{proj_id}/global/operations/{fwr_op_name}",
                    "selfLinkWithId": f"https://www.googleapis.com/compute/beta/projects/{proj_id}/global/operations/1158032080742942392",
                    "@type": "type.googleapis.com/operation",
                },
                "resourceLocation": {"currentLocations": ["global"]},
            },
            "insertId": det_insert_id(f"{salt}:firewall_insert"),
            "resource": {
                "type": "gce_firewall_rule",
                "labels": {
                    "project_id": proj_id,
                    "firewall_rule_id": firewall_id,
                },
            },
            "severity": "NOTICE",
            "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
            "operation": {
                "id": fwr_op_name,
                "producer": "compute.googleapis.com",
                "first": True,
            },
        },
    )

    # Events 14 & 15 (Legacy #13 & #14): DestroyCryptoKeyVersion on versions 2 and 1
    for v_idx, ver_str in enumerate(["2", "1"]):
        t_off = 530.0 + v_idx * 60.0
        kms_dt = base_dt + timedelta(seconds=t_off)
        kms_res = f"projects/{proj_id}/locations/global/keyRings/{keyring_name}/cryptoKeys/{cryptokey_name}/cryptoKeyVersions/{ver_str}"
        add_audit_event(
            t_off,
            {
                "protoPayload": {
                    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                    "status": {},
                    "authenticationInfo": {"principalEmail": admin_email},
                    "requestMetadata": {
                        "callerIp": admin_ip,
                        "callerSuppliedUserAgent": ua_mac_chrome,
                        "requestAttributes": {"time": fmt_iso_z(kms_dt), "auth": {}},
                        "destinationAttributes": {},
                    },
                    "serviceName": "cloudkms.googleapis.com",
                    "methodName": "DestroyCryptoKeyVersion",
                    "authorizationInfo": [
                        {
                            "resource": kms_res,
                            "permission": "cloudkms.cryptoKeyVersions.destroy",
                            "granted": True,
                            "authorizationLoggingOptions": {"permissionType": "ADMIN_WRITE"},
                            "resourceAttributes": {
                                "service": "google.cloud.kms",
                                "name": kms_res,
                                "type": "google.cloud.kms.CryptoKeyVersion",
                            },
                        }
                    ],
                    "resourceName": kms_res,
                    "request": {
                        "@type": "type.googleapis.com/google.cloud.kms.v1.DestroyCryptoKeyVersionRequest",
                        "name": kms_res,
                    },
                    "metadata": {},
                    "resourceLocation": {"currentLocations": ["global"]},
                },
                "insertId": det_insert_id(f"{salt}:destroy_kms:{ver_str}"),
                "resource": {
                    "type": "cloudkms_cryptokeyversion",
                    "labels": {
                        "key_ring_id": keyring_name,
                        "location": "global",
                        "crypto_key_version_id": ver_str,
                        "project_id": proj_id,
                        "crypto_key_id": cryptokey_name,
                    },
                },
                "severity": "NOTICE",
                "logName": f"projects/{proj_id}/logs/cloudaudit.googleapis.com%2Factivity",
            },
        )

    events.sort(key=lambda x: x[0])
    audit_lines = [json.dumps(x[2], separators=(",", ":")) for x in events]
    with open(os.path.join(ev_dir, "GCP_CLOUDAUDIT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(audit_lines) + "\n")

    rules = build_yaral_rules()
    for rname, rtext in rules.items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rtext)

    uc_def = {
        "name": "GCP",
        "display_name": "GCP Cloud Defense Evasion, Public Exposure & Cloud KMS Extortion",
        "business_unit": "cymbal-bank",
        "soar_environment": "Cymbal Bank",
        "siem_namespace": "cymbal-bank",
        "gcp_project_id": proj_id,
        "gcp_project_number": proj_num,
        "cycle": cycle_name,
        "salt": salt,
        "compromised_admin_email": admin_email,
        "compromised_admin_uid": victim_uid,
        "compromised_admin_sid": victim_u["ad_sid"],
        "compromised_admin_workstation": victim_ws["hostname"],
        "compromised_admin_ip": admin_ip,
        "gce_bastion_host": gce_worker["hostname"],
        "gce_bastion_ip": gce_ip,
        "attached_service_account": sa_bq["principal_id"],
        "exposed_bucket": bucket_name,
        "permissive_firewall": firewall_name,
        "deleted_workload_identity_pool": wip_name,
        "destroyed_kms_key": cryptokey_name,
        "rules": list(rules.keys()),
        "playbooks": ["GCP Cloud Security - Defense Evasion & Cloud KMS Key Destruction Response"],
        "event_counts": {"GCP_CLOUDAUDIT": len(audit_lines)},
        "entity_counts": {
            "GCP_COMPUTE_CONTEXT": 1,
            "GCP_IAM_CONTEXT": 1,
            "WORKSPACE_USERS": len(ws_lines),
            "WINDOWS_AD": len(ad_lines),
            "UDM_ENTITY_CONTEXT": len(udm_records),
        },
    }
    with open(os.path.join(out_dir, "UseCaseDefinition.json"), "w", encoding="utf-8") as f:
        json.dump(uc_def, f, indent=2)

    t_min_dt = events[0][1]
    t_max_dt = events[-1][1]
    time_map = {
        "use_case": "GCP",
        "cycle": cycle_name,
        "salt": salt,
        "earliest_event_time": fmt_iso_z(t_min_dt),
        "latest_event_time": fmt_iso_z(t_max_dt),
        "span_seconds": round((t_max_dt - t_min_dt).total_seconds(), 3),
        "compromised_admin": admin_email,
        "compromised_workstation": victim_ws["hostname"],
        "gce_bastion": gce_worker["hostname"],
    }
    with open(os.path.join(out_dir, "time_map.json"), "w", encoding="utf-8") as f:
        json.dump(time_map, f, indent=2)

    return uc_def


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)

    c1_dt = datetime(2026, 11, 4, 19, 30, 0, tzinfo=timezone.utc)
    c2_dt = datetime(2026, 11, 5, 12, 15, 0, tzinfo=timezone.utc)

    c1 = compile_cycle(reg, 1, c1_dt)
    c2 = compile_cycle(reg, 2, c2_dt)

    print("=== Compiled Use Case 12: GCP ===")
    for c in (c1, c2):
        print(
            f"  {c['cycle']} (salt={c['salt']}): admin={c['compromised_admin_email']} "
            f"({c['compromised_admin_workstation']} / {c['compromised_admin_ip']}) + "
            f"GCE={c['gce_bastion_host']} ({c['gce_bastion_ip']}), "
            f"events={c['event_counts']}, entities={c['entity_counts']}"
        )


if __name__ == "__main__":
    main()
