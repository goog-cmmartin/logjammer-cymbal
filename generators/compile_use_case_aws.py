#!/usr/bin/env python3
"""Compiles Tier 2 Use Case 14 (AWS) against Cymbal Fintech v1 entities."""

import copy
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone

PROTO_DIR = "."
LEGACY_AWS_DIR = "./content/LogStory/usecases/AWS/EVENTS"


def fmt_iso_sec(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def fmt_iso_ms(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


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


def build_udm_entities(active_ws: list, ec2_assets: list, active_users: list, aws_role_sa: dict, ts_iso: str) -> list:
    ns = "cymbal-fintech"
    records = []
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
                            "platform": "MAC" if "macOS" in w["os"] else "WINDOWS",
                            "platform_version": w["os"],
                        },
                    },
                    "domain": {"name": w["fqdn"]},
                },
            }
        )

    for a in ec2_assets:
        records.append(
            {
                "metadata": {
                    "collected_timestamp": ts_iso,
                    "entity_type": "ASSET",
                    "vendor_name": "Amazon Web Services",
                    "product_name": "EC2 Inventory",
                    "product_entity_id": a["aws_instance_id"],
                    "base_labels": {"namespaces": [ns]},
                },
                "entity": {
                    "asset": {
                        "hostname": a["hostname"],
                        "asset_id": f"AWS:{a['aws_instance_id']}",
                        "ip": [a["ip"]],
                        "platform_software": {
                            "platform": "LINUX",
                            "platform_version": a["os"],
                        },
                    },
                    "domain": {"name": a["fqdn"]},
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
                    "vendor_name": "Okta",
                    "product_name": "Identity Cloud",
                    "product_entity_id": u["okta_id"],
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
                "vendor_name": "Amazon Web Services",
                "product_name": "IAM",
                "product_entity_id": aws_role_sa["principal_id"],
                "base_labels": {"namespaces": [ns]},
            },
            "entity": {
                "user": {
                    "userid": aws_role_sa["principal_id"],
                    "user_display_name": aws_role_sa["purpose"],
                    "product_object_id": aws_role_sa["principal_id"],
                }
            },
        }
    )
    return records


def build_yaral_rules() -> dict:
    r1 = """rule demoverse_aws_iam_privesc_and_mfa_deactivation {
  meta:
    author = "Cymbal Fintech Cloud Detection Engineering"
    description = "Detects AWS IAM privilege escalation via AdministratorAccess policy attachment correlated with MFA device deactivation or IAM access key creation in Cymbal Fintech AWS account 210987654321."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Privilege Escalation, Persistence, Defense Evasion"
    mitre_attack_technique = "T1098.001, T1098.003, T1556.006"
    soar_environment = "Cymbal Fintech"
    siem_namespace = "cymbal-fintech"

  events:
    $priv.metadata.vendor_name = "AMAZON"
    $priv.metadata.product_name = "AWS CloudTrail"
    (
      $priv.metadata.product_event_type = "AttachUserPolicy" or
      $priv.metadata.product_event_type = "AttachRolePolicy" or
      $priv.metadata.product_event_type = "AttachGroupPolicy"
    )
    $priv.target.resource.name = "arn:aws:iam::aws:policy/AdministratorAccess"
    $priv.principal.user.userid = $actor_user

    $mfa_or_key.metadata.vendor_name = "AMAZON"
    $mfa_or_key.metadata.product_name = "AWS CloudTrail"
    (
      $mfa_or_key.metadata.product_event_type = "DeactivateMFADevice" or
      $mfa_or_key.metadata.product_event_type = "DeleteVirtualMFADevice" or
      $mfa_or_key.metadata.product_event_type = "CreateAccessKey"
    )
    $mfa_or_key.principal.user.userid = $actor_user

  match:
    $actor_user over 2h

  outcome:
    $risk_score = max(95)
    $compromised_aws_actor = array_distinct($actor_user)
    $privesc_events = array_distinct($priv.metadata.product_event_type)
    $persistence_or_mfa_events = array_distinct($mfa_or_key.metadata.product_event_type)
    $source_ips = array_distinct($priv.principal.ip)
    $target_users = array_distinct($mfa_or_key.target.user.userid)

  condition:
    $priv and $mfa_or_key
}
"""

    r2 = """rule demoverse_aws_defense_evasion_and_data_destruction {
  meta:
    author = "Cymbal Fintech Cloud Detection Engineering"
    description = "Detects AWS CloudTrail or VPC Flow Log defense evasion correlated with public S3 or EC2 snapshot exposure and AWS Secrets Manager or KMS key destruction in Cymbal Fintech."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion, Exfiltration, Impact"
    mitre_attack_technique = "T1562.008, T1537, T1485"
    soar_environment = "Cymbal Fintech"
    siem_namespace = "cymbal-fintech"

  events:
    $evade.metadata.vendor_name = "AMAZON"
    $evade.metadata.product_name = "AWS CloudTrail"
    (
      $evade.metadata.product_event_type = "StopLogging" or
      $evade.metadata.product_event_type = "DeleteTrail" or
      $evade.metadata.product_event_type = "UpdateTrail" or
      $evade.metadata.product_event_type = "DeleteFlowLogs"
    )
    $evade.additional.fields["recipientAccountId"] = $aws_account

    $expose.metadata.vendor_name = "AMAZON"
    $expose.metadata.product_name = "AWS CloudTrail"
    (
      $expose.metadata.product_event_type = "DeleteAccountPublicAccessBlock" or
      $expose.metadata.product_event_type = "PutBucketPublicAccessBlock" or
      $expose.metadata.product_event_type = "ModifySnapshotAttribute" or
      $expose.metadata.product_event_type = "ModifyImageAttribute"
    )
    $expose.additional.fields["recipientAccountId"] = $aws_account

    $destroy.metadata.vendor_name = "AMAZON"
    $destroy.metadata.product_name = "AWS CloudTrail"
    (
      $destroy.metadata.product_event_type = "DeleteSecret" or
      $destroy.metadata.product_event_type = "ScheduleKeyDeletion" or
      $destroy.metadata.product_event_type = "DisableKey"
    )
    $destroy.additional.fields["recipientAccountId"] = $aws_account
    $destroy.metadata.product_log_id = $destroy_id

  match:
    $aws_account over 2h

  outcome:
    $risk_score = max(96)
    $target_aws_account = array_distinct($aws_account)
    $evasion_methods = array_distinct($evade.metadata.product_event_type)
    $exposure_methods = array_distinct($expose.metadata.product_event_type)
    $destruction_methods = array_distinct($destroy.metadata.product_event_type)
    $destroyed_resource_count = count_distinct($destroy_id)
    $source_ips = array_distinct($destroy.principal.ip)

  condition:
    $evade and $expose and #destroy_id >= 5
}
"""

    r3 = """rule demoverse_aws_guardduty_c2_and_credential_exfiltration {
  meta:
    author = "Cymbal Fintech Cloud Detection Engineering"
    description = "Detects high-severity AWS GuardDuty findings indicating EC2 instance credential exfiltration, Tor reconnaissance, DNS data exfiltration, C2 activity, or cryptomining in Cymbal Fintech."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access, Command and Control, Exfiltration, Impact"
    mitre_attack_technique = "T1552.005, T1071.004, T1048, T1496"
    soar_environment = "Cymbal Fintech"
    siem_namespace = "cymbal-fintech"

  events:
    $gd.metadata.vendor_name = "AMAZON"
    $gd.metadata.product_name = "AWS GuardDuty"
    (
      $gd.metadata.product_event_type = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" or
      $gd.metadata.product_event_type = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS" or
      $gd.metadata.product_event_type = "Backdoor:EC2/C&CActivity.B!DNS" or
      $gd.metadata.product_event_type = "Backdoor:EC2/C&CActivity.B" or
      $gd.metadata.product_event_type = "Trojan:EC2/DNSDataExfiltration" or
      $gd.metadata.product_event_type = "CryptoCurrency:EC2/BitcoinTool.B!DNS" or
      $gd.metadata.product_event_type = "Recon:IAMUser/TorIPCaller" or
      $gd.metadata.product_event_type = "Policy:S3/BucketAnonymousAccessGranted"
    )
    $gd.metadata.product_event_type = $finding_type

  match:
    $finding_type over 24h

  outcome:
    $risk_score = max(if($gd.security_result.severity = "HIGH", 90, 78))
    $finding_types = array_distinct($finding_type)
    $finding_summaries = array_distinct($gd.security_result.summary)
    $affected_resources = array_distinct($gd.target.resource.name)
    $affected_users = array_distinct($gd.target.user.userid)
    $c2_or_queried_domains = array_distinct($gd.network.dns.questions.name)
    $event_count = count_distinct($gd.metadata.product_log_id)

  condition:
    $gd
}
"""

    return {
        "demoverse_aws_iam_privesc_and_mfa_deactivation.yaral": r1,
        "demoverse_aws_defense_evasion_and_data_destruction.yaral": r2,
        "demoverse_aws_guardduty_c2_and_credential_exfiltration.yaral": r3,
    }


def compile_cycle(reg: dict, cycle_idx: int, base_dt: datetime, raw_ct: list, raw_gd: list, raw_waf: list) -> dict:
    cycle_name = f"cycle_{cycle_idx:02d}"
    salt = hashlib.sha256(f"AWS:{cycle_name}:{base_dt.isoformat()}".encode("utf-8")).hexdigest()[:6].upper()
    salt_lower = salt.lower()

    out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", "AWS", cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    users = reg["users"]
    workstations = reg["workstations"]
    infra = reg["infrastructure_assets"]
    business_units = reg["business_units"]

    # Rotate compromised Cymbal Fintech Cloud Infrastructure Engineers across cycles
    if cycle_idx == 1:
        comp_u = users["izumi.n"]
        sec_u = users["kalani.s"]
    else:
        comp_u = users["jie.p"]
        sec_u = users["kim.t"]

    peer_u1 = users["kai.r"]
    peer_u2 = users["ira.m"]
    mgr_sre_u = users["dani.k"]
    exec_cto_u = users["taylor.j"]

    spray_uids = ["kiran.v", "lee.w", "lucian.z", "luka.a", "mahan.b", "noam.c"]
    spray_users = [users[uid] for uid in spray_uids]

    active_users = [
        exec_cto_u,
        mgr_sre_u,
        comp_u,
        sec_u,
        peer_u1,
        peer_u2,
    ] + spray_users

    active_ws = [workstations[u["primary_workstation"]] for u in active_users]
    comp_ws = workstations[comp_u["primary_workstation"]]

    eks_node = infra["cym-fin-eks-node01"]
    pay_worker = infra["cym-fin-pay-worker01"]
    ec2_assets = [eks_node, pay_worker]
    aws_role_sa = reg["service_accounts"]["arn:aws:iam::210987654321:role/cymbal-fintech-ci-deployer"]

    entity_ts_iso = fmt_iso_ms(base_dt - timedelta(hours=2))

    # 1. ENTITIES/WORKSPACE_USERS.log
    ws_lines = []
    admin_uids = {exec_cto_u["uid"], mgr_sre_u["uid"], comp_u["uid"], sec_u["uid"], peer_u1["uid"], peer_u2["uid"]}
    for u in active_users:
        rec = build_workspace_user_record(u, users, business_units, entity_ts_iso, is_admin=(u["uid"] in admin_uids))
        ws_lines.append(json.dumps(rec, separators=(",", ":")))
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")

    # 2. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_records = build_udm_entities(active_ws, ec2_assets, active_users, aws_role_sa, entity_ts_iso)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        for r in udm_records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    # Map all legacy AWS accounts, users, instances, domains, buckets, secrets, and IPs
    account_map = {
        "127632175811": "210987654321",
        "987127836822": "210987654322",
        "987127836812": "210987654322",
        "127632475829": "210987654322",
    }

    ct_user_map = {
        "aws.admin": comp_u["uid"],
        "prodaccount": comp_u["uid"],
        "account.admin": comp_u["uid"],
        "david.rogers": sec_u["uid"],
        "aws.secondary.admin": sec_u["uid"],
        "s3admin": peer_u1["uid"],
        "sesadmin": peer_u1["uid"],
        "aws.sec": peer_u2["uid"],
        "security": peer_u2["uid"],
        "taylor.star": spray_users[0]["uid"],
        "intern": spray_users[1]["uid"],
        "test": spray_users[2]["uid"],
        "samuel.cobb": spray_users[0]["uid"],
        "keira.martinez": spray_users[1]["uid"],
        "oscar.andersen": spray_users[2]["uid"],
        "lina.webster": spray_users[3]["uid"],
        "lacey.wade": spray_users[4]["uid"],
        "alison.sharp": spray_users[5]["uid"],
    }

    gd_user_map = {
        "aws.admin": comp_u["uid"],
        "prod-admin": comp_u["uid"],
        "prod-account": comp_u["uid"],
        "eks-cloud9": sec_u["uid"],
        "cloud9": sec_u["uid"],
        "jenkins": peer_u1["uid"],
        "prod-jenkins": peer_u1["uid"],
        "ec2-ssm-role": "cymbal-fintech-ci-deployer",
    }

    # Map all legacy EC2 instance IDs across CloudTrail and GuardDuty to the 2 registered Cymbal Fintech EC2 instances
    eks_inst_ids = {
        "i-0d6a4bbb922b985fb",
        "i-0cc56dc7a7aecfec2",
        "i-017012e8068132f93",
        "i-00804e8ac00beac3c",
        "i-012fcc6db16af1512",
        "i-0d6153239f85e3612",
        "i-054bbc0e18275ba55",
        "i-0a47f2e2953157233",
        "i-0abe75a7937d2ee53",
        "i-0cb5482740eb2dfce",
        "i-006e501230f2dd2d32",
        "i-00424fe6fbdf36112",
        "i-06ab0ae61d2f4a833",
        "i-04a09e3fcb930cd12",
        "i-0cf9d5acf351ca012",
    }
    pay_inst_ids = {
        "i-0c265830923ca2ce3",
        "i-0862aa2bfe6f8f808",
        "i-087306ca17d05c11b",
        "i-07d7db413f5849e82",
        "i-0915383dff16023ae",
        "i-04f708e97ab07eb43",
        "i-04f708e97ab07eb44",
        "i-00bccba7a927871dc",
        "i-0cad7bbec7ba43233",
        "i-0cad7bbec7ba43216",
        "i-0124718b497abadc3",
        "i-0e089802549fa8c31",
        "i-052dd514ecd5ecb33",
        "i-0e8988ab84b8bd235",
    }

    salted_bucket_1 = f"cymbal-fintech-settlement-lake-{salt_lower}"
    salted_bucket_2 = f"cymbal-fintech-audit-archive-{salt_lower}"
    salted_trail = f"cymbal-fintech-org-trail-{salt_lower}"

    # 3. Remap EVENTS/AWS_CLOUDTRAIL.log (371 lines)
    ct_dts = [
        datetime.strptime(ev["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        for ev in raw_ct
    ]
    min_ct_dt = min(ct_dts)
    max_ct_dt = max(ct_dts)
    orig_ct_span = max((max_ct_dt - min_ct_dt).total_seconds(), 1.0)

    public_ip_pool = ["198.51.100.82", "203.0.113.45", "192.0.2.63"]

    def map_public_ip(ip_str: str) -> str:
        idx = int(hashlib.sha256(ip_str.encode("utf-8")).hexdigest()[:4], 16) % len(public_ip_pool)
        return public_ip_pool[idx]

    ct_out_events = []
    for idx, orig_ev in enumerate(raw_ct):
        ev = copy.deepcopy(orig_ev)
        rel_ratio = (ct_dts[idx] - min_ct_dt).total_seconds() / orig_ct_span
        new_dt = base_dt + timedelta(seconds=int(rel_ratio * 3300) + (idx % 7))
        ev["eventTime"] = fmt_iso_sec(new_dt)
        ev["eventID"] = det_uuid(f"aws_ct_ev:{salt}:{idx}")
        if "requestID" in ev and isinstance(ev["requestID"], str) and "-" in ev["requestID"]:
            ev["requestID"] = det_uuid(f"aws_ct_req:{salt}:{idx}")

        # Serialize to string for deterministic structural token replacement, then parse back
        s = json.dumps(ev, separators=(",", ":"))

        for old_acc, new_acc in account_map.items():
            s = s.replace(old_acc, new_acc)

        # Replace legacy IAM roles with canonical Cymbal Fintech OIDC deployer role where appropriate
        s = s.replace("role/my-ec2-admin-role", "role/cymbal-fintech-ci-deployer")
        s = s.replace("role/ec2-ssm-role", "role/cymbal-fintech-ci-deployer")
        s = s.replace("role/ec2role", "role/cymbal-fintech-ci-deployer")
        s = s.replace("role/testrole", "role/cymbal-fintech-ci-deployer")
        s = s.replace('"userName":"ec2-ssm-role"', '"userName":"cymbal-fintech-ci-deployer"')
        s = s.replace('"userName":"ec2role"', '"userName":"cymbal-fintech-ci-deployer"')

        # Replace user names in ARNs and userName fields
        for old_u, new_u in ct_user_map.items():
            s = s.replace(f":user/{old_u}", f":user/{new_u}")
            s = s.replace(f"/user/{old_u}/", f"/user/{new_u}/")
            s = s.replace(f":{old_u}\"", f":{new_u}\"")
            s = s.replace(f"{old_u}-at-", f"{new_u}-at-")
            s = s.replace(f":assumed-role/OrganizationAccountAccessRole/{old_u}", f":assumed-role/OrganizationAccountAccessRole/{new_u}")
            s = s.replace(f'"userName":"{old_u}"', f'"userName":"{new_u}"')
            s = s.replace(f'"DisplayName":"{old_u}"', f'"DisplayName":"{new_u}"')
            s = s.replace(f"/aws/route53/{old_u}", "/aws/route53/cymbal.dev")

        # Replace EC2 instance IDs
        for iid in eks_inst_ids:
            s = s.replace(iid, eks_node["aws_instance_id"])
        for iid in pay_inst_ids:
            s = s.replace(iid, pay_worker["aws_instance_id"])

        # Replace S3 bucket names and CloudTrail names
        s = s.replace("mybucketname", salted_bucket_1)
        s = s.replace("mys3bucket", salted_bucket_2)
        s = s.replace("prodcloudtrail", salted_trail)
        s = s.replace(":trail/mytest", f":trail/{salted_trail}")
        s = s.replace('"name":"mytest"', f'"name":"{salted_trail}"')

        # Replace unapproved domains
        s = s.replace("no-reply@mydomain.com", "no-reply@cymbal.dev")
        s = s.replace("go.mydomain.com", "go.cymbal.dev")
        s = s.replace("mydomain.com", "cymbal.dev")
        s = s.replace("prodaccount.com", "cymbal.dev")
        s = s.replace("mysite.net", "example.net")
        s = s.replace("user@macbookpro.internal", f"{comp_u['uid']}@{comp_ws['fqdn']}")
        s = s.replace('"name":"test.com"', '"name":"cymbal.dev"')
        s = s.replace(" <https://s3browser.com>", "")
        s = s.replace("s3browser.com", "example.com")

        # Replace private IPs in CloudTrail
        s = s.replace("10.20.60.69", comp_ws["ip"])
        s = s.replace("172.31.65.62", pay_worker["ip"])
        s = s.replace("ip-172-31-65-62.ec2.internal", pay_worker["fqdn"])
        s = s.replace("172.31.83.24", eks_node["ip"])
        s = s.replace("ip-172-31-83-24.ec2.internal", eks_node["fqdn"])
        s = s.replace("10.100.0.0/16", "10.120.30.0/24")

        # Replace IPv6 addresses with RFC 5737 IPv4 addresses
        s = s.replace("2a0c:5a84:eb06:1500:9db8:2f1a:a860:f71b", "198.51.100.82")
        s = s.replace("2a0c:5a84:e70d:b400:d8bc:d383:e271:37ac", "203.0.113.45")

        # Replace public IPv4 addresses in CloudTrail
        for pub_ip in (
            "102.130.113.9",
            "112.0.0.0",
            "114.0.0.0",
            "139.47.44.119",
            "185.220.101.42",
            "188.26.220.252",
            "188.26.221.149",
            "54.145.218.194",
            "54.234.228.105",
            "63.32.89.123",
            "79.116.179.124",
            "79.116.212.81",
            "79.116.213.193",
            "79.116.213.23",
            "94.228.14.83",
        ):
            s = s.replace(pub_ip, map_public_ip(pub_ip))

        ev_clean = json.loads(s)
        ct_out_events.append((new_dt, ev_clean))

    ct_out_events.sort(key=lambda x: x[0])
    with open(os.path.join(ev_dir, "AWS_CLOUDTRAIL.log"), "w", encoding="utf-8") as f:
        for _, ev in ct_out_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 4. Remap EVENTS/GUARDDUTY.log (62 lines)
    gd_domain_map = {
        "thaipaiboon.com": "c2-drop.myownpersonaldomain.com",
        "webcindario.com": "pool.my-own-personal-domain.com",
        "apple-portal-act-support-online.com": "portal-auth.example.com",
        "bmdfx.com": "dga-node.example.net",
        "desktop-dns.com": "login-verify.example.org",
        "bilttdlovuhk.com": f"dga-{salt_lower}.example.net",
        "bublikiadministrator.com": "c2-beacon.myownpersonaldomain.com",
        "asset.tradingvein.xyz": "exfil-stage.example.com",
        "02fblenpjyobgcbvgmgmmdwbwyfnhprcciwmigq8oybc6tnudg1z8dm9daonye.ycgbkzgdi5gbsckpi1ddab6dw2r.loganding123test.com": (
            f"02fblenpjyobgcbvgmgmmdwbwyfnhprcciwmigq8oybc6tnudg1z8dm9daonye.{salt_lower}.myownpersonaldomain.com"
        ),
    }

    gd_out_events = []
    for idx, orig_ev in enumerate(raw_gd):
        ev = copy.deepcopy(orig_ev)
        new_dt = base_dt + timedelta(minutes=25, seconds=idx * 25)
        first_dt = new_dt - timedelta(minutes=8)
        launch_dt = base_dt - timedelta(days=14)

        ev["createdAt"] = fmt_iso_ms(new_dt)
        ev["updatedAt"] = fmt_iso_ms(new_dt)
        if "service" in ev and isinstance(ev["service"], dict):
            ev["service"]["eventFirstSeen"] = fmt_iso_ms(first_dt)
            ev["service"]["eventLastSeen"] = fmt_iso_ms(new_dt)

        finding_id = hashlib.sha256(f"gd_finding:{salt}:{idx}".encode("utf-8")).hexdigest()[:32]
        ev["id"] = finding_id

        # Check which target EC2 instance this finding belongs to
        res = ev.get("resource", {})
        inst = res.get("instanceDetails", {})
        orig_iid = inst.get("instanceId")
        target_ec2 = pay_worker if orig_iid in pay_inst_ids else eks_node

        if inst:
            inst["instanceId"] = target_ec2["aws_instance_id"]
            inst["launchTime"] = fmt_iso_ms(launch_dt)
            if "networkInterfaces" in inst and isinstance(inst["networkInterfaces"], list):
                for ni in inst["networkInterfaces"][:1]:
                    ni["privateDnsName"] = target_ec2["fqdn"]
                    ni["privateIpAddress"] = target_ec2["ip"]
                    ni["privateIpAddresses"] = [
                        {
                            "privateDnsName": target_ec2["fqdn"],
                            "privateIpAddress": target_ec2["ip"],
                        }
                    ]
                    if "publicDnsName" in ni and ni["publicDnsName"]:
                        ni["publicDnsName"] = "ec2-198-51-100-90.compute-1.amazonaws.com"
                    if "publicIp" in ni and ni["publicIp"]:
                        ni["publicIp"] = "198.51.100.90"
                # Keep single primary NIC for clean 1-to-1 IP mapping
                inst["networkInterfaces"] = inst["networkInterfaces"][:1]

        s = json.dumps(ev, separators=(",", ":"))

        for old_acc, new_acc in account_map.items():
            s = s.replace(old_acc, new_acc)

        # Replace finding ID in ARN
        s = re.sub(r":finding/[0-9a-f]{32}", f":finding/{finding_id}", s)

        # Replace all legacy EC2 instance IDs in strings (titles, descriptions, sessionNames)
        for iid in eks_inst_ids:
            s = s.replace(iid, eks_node["aws_instance_id"])
        for iid in pay_inst_ids:
            s = s.replace(iid, pay_worker["aws_instance_id"])

        # Replace usernames in GuardDuty
        for old_u, new_u in gd_user_map.items():
            s = s.replace(f'"userName":"{old_u}"', f'"userName":"{new_u}"')
            s = s.replace(f'"username":"{old_u}"', f'"username":"{new_u}"')
            s = s.replace(f":{old_u}\"", f":{new_u}\"")
            s = s.replace(f"by {old_u} ", f"by {new_u} ")
            s = s.replace(f"principal {old_u} ", f"principal {new_u} ")
            s = s.replace(f"role {old_u} ", f"role {new_u} ")

        # Replace DNS request domains
        for old_dom, new_dom in gd_domain_map.items():
            s = s.replace(old_dom, new_dom)

        # Replace internal .prod.internal and file names that look like domains
        s = s.replace("ekstra.nodes.cluster.k8s.prod.internal", "eks-extra-nodes-sg")
        s = s.replace("nodes.cluster.k8s.prod.internal", "eks-worker-nodes-sg")
        s = s.replace("big.cluster.k8s.prod.internal", eks_node["hostname"])
        s = s.replace("Walker.com", "Walker.elf")
        s = s.replace("eicar.com.txt", "eicar_test_sample.txt")

        # Replace S3 bucket names in GuardDuty
        s = s.replace("prod-backups", salted_bucket_1)
        s = s.replace("my-backup", salted_bucket_1)
        s = s.replace("prod-test", salted_bucket_2)
        s = s.replace("jenkins-prod", salted_bucket_2)

        # Replace private IPs in GuardDuty
        s = s.replace("10.107.62.114", comp_ws["ip"])
        s = s.replace("10.42.0.136", eks_node["ip"])
        for priv_ip in (
            "10.0.48.33",
            "10.1.12.12",
            "10.1.3.12",
            "10.10.0.119",
            "10.10.0.15",
            "10.10.0.8",
            "10.10.2.11",
            "10.10.31.124",
            "10.10.43.159",
            "10.18.2.26",
            "10.42.12.11",
            "10.42.12.164",
            "172.31.81.200",
            "172.31.82.5",
            "172.31.86.169",
            "172.31.88.45",
            "172.31.90.15",
        ):
            s = s.replace(priv_ip, target_ec2["ip"])

        # Replace public IPs in GuardDuty (preserve 8.8.4.4 DNS resolver)
        for pub_ip in (
            "107.189.6.79",
            "110.125.194.132",
            "138.197.142.182",
            "162.142.125.13",
            "162.142.125.216",
            "172.217.125.91",
            "178.218.144.99",
            "185.220.101.12",
            "185.220.101.139",
            "185.27.134.11",
            "192.42.116.221",
            "203.123.97.207",
            "220.180.76.127",
            "23.1.60.24",
            "23.128.248.14",
            "34.229.164.55",
            "34.247.150.75",
            "34.248.253.21",
            "35.205.61.67",
            "37.205.8.191",
            "44.201.165.170",
            "51.38.92.223",
            "52.212.248.119",
            "52.212.248.120",
            "52.213.240.151",
            "52.91.61.68",
            "54.166.121.94",
            "54.229.76.238",
            "54.235.236.193",
            "54.67.100.181",
            "63.251.106.25",
            "63.251.235.76",
            "79.116.210.248",
            "79.116.213.23",
            "89.163.164.202",
            "99.98.132.132",
        ):
            s = s.replace(pub_ip, map_public_ip(pub_ip))

        gd_out_events.append(json.loads(s))

    with open(os.path.join(ev_dir, "GUARDDUTY.log"), "w", encoding="utf-8") as f:
        for ev in gd_out_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 5. Remap EVENTS/AWS_WAF.log (1 line)
    waf_out_events = []
    for orig_ev in raw_waf:
        ev = copy.deepcopy(orig_ev)
        ev["timestamp"] = int(base_dt.timestamp() * 1000)
        s = json.dumps(ev, separators=(",", ":"))
        s = s.replace("127632175811", "210987654321")
        s = s.replace("app.cymbal-investments.org", "api.cymbal.dev")
        s = s.replace("79.154.245.19", "198.51.100.82")
        waf_out_events.append(json.loads(s))

    with open(os.path.join(ev_dir, "AWS_WAF.log"), "w", encoding="utf-8") as f:
        for ev in waf_out_events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    # 6. Write YARA-L rules
    rules = build_yaral_rules()
    for r_name, r_body in rules.items():
        with open(os.path.join(rules_dir, r_name), "w", encoding="utf-8") as f:
            f.write(r_body)

    manifest = {
        "use_case": "AWS",
        "cycle": cycle_name,
        "salt": salt,
        "soar_environment": "Cymbal Fintech",
        "siem_namespace": "cymbal-fintech",
        "aws_account_id": "210987654321",
        "primary_domain": "cymbal.dev",
        "compromised_engineer": {
            "uid": comp_u["uid"],
            "email": comp_u["email"],
            "workstation": comp_u["primary_workstation"],
            "ip": comp_ws["ip"],
        },
        "secondary_engineer": {
            "uid": sec_u["uid"],
            "email": sec_u["email"],
            "workstation": sec_u["primary_workstation"],
        },
        "ec2_instances": [
            {
                "hostname": eks_node["hostname"],
                "aws_instance_id": eks_node["aws_instance_id"],
                "ip": eks_node["ip"],
            },
            {
                "hostname": pay_worker["hostname"],
                "aws_instance_id": pay_worker["aws_instance_id"],
                "ip": pay_worker["ip"],
            },
        ],
        "salted_resources": [
            salted_bucket_1,
            salted_bucket_2,
            salted_trail,
        ],
        "counts": {
            "AWS_CLOUDTRAIL": len(ct_out_events),
            "GUARDDUTY": len(gd_out_events),
            "AWS_WAF": len(waf_out_events),
            "WORKSPACE_USERS": len(ws_lines),
            "UDM_ENTITY_CONTEXT": len(udm_records),
            "rules": len(rules),
        },
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(os.path.join(LEGACY_AWS_DIR, "AWS_CLOUDTRAIL.log"), "r", encoding="utf-8") as f:
        raw_ct = [json.loads(line) for line in f if line.strip()]
    with open(os.path.join(LEGACY_AWS_DIR, "GUARDDUTY.log"), "r", encoding="utf-8") as f:
        raw_gd = [json.loads(line) for line in f if line.strip()]
    with open(os.path.join(LEGACY_AWS_DIR, "AWS_WAF.log"), "r", encoding="utf-8") as f:
        raw_waf = [json.loads(line) for line in f if line.strip()]

    t_c1 = datetime(2026, 11, 5, 20, 0, 0, tzinfo=timezone.utc)
    t_c2 = datetime(2026, 11, 6, 20, 0, 0, tzinfo=timezone.utc)

    m1 = compile_cycle(reg, 1, t_c1, raw_ct, raw_gd, raw_waf)
    m2 = compile_cycle(reg, 2, t_c2, raw_ct, raw_gd, raw_waf)
    print(json.dumps({"cycle_01": m1, "cycle_02": m2}, indent=2))


if __name__ == "__main__":
    main()
