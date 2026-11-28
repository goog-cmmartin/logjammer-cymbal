#!/usr/bin/env python3
"""Compile Use Case 20: LINUX across cycle_01 and cycle_02."""

import hashlib
import json
import os
import re

BASE_DIR = "."
RAW_DIR = os.path.join(BASE_DIR, "scratch/content/LogStory/usecases/LINUX")
PROTO_DIR = os.path.join(BASE_DIR, "scratch/prototype")
REG_PATH = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
SNAP_PATH = os.path.join(PROTO_DIR, "dist/entity_context/udm_entity_snapshot.jsonl")
DIST_UC_DIR = os.path.join(PROTO_DIR, "dist/use_cases/LINUX")

PRIMARY_DOMAIN = "cymbal.dev"
CUSTOMER_ID = "C08cymbalfin"
ORG_ID = "65929162616"
PROJ_ID = "cymbal-fintech-ai"
DHCP_SERVER_FQDN = "dhcp01.cymbal.dev"
DHCP_RELAY_IP = "10.120.10.1"


def det_workspace_numeric_id(uid: str) -> str:
    val = int(hashlib.sha256(f"workspace_id:{uid}".encode("utf-8")).hexdigest()[:18], 16)
    return "1" + str(val).zfill(20)[:20]


def build_rules() -> dict[str, str]:
    r1 = r"""rule demoverse_linux_auditd_suid_recon_and_sudoers_tampering {
  meta:
    author = "Google Cloud Security Demos (Cymbal Fintech)"
    description = "Detects Linux auditd local credential policy enumeration (/etc/login.defs) and SUID root binary discovery (find -perm -4000) followed by /etc/sudoers inspection and interactive editing via vim on a Cymbal Fintech Ubuntu 24.04 workstation."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Discovery, Privilege Escalation, Persistence"
    mitre_attack_technique = "T1087.001, T1548.001, T1548.003"
    use_case = "LINUX"
    soar_environment = "Cymbal Fintech"

  events:
    $recon.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-fintech"
    $recon.metadata.log_type = "AUDITD"
    $recon.metadata.product_event_type = "EXECVE"
    $recon.principal.hostname = $host
    (
      $recon.target.process.command_line = /\/etc\/login\.defs/ nocase or
      $recon.target.process.command_line = /find\s+\/.*-perm\s+-4000/ nocase
    )

    $sudoers.metadata.base_labels.namespaces = $ns
    $sudoers.metadata.log_type = "AUDITD"
    $sudoers.metadata.product_event_type = "EXECVE"
    $sudoers.principal.hostname = $host
    $sudoers.target.process.command_line = /(cat|vim|vi|nano)\s+\/etc\/sudoers/ nocase

  match:
    $host over 30m

  outcome:
    $risk_score = max(85)
    $affected_hosts = array_distinct($host)
    $recon_commands = array_distinct($recon.target.process.command_line)
    $sudoers_commands = array_distinct($sudoers.target.process.command_line)

  condition:
    $recon and $sudoers
}
"""

    r2 = r"""rule demoverse_linux_su_bruteforce_and_root_escalation {
  meta:
    author = "Google Cloud Security Demos (Cymbal Fintech)"
    description = "Correlates repeated pam_unix(su:auth) authentication failures targeting root in NIX_SYSTEM with AUDITD PAM:chauthtok (/usr/bin/passwd) root password change and PAM:session_open (/usr/bin/su) root escalation in Cymbal Fintech."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access, Privilege Escalation"
    mitre_attack_technique = "T1110.001, T1098, T1078.003"
    use_case = "LINUX"
    soar_environment = "Cymbal Fintech"

  events:
    $su_fail.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-fintech"
    $su_fail.metadata.log_type = "NIX_SYSTEM"
    $su_fail.metadata.event_type = "USER_LOGIN"
    $su_fail.metadata.product_event_type = "su"
    $su_fail.principal.hostname = $host
    $su_fail.target.user.userid = "root"
    $su_fail.security_result.action = "BLOCK"

    $passwd_root.metadata.base_labels.namespaces = $ns
    $passwd_root.metadata.log_type = "AUDITD"
    $passwd_root.metadata.product_event_type = "USER_CHAUTHTOK"
    $passwd_root.principal.hostname = $host
    $passwd_root.target.process.file.full_path = "/usr/bin/passwd"
    $passwd_root.security_result.action = "ALLOW"

    $su_open.metadata.base_labels.namespaces = $ns
    $su_open.metadata.log_type = "AUDITD"
    $su_open.metadata.product_event_type = "USER_START"
    $su_open.principal.hostname = $host
    $su_open.target.process.file.full_path = "/usr/bin/su"
    $su_open.security_result.action = "ALLOW"

  match:
    $host over 30m

  outcome:
    $risk_score = max(95)
    $affected_hosts = array_distinct($host)
    $failed_su_count = count_distinct($su_fail.metadata.event_timestamp.seconds)
    $escalated_users = array_distinct($passwd_root.about.user.user_display_name)

  condition:
    #su_fail >= 5 and $passwd_root and $su_open
}
"""

    r3 = r"""rule demoverse_linux_cron_c2_curl_and_sudo_group_persistence {
  meta:
    author = "Google Cloud Security Demos (Cymbal Fintech)"
    description = "Correlates Linux root CRON execution downloading an external payload via curl from manygoodnews.com with root CRON usermod -aG sudo privilege persistence on a Cymbal Fintech workstation."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Persistence, Privilege Escalation, Command and Control"
    mitre_attack_technique = "T1053.003, T1105, T1098"
    use_case = "LINUX"
    soar_environment = "Cymbal Fintech"

  events:
    $cron_curl.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-fintech"
    $cron_curl.metadata.log_type = "NIX_SYSTEM"
    $cron_curl.metadata.product_event_type = "CRON"
    $cron_curl.principal.hostname = $host
    $cron_curl.target.user.userid = "root"
    $cron_curl.target.process.command_line = /\/usr\/bin\/curl\s+-L\s+https:\/\/www\.manygoodnews\.com\/download/ nocase

    $cron_sudo.metadata.base_labels.namespaces = $ns
    $cron_sudo.metadata.log_type = "NIX_SYSTEM"
    $cron_sudo.metadata.product_event_type = "CRON"
    $cron_sudo.principal.hostname = $host
    $cron_sudo.target.user.userid = "root"
    $cron_sudo.target.process.command_line = /\/usr\/bin\/sudo\s+usermod\s+-aG\s+sudo/ nocase

  match:
    $host over 30m

  outcome:
    $risk_score = max(95)
    $affected_hosts = array_distinct($host)
    $curl_commands = array_distinct($cron_curl.target.process.command_line)
    $sudo_commands = array_distinct($cron_sudo.target.process.command_line)

  condition:
    $cron_curl and $cron_sudo
}
"""
    return {
        "demoverse_linux_auditd_suid_recon_and_sudoers_tampering.yaral": r1,
        "demoverse_linux_su_bruteforce_and_root_escalation.yaral": r2,
        "demoverse_linux_cron_c2_curl_and_sudo_group_persistence.yaral": r3,
    }


def compile_cycle(
    cycle_name: str,
    cycle_idx: int,
    reg: dict,
    raw_dhcp: list[str],
    raw_auditd: list[str],
    raw_nix: list[str],
    udm_snap_lines: list[str],
) -> dict:
    salt = hashlib.sha256(f"LINUX:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    syslog_month_day = "Nov 10" if cycle_idx == 1 else "Nov 16"
    iso_date = "2026-11-10" if cycle_idx == 1 else "2026-11-16"
    # Shift auditd epoch from 1669126173 (2022-11-22T14:09:33Z) to 2026-11-10T14:09:33Z (+125193600) or 2026-11-16T14:09:33Z (+125712000)
    epoch_offset = 125193600 if cycle_idx == 1 else 125712000

    cohort_uids = ["jie.p", "kai.r", "kalani.s", "kim.t"]
    users_by_uid = {uid: reg["users"][uid] for uid in cohort_uids}
    ws_by_uid = {uid: reg["workstations"][reg["users"][uid]["primary_workstation"]] for uid in cohort_uids}

    victim_uid = "jie.p" if cycle_idx == 1 else "kai.r"
    victim_u = users_by_uid[victim_uid]
    victim_ws = ws_by_uid[victim_uid]
    victim_fqdn = victim_ws["fqdn"]
    victim_ip = victim_ws["ip"]
    victim_mac = victim_ws["mac"]
    salted_payload = f"cymbal_fintech_agent_{salt}.bin"

    out_dir = os.path.join(DIST_UC_DIR, cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    # 1. Transform EVENTS/INFOBLOX_DHCP.log (synchronized to 14:08:33, 60s before AUDITD/NIX_SYSTEM)
    dhcp_out = []
    for line in raw_dhcp:
        s = line
        s = s.replace("Feb 1 08:38:40", f"{syslog_month_day} 14:08:33")
        s = s.replace("prod.dhcp", DHCP_SERVER_FQDN)
        s = s.replace("10.220.10.11", victim_ip)
        s = s.replace("10.220.10.1", DHCP_RELAY_IP)
        s = s.replace("0a:6f:30:0a:51:a1", victim_mac)
        s = s.replace("(prod-linux)", f"({victim_fqdn})")
        dhcp_out.append(s)
    with open(os.path.join(ev_dir, "INFOBLOX_DHCP.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(dhcp_out) + "\n")

    # 2. Transform EVENTS/AUDITD.log
    def shift_audit_epoch(m: re.Match) -> str:
        sec = int(m.group(1)) + epoch_offset
        ms = m.group(2)
        seq = m.group(3)
        return f"msg=audit({sec}.{ms}:{seq}):"

    auditd_out = []
    for line in raw_auditd:
        s = line
        s = s.replace("Nov 22 ", f"{syslog_month_day} ")
        s = s.replace("prod-linux", victim_fqdn)
        s = s.replace("serhatg", victim_uid)
        s = re.sub(r"msg=audit\((\d+)\.(\d+):(\d+)\):", shift_audit_epoch, s)
        auditd_out.append(s)
    with open(os.path.join(ev_dir, "AUDITD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(auditd_out) + "\n")

    # 3. Transform EVENTS/NIX_SYSTEM.log
    nix_out = []
    for line in raw_nix:
        s = line
        s = s.replace("2022-11-22", iso_date)
        s = s.replace("prod-linux", victim_fqdn)
        s = s.replace("mycatpicture.png", salted_payload)
        s = s.replace("serhatg", victim_uid)
        nix_out.append(s)
    with open(os.path.join(ev_dir, "NIX_SYSTEM.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(nix_out) + "\n")

    # 4. ENTITIES/WORKSPACE_USERS.log
    ws_lines = []
    cohort_emails = set()
    cohort_hosts = set()
    for uid in cohort_uids:
        u = users_by_uid[uid]
        w = ws_by_uid[uid]
        cohort_emails.add(u["email"])
        cohort_hosts.add(w["hostname"])
        mgr_email = (
            reg["users"][u["manager"]]["email"]
            if u.get("manager") in reg["users"]
            else "devi.l@cymbal.dev"
        )
        ws_lines.append(
            json.dumps(
                {
                    "kind": "admin#directory#user",
                    "id": det_workspace_numeric_id(uid),
                    "customerId": CUSTOMER_ID,
                    "primaryEmail": u["email"],
                    "name": {
                        "givenName": u["given_name"],
                        "familyName": u["surname_initial"],
                        "fullName": u["display_name"],
                    },
                    "isAdmin": False,
                    "isDelegatedAdmin": False,
                    "creationTime": "2024-03-10T09:00:00.000Z",
                    "lastLoginTime": f"{iso_date}T09:30:00.000Z",
                    "Suspended": False,
                    "orgUnitPath": f"/Cymbal Fintech/{u['department']}",
                    "posixAccounts": [{"username": uid, "uid": "1001", "primary": True}],
                    "organizations": [
                        {
                            "title": u["title"],
                            "primary": True,
                            "department": u["department"],
                            "description": "Cymbal Fintech",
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
    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")

    # 5. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
    udm_out = []
    for line in udm_snap_lines:
        obj = json.loads(line)
        ent = obj.get("entity", {})
        if "user" in ent:
            emails = set(ent["user"].get("email_addresses", []))
            uid_val = ent["user"].get("userid", "")
            if emails & cohort_emails or uid_val in cohort_uids:
                udm_out.append(line)
        elif "asset" in ent:
            h = ent["asset"].get("hostname", "")
            if h in cohort_hosts:
                udm_out.append(line)
    with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(udm_out) + "\n")

    # 6. Rules
    for rname, rbody in build_rules().items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    # 7. cycle_manifest.json
    manifest = {
        "use_case": "LINUX",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-fintech",
        "soar_environment": "Cymbal Fintech",
        "siem_namespace": "cymbal-fintech",
        "primary_domain": PRIMARY_DOMAIN,
        "gcp_project_id": PROJ_ID,
        "compromised_sre": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "workstation": victim_ws["hostname"],
            "fqdn": victim_fqdn,
            "ip": victim_ip,
            "mac": victim_mac,
        },
        "salted_payload": salted_payload,
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main() -> None:
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(os.path.join(RAW_DIR, "EVENTS/INFOBLOX_DHCP.log"), "r", encoding="utf-8") as f:
        raw_dhcp = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/AUDITD.log"), "r", encoding="utf-8") as f:
        raw_auditd = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/NIX_SYSTEM.log"), "r", encoding="utf-8") as f:
        raw_nix = [l.strip() for l in f if l.strip()]
    with open(SNAP_PATH, "r", encoding="utf-8") as f:
        udm_snap_lines = [l.strip() for l in f if l.strip()]

    for idx, cyc in enumerate(["cycle_01", "cycle_02"], start=1):
        m = compile_cycle(cyc, idx, reg, raw_dhcp, raw_auditd, raw_nix, udm_snap_lines)
        print(
            f"[+] Compiled LINUX/{cyc} (salt={m['salt']}, "
            f"sre={m['compromised_sre']['email']} on {m['compromised_sre']['workstation']} / {m['compromised_sre']['fqdn']}, "
            f"ip={m['compromised_sre']['ip']}, mac={m['compromised_sre']['mac']}, payload={m['salted_payload']})"
        )


if __name__ == "__main__":
    main()
