#!/usr/bin/env python3
"""Compile Use Case 19: MANDIANT_FRONTLINE across cycle_01 and cycle_02."""

import hashlib
import json
import os
import re
import uuid

BASE_DIR = "."
RAW_DIR = os.path.join(BASE_DIR, "scratch/content/LogStory/usecases/MANDIANT_FRONTLINE")
PROTO_DIR = os.path.join(BASE_DIR, "scratch/prototype")
REG_PATH = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
SNAP_PATH = os.path.join(PROTO_DIR, "dist/entity_context/udm_entity_snapshot.jsonl")
DIST_UC_DIR = os.path.join(PROTO_DIR, "dist/use_cases/MANDIANT_FRONTLINE")

AD_DOMAIN = "corp.cymbalgroup.com"
NETBIOS = "CYMBAL"
CUSTOMER_ID = "C08cymbalhq"
ORG_ID = "65929162616"
PROJ_ID = "cymbal-hq-corp"

NS_UUID = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def det_uuid(seed: str) -> str:
    return str(uuid.uuid5(NS_UUID, f"cymbal-mandiant-frontline:{seed}"))


def build_rules() -> dict[str, str]:
    r1 = r"""rule demoverse_mandiant_frontline_netsupport_rat_and_persistence {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Detects Mandiant Frontline spear-phishing archive lure execution, NetSupport Manager RAT (client32.exe) deployment in OfficeStartup, and Scheduled Task, Registry Run key, or Windows Service persistence in Cymbal Group HQ."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Execution, Persistence, Command and Control"
    mitre_attack_technique = "T1219, T1053.005, T1547.001, T1543.003"
    use_case = "MANDIANT_FRONTLINE"
    soar_environment = "Cymbal Group HQ"

  events:
    $rat.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $rat.metadata.log_type = "WINDOWS_SYSMON"
    $rat.principal.hostname = $host
    (
      $rat.target.process.file.full_path = /OfficeStartup.*client32/ nocase or
      $rat.target.file.full_path = /OfficeStartup.*client32/ nocase or
      $rat.target.process.command_line = /OfficeStartup.*client32/ nocase
    )

    $persist.metadata.base_labels.namespaces = $ns
    $persist.metadata.log_type = "WINDOWS_SYSMON"
    $persist.principal.hostname = $host
    (
      $persist.target.process.command_line = /schtasks.*\/CREATE/ nocase or
      $persist.target.registry.registry_key = /CurrentVersion\\Run/ nocase or
      $persist.target.process.command_line = /sc\.exe\s+create\s+DERPService/ nocase
    )

  match:
    $host over 1h

  outcome:
    $risk_score = max(90)
    $affected_hosts = array_distinct($host)
    $rat_paths = array_distinct($rat.target.process.file.full_path)
    $persistence_commands = array_distinct($persist.target.process.command_line)

  condition:
    $rat and $persist
}
"""

    r2 = r"""rule demoverse_mandiant_frontline_lolbin_proxy_execution {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Detects Mandiant Frontline signed binary proxy execution (LOLBins) chaining mshta.exe inline script execution, cmstp.exe INF bypass, MSBuildShell.csproj, msiexec remote HTTP installation, and renamed certutil (evil.exe) on a Cymbal Group HQ workstation."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Defense Evasion, Execution"
    mitre_attack_technique = "T1218.005, T1218.003, T1127.001, T1218.007, T1036.003"
    use_case = "MANDIANT_FRONTLINE"
    soar_environment = "Cymbal Group HQ"

  events:
    $mshta.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $mshta.metadata.log_type = "WINDOWS_SYSMON"
    $mshta.principal.hostname = $host
    $mshta.target.process.command_line = /mshta.*(vbscript:|javascript:)/ nocase

    $lolbin.metadata.base_labels.namespaces = $ns
    $lolbin.metadata.log_type = "WINDOWS_SYSMON"
    $lolbin.principal.hostname = $host
    (
      $lolbin.target.process.command_line = /cmstp\.exe.*\/s/ nocase or
      $lolbin.target.process.command_line = /MSBuildShell\.csproj/ nocase or
      $lolbin.target.process.command_line = /msiexec.*\/fV.*http/ nocase or
      $lolbin.target.process.command_line = /\*ertut\*\.exe.*evil/ nocase
    )

  match:
    $host over 1h

  outcome:
    $risk_score = max(90)
    $affected_hosts = array_distinct($host)
    $mshta_commands = array_distinct($mshta.target.process.command_line)
    $lolbin_commands = array_distinct($lolbin.target.process.command_line)

  condition:
    $mshta and #lolbin >= 2
}
"""

    r3 = r"""rule demoverse_mandiant_frontline_credential_access_and_lsa_downgrade {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Correlates PuTTY SSH session key registry enumeration and ntds.cleartext credential staging with LSA DisableRestrictedAdmin registry modification (Pass-the-Hash over RDP enablement) in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Credential Access, Defense Evasion, Lateral Movement"
    mitre_attack_technique = "T1552.002, T1003.003, T1112, T1550.002"
    use_case = "MANDIANT_FRONTLINE"
    soar_environment = "Cymbal Group HQ"

  events:
    $cred_harvest.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $cred_harvest.metadata.log_type = "WINDOWS_SYSMON"
    $cred_harvest.principal.hostname = $host
    (
      $cred_harvest.target.process.command_line = /SimonTatham\\PuTTY\\Sessions/ nocase or
      $cred_harvest.target.file.full_path = /ntds\.cleartext/ nocase or
      $cred_harvest.target.process.command_line = /ntds\.cleartext/ nocase
    )

    $lsa_downgrade.metadata.base_labels.namespaces = $ns
    $lsa_downgrade.metadata.log_type = "WINDOWS_SYSMON"
    $lsa_downgrade.principal.hostname = $host
    $lsa_downgrade.target.process.command_line = /DisableRestrictedAdmin.*\/d\s+0/ nocase

  match:
    $host over 1h

  outcome:
    $risk_score = max(95)
    $affected_hosts = array_distinct($host)
    $credential_commands = array_distinct($cred_harvest.target.process.command_line)
    $lsa_commands = array_distinct($lsa_downgrade.target.process.command_line)

  condition:
    $cred_harvest and $lsa_downgrade
}
"""
    return {
        "demoverse_mandiant_frontline_netsupport_rat_and_persistence.yaral": r1,
        "demoverse_mandiant_frontline_lolbin_proxy_execution.yaral": r2,
        "demoverse_mandiant_frontline_credential_access_and_lsa_downgrade.yaral": r3,
    }


def compile_cycle(
    cycle_name: str,
    cycle_idx: int,
    reg: dict,
    raw_sysmon: list[str],
    udm_snap_lines: list[str],
) -> dict:
    salt = hashlib.sha256(f"MANDIANT_FRONTLINE:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    syslog_month_day = "Nov  9" if cycle_idx == 1 else "Nov 15"
    iso_date = "2026-11-09" if cycle_idx == 1 else "2026-11-15"
    epoch_offset = 107222400 if cycle_idx == 1 else 107740800  # Shift Jun 16 2023 -> Nov 2026

    cohort_uids = ["mahan.z", "noam.a", "nur.b", "quinn.c"]
    users_by_uid = {uid: reg["users"][uid] for uid in cohort_uids}
    ws_by_uid = {uid: reg["workstations"][reg["users"][uid]["primary_workstation"]] for uid in cohort_uids}

    victim_uid = "nur.b" if cycle_idx == 1 else "quinn.c"
    victim_u = users_by_uid[victim_uid]
    victim_ws = ws_by_uid[victim_uid]
    victim_sid = victim_u["ad_sid"]

    client32_exe = f"client32_{salt}.exe"
    schtask_name = f"gNiJgDEiQ_{salt}"
    nuwf_dll = f"nuWF_{salt}.dll"
    derp_svc = f"DERPService_{salt}"
    evil_exe = f"evil_{salt}.exe"
    dll9286 = f"9286_{salt}.dll"

    def transform_sysmon_line(line: str) -> str:
        m = re.match(r"^(<\d+>)[A-Z][a-z]{2}\s+\d+\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+:\s*)(\{.*\})$", line)
        if m:
            pri, tod, _, tag, jbody = m.groups()
            is_syslog = True
        else:
            pri = tod = tag = ""
            jbody = line
            is_syslog = False

        j = jbody
        j = j.replace("wins-d19\\lisawalker", f"{NETBIOS}\\{victim_uid}")
        j = j.replace("wins-d19\\\\lisawalker", f"{NETBIOS}\\\\{victim_uid}")
        j = j.replace("wins-d19", victim_ws["fqdn"])
        j = j.replace("C:\\\\Users\\\\lisawalker", f"C:\\\\Users\\\\{victim_uid}")
        j = j.replace("c:\\\\Users\\\\lisawalker", f"c:\\\\Users\\\\{victim_uid}")
        j = j.replace("C:\\\\Users\\\\test", f"C:\\\\Users\\\\{victim_uid}")
        j = j.replace("lisawalker", victim_uid)
        j = j.replace("S-1-5-11-1111111111-1111111111-1111111111-111111", victim_sid)
        j = j.replace("S-1-5-21-1304786106-3280469869-1729135207-1001", victim_sid)
        j = j.replace("client32.exe", client32_exe)
        j = j.replace("gNiJgDEiQ", schtask_name)
        j = j.replace("nuWF.dll", nuwf_dll)
        j = j.replace("DERPService", derp_svc)
        j = j.replace("evil.exe", evil_exe)
        j = j.replace("9286.dll", dll9286)
        j = re.sub(r"2023-06-16", iso_date, j)

        obj = json.loads(j)
        for tk in ("EventTime", "EventReceivedTime"):
            if isinstance(obj.get(tk), int):
                obj[tk] = obj[tk] + epoch_offset
        if is_syslog:
            return f"{pri}{syslog_month_day} {tod} {victim_ws['fqdn']} {tag}{json.dumps(obj, separators=(',', ':'))}"
        return json.dumps(obj, separators=(",", ":"))

    out_dir = os.path.join(DIST_UC_DIR, cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    # 1. EVENTS/WINDOWS_SYSMON.log
    sys_out = [transform_sysmon_line(l) for l in raw_sysmon]
    with open(os.path.join(ev_dir, "WINDOWS_SYSMON.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(sys_out) + "\n")

    # 2. ENTITIES/WORKSPACE_USERS.log and ENTITIES/WINDOWS_AD.log
    ws_lines = []
    ad_lines = []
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
            else "dakota.g@cymbalgroup.com"
        )
        ws_lines.append(
            json.dumps(
                {
                    "kind": "admin#directory#user",
                    "id": f"108{u['ad_sid'].split('-')[-1]}{ORG_ID}",
                    "customerId": CUSTOMER_ID,
                    "primaryEmail": u["email"],
                    "name": {
                        "givenName": u["given_name"],
                        "familyName": u["surname_initial"],
                        "fullName": u["display_name"],
                    },
                    "isAdmin": False,
                    "isDelegatedAdmin": False,
                    "creationTime": "2024-01-15T09:00:00.000Z",
                    "lastLoginTime": f"{iso_date}T09:45:00.000Z",
                    "Suspended": False,
                    "orgUnitPath": f"/Cymbal Group HQ/{u['department']}",
                    "organizations": [
                        {
                            "title": u["title"],
                            "primary": True,
                            "department": u["department"],
                            "description": "Cymbal Group HQ",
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
        u_sid = u["ad_sid"]
        u_dom_sid = "-".join(u_sid.split("-")[:-1])
        comp_rid = 2000 + int(w["hostname"].split("-")[-1])
        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "user",
                    "ObjectGUID": det_uuid(f"ad_user_guid:{u['uid']}"),
                    "SamAccountName": u["ad_samaccountname"],
                    "sAMAccountName": u["ad_samaccountname"],
                    "UserPrincipalName": u["email"],
                    "userPrincipalName": u["email"],
                    "GivenName": u["given_name"],
                    "Surname": u["surname_initial"],
                    "DisplayName": f"{NETBIOS}\\{u['uid']}",
                    "Name": u["display_name"],
                    "EmailAddress": u["email"],
                    "mail": u["email"],
                    "Department": u["department"],
                    "Title": u["title"],
                    "Company": "Cymbal Group HQ",
                    "Office": u["office"],
                    "Enabled": True,
                    "objectCategory": "CN=Person,CN=Schema,CN=Configuration,DC=corp,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={u['display_name']},OU={u['department']},DC=corp,DC=cymbalgroup,DC=com",
                    "Manager": "CN=Dakota G.,OU=Global Sales & M&A,DC=corp,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": u_dom_sid,
                            "Value": u_dom_sid,
                        },
                        "Value": u_sid,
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
                    "OperatingSystemVersion": "11.0.26100",
                    "objectCategory": "CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={w['hostname']},OU=Workstations,DC=corp,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": u_dom_sid,
                            "Value": u_dom_sid,
                        },
                        "Value": f"{u_dom_sid}-{comp_rid}",
                    },
                },
                separators=(",", ":"),
            )
        )

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 3. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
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

    # 4. Rules
    for rname, rbody in build_rules().items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    # 5. cycle_manifest.json
    manifest = {
        "use_case": "MANDIANT_FRONTLINE",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-hq",
        "soar_environment": "Cymbal Group HQ",
        "siem_namespace": "cymbal-hq",
        "ad_domain": AD_DOMAIN,
        "netbios_domain": NETBIOS,
        "gcp_project_id": PROJ_ID,
        "compromised_director": {
            "uid": victim_u["uid"],
            "email": victim_u["email"],
            "ad_sid": victim_sid,
            "workstation": victim_ws["hostname"],
            "fqdn": victim_ws["fqdn"],
            "ip": victim_ws["ip"],
        },
        "salted_artifacts": [
            client32_exe,
            schtask_name,
            nuwf_dll,
            derp_svc,
            evil_exe,
            dll9286,
        ],
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main() -> None:
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(os.path.join(RAW_DIR, "EVENTS/WINDOWS_SYSMON.log"), "r", encoding="utf-8") as f:
        raw_sysmon = [l.strip() for l in f if l.strip()]
    with open(SNAP_PATH, "r", encoding="utf-8") as f:
        udm_snap_lines = [l.strip() for l in f if l.strip()]

    for idx, cyc in enumerate(["cycle_01", "cycle_02"], start=1):
        m = compile_cycle(cyc, idx, reg, raw_sysmon, udm_snap_lines)
        print(
            f"[+] Compiled MANDIANT_FRONTLINE/{cyc} (salt={m['salt']}, "
            f"victim={m['compromised_director']['email']} on {m['compromised_director']['workstation']} / {m['compromised_director']['fqdn']})"
        )


if __name__ == "__main__":
    main()
