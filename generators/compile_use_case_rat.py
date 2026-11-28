#!/usr/bin/env python3
"""Compiler for Use Case 18: RAT (LogStory/usecases/RAT).

Remaps legacy serhatg.local / lunarstiiiness.com / certain-router-352114 /
wordpress-project Remote Access Trojan (Ammyy Admin AA_v3.exe and LogMeIn
Rescue) and Tier-0 ADFS/Entra Connect + Rubeus compromise logs into Cymbal
Group HQ (cymbal-hq, corp.cymbalgroup.com, GCP project cymbal-hq-corp) across
cycle_01 and cycle_02.
"""

import hashlib
import json
import os
import re

BASE_DIR = "."
RAW_DIR = os.path.join(BASE_DIR, "scratch/content/LogStory/usecases/RAT")
PROTO_DIR = os.path.join(BASE_DIR, "scratch/prototype")
REG_PATH = os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json")
DIST_UC_DIR = os.path.join(PROTO_DIR, "dist/use_cases/RAT")
SNAP_PATH = os.path.join(PROTO_DIR, "dist/entity_context/udm_entity_snapshot.jsonl")

ORG_ID = "65929162616"
PROJ_ID = "cymbal-hq-corp"
PROJ_NUM = "740192837465"
CUSTOMER_ID = "C08cymbalhq"
AD_DOMAIN = "corp.cymbalgroup.com"
NETBIOS = "CYMBAL"


def det_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def build_rules() -> dict[str, str]:
    r1 = """rule demoverse_rat_unsanctioned_rmm_and_ldifde_discovery {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Detects unsanctioned Ammyy Admin (AA_v3) or LogMeIn Rescue technician console installation and execution outside the sanctioned BeyondTrust jump host CYM-IT-JUMP01, paired with ldifde.exe Active Directory computer enumeration in Cymbal Group HQ."
    severity = "HIGH"
    priority = "HIGH"
    mitre_attack_tactic = "Command and Control, Discovery"
    mitre_attack_technique = "T1219, T1018"
    use_case = "RAT"
    soar_environment = "Cymbal Group HQ"

  events:
    $rmm.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    (
      $rmm.metadata.log_type = "WINDOWS_SYSMON" or
      $rmm.metadata.log_type = "WINEVTLOG"
    )
    $rmm.principal.hostname != "CYM-IT-JUMP01"
    $rmm.principal.hostname != "cym-it-jump01.corp.cymbalgroup.com"
    (
      $rmm.target.process.command_line = /AA_v3|LogMeInRescue|LMIRTechConsole/ nocase or
      $rmm.target.process.file.full_path = /AA_v3|LogMeInRescue|LMIRTechConsole/ nocase
    )

    $ad_enum.metadata.base_labels.namespaces = $ns
    $ad_enum.metadata.log_type = "WINDOWS_SYSMON"
    $ad_enum.target.process.command_line = /ldifde.*objectClass=computer/ nocase

  match:
    $ns over 2h

  outcome:
    $risk_score = max(85)
    $unsanctioned_hosts = array_distinct($rmm.principal.hostname)
    $rmm_commands = array_distinct($rmm.target.process.command_line)
    $discovery_commands = array_distinct($ad_enum.target.process.command_line)

  condition:
    $rmm and $ad_enum
}
"""

    r2 = """rule demoverse_rat_tier0_dc_lateral_pivot_and_rmm_service {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Correlates GCP VPC firewall RPC/RDP lateral movement into Tier-0 Domain Controller CYM-HQ-DC01 (10.100.20.10) with remote LogMeIn Rescue service (LMI_Rescue_srv.exe) installation and named pipe creation in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "HIGH"
    mitre_attack_tactic = "Lateral Movement, Persistence, Command and Control"
    mitre_attack_technique = "T1021.001, T1543.003, T1219"
    use_case = "RAT"
    soar_environment = "Cymbal Group HQ"

  events:
    $fw_pivot.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $fw_pivot.metadata.log_type = "GCP_FIREWALL"
    $fw_pivot.target.ip = "10.100.20.10"
    (
      $fw_pivot.target.port = 3389 or
      $fw_pivot.target.port = 135
    )

    $dc_rmm.metadata.base_labels.namespaces = $ns
    (
      $dc_rmm.metadata.log_type = "WINDOWS_SYSMON" or
      $dc_rmm.metadata.log_type = "WINEVTLOG"
    )
    $dc_rmm.principal.hostname = /cym-hq-dc01/ nocase
    (
      $dc_rmm.target.process.file.full_path = /LMI_Rescue/ nocase or
      $dc_rmm.principal.process.file.full_path = /LMI_Rescue/ nocase
    )

  match:
    $ns over 2h

  outcome:
    $risk_score = max(95)
    $source_ips = array_distinct($fw_pivot.principal.ip)
    $target_dc = array_distinct($dc_rmm.principal.hostname)
    $rmm_processes = array_distinct($dc_rmm.target.process.file.full_path)

  condition:
    $fw_pivot and $dc_rmm
}
"""

    r3 = """rule demoverse_rat_tier0_entra_connect_and_defender_rubeus_alert {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Correlates AzureADConnect.exe execution on Tier-0 Domain Controller CYM-HQ-DC01 with Microsoft Defender Antivirus EventID 1116/1117 detections of VirTool:MSIL/Kekeo!atmn (Rubeus) spawned by LMI_Rescue_srv.exe in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Credential Access, Defense Evasion"
    mitre_attack_technique = "T1558.003, T1003"
    use_case = "RAT"
    soar_environment = "Cymbal Group HQ"

  events:
    $entra_connect.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $entra_connect.metadata.log_type = "WINDOWS_SYSMON"
    $entra_connect.principal.hostname = /cym-hq-dc01/ nocase
    (
      $entra_connect.target.process.file.full_path = /AzureADConnect\\.exe/ nocase or
      $entra_connect.principal.process.file.full_path = /AzureADConnect\\.exe/ nocase
    )

    $defender.metadata.base_labels.namespaces = $ns
    $defender.metadata.log_type = "WINDOWS_DEFENDER_AV"
    $defender.principal.hostname = /cym-hq-dc01/ nocase
    (
      $defender.metadata.product_event_type = "1116" or
      $defender.metadata.product_event_type = "1117" or
      $defender.metadata.product_event_type = "MALWAREPROTECTION_STATE_MALWARE_DETECTED" or
      $defender.metadata.product_event_type = "MALWAREPROTECTION_STATE_MALWARE_ACTION_TAKEN"
    )

  match:
    $ns over 2h

  outcome:
    $risk_score = max(95)
    $affected_dc = array_distinct($defender.principal.hostname)
    $threat_names = array_distinct($defender.security_result.threat_name)
    $target_files = array_distinct($defender.target.process.file.full_path)

  condition:
    $entra_connect and $defender
}
"""

    r4 = """rule demoverse_rat_22s_broker_to_rmm_automated_handoff {
  meta:
    author = "Google Cloud Security Demos (Cymbal Group HQ)"
    description = "Detects a sub-minute (22-second) automated initial-access-broker-to-operator handoff where Ammyy Admin (AA_v3) service execution is followed within 60 seconds by LogMeIn Rescue technician console deployment in Cymbal Group HQ."
    severity = "CRITICAL"
    priority = "CRITICAL"
    mitre_attack_tactic = "Command and Control, Initial Access, Lateral Movement"
    mitre_attack_technique = "T1219, T1072"
    use_case = "RAT"
    soar_environment = "Cymbal Group HQ"

  events:
    $broker_ammyy.metadata.base_labels.namespaces = $ns
    $ns = "cymbal-hq"
    $broker_ammyy.metadata.log_type = "WINDOWS_SYSMON"
    $broker_ammyy.metadata.event_type = "PROCESS_LAUNCH"
    $broker_ammyy.target.process.command_line = /AA_v3.*-service/ nocase

    $operator_rmm.metadata.base_labels.namespaces = $ns
    $operator_rmm.metadata.log_type = "WINDOWS_SYSMON"
    $operator_rmm.metadata.event_type = "PROCESS_LAUNCH"
    (
      $operator_rmm.target.process.command_line = /LogMeInRescueTechnicianConsoleApp|LMIRTechConsole/ nocase or
      $operator_rmm.target.process.file.full_path = /LogMeInRescueTechnicianConsoleApp|LMIRTechConsole/ nocase
    )
    $broker_ammyy.metadata.event_timestamp.seconds <= $operator_rmm.metadata.event_timestamp.seconds

  match:
    $ns over 5m

  outcome:
    $risk_score = max(98)
    $broker_hosts = array_distinct($broker_ammyy.principal.hostname)
    $operator_hosts = array_distinct($operator_rmm.principal.hostname)
    $broker_commands = array_distinct($broker_ammyy.target.process.command_line)
    $operator_commands = array_distinct($operator_rmm.target.process.command_line)

  condition:
    $broker_ammyy and $operator_rmm
}
"""

    return {
        "demoverse_rat_unsanctioned_rmm_and_ldifde_discovery.yaral": r1,
        "demoverse_rat_tier0_dc_lateral_pivot_and_rmm_service.yaral": r2,
        "demoverse_rat_tier0_entra_connect_and_defender_rubeus_alert.yaral": r3,
        "demoverse_rat_22s_broker_to_rmm_automated_handoff.yaral": r4,
    }


def compile_cycle(
    cycle_name: str,
    cycle_idx: int,
    reg: dict,
    raw_fw: list[str],
    raw_def: list[str],
    raw_sysmon: list[str],
    raw_wevt: list[str],
    udm_snap_lines: list[str],
) -> dict:
    salt = hashlib.sha256(f"RAT:{cycle_name}".encode("utf-8")).hexdigest()[:6].upper()
    syslog_month_day = "Nov  8" if cycle_idx == 1 else "Nov 14"
    iso_date = "2026-11-08" if cycle_idx == 1 else "2026-11-14"
    epoch_offset = 106876800 if cycle_idx == 1 else 107395200  # Shift Jun 20 2023 -> Nov 2026

    cohort_uids = ["dani.h", "hao.j", "ira.k", "izumi.l"]
    users_by_uid = {uid: reg["users"][uid] for uid in cohort_uids}
    ws_by_uid = {uid: reg["workstations"][reg["users"][uid]["primary_workstation"]] for uid in cohort_uids}

    if cycle_idx == 1:
        ammyy_u = users_by_uid["hao.j"]
        ammyy_ws = ws_by_uid["hao.j"]
        rmm_u = users_by_uid["ira.k"]
        rmm_ws = ws_by_uid["ira.k"]
        dos_short = "IRA~1.K"
    else:
        ammyy_u = users_by_uid["ira.k"]
        ammyy_ws = ws_by_uid["ira.k"]
        rmm_u = users_by_uid["izumi.l"]
        rmm_ws = ws_by_uid["izumi.l"]
        dos_short = "IZUMI~1.L"

    dc_asset = reg["infrastructure_assets"]["CYM-HQ-DC01"]
    jump_asset = reg["infrastructure_assets"]["CYM-IT-JUMP01"]

    rmm_sid = rmm_u["ad_sid"]
    dom_sid = "-".join(rmm_sid.split("-")[:-1])

    aa_exe = f"{salt}\\\\AA_v3.exe"
    lmi_msi = f"LogMeInRescueTechnicianConsoleApp_{salt}.msi"
    rubeus_exe = f"{salt}\\\\Rubeus.exe"

    def transform_syslog_json_line(line: str) -> str:
        m = re.match(r"^(<\d+>)[A-Z][a-z]{2}\s+\d+\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+:\s*)(\{.*\})$", line)
        if not m:
            return line
        pri, tod, hname, tag, jbody = m.groups()
        # Map syslog header host
        if hname == "serhatg.local":
            new_hname = ammyy_ws["fqdn"]
        elif hname == "win-server.lunarstiiiness.com":
            new_hname = rmm_ws["fqdn"]
        elif hname == "win-adfs.lunarstiiiness.com":
            new_hname = dc_asset["fqdn"]
        else:
            new_hname = hname

        # String replacements in JSON body
        j = jbody
        j = j.replace("serhatg.local", ammyy_ws["fqdn"])
        j = j.replace("win-server.lunarstiiiness.com", rmm_ws["fqdn"])
        j = j.replace("win-adfs.lunarstiiiness.com", dc_asset["fqdn"])
        j = j.replace("WIN-SERVER$", f"{rmm_ws['hostname']}$")
        j = j.replace("WIN-ADFS$", f"{dc_asset['hostname']}$")
        j = j.replace("lunarstiiiness.com", AD_DOMAIN)
        j = j.replace("LUNARSTIIINESS.COM", AD_DOMAIN.upper())
        j = j.replace("LUNARSTIIINESS", NETBIOS)
        j = j.replace("tim.smith_admin", rmm_u["uid"])
        j = j.replace("TIM~1.SMI", dos_short)
        j = j.replace("serhatg", ammyy_u["uid"])
        j = j.replace("S-1-5-21-3263964631-4121654051-1417071188-1116", rmm_sid)
        j = j.replace("S-1-5-21-3263964631-4121654051-1417071188", dom_sid)
        j = j.replace("10.128.0.22", rmm_ws["ip"])
        j = j.replace("10.128.0.21", dc_asset["ip"])
        j = j.replace("AA_v3.exe", aa_exe)
        j = j.replace("LogMeInRescueTechnicianConsoleApp.msi", lmi_msi)
        j = j.replace("Rubeus-1.5.0.exe", rubeus_exe)
        j = re.sub(r"2023-06-20", iso_date, j)

        obj = json.loads(j)
        for tk in ("EventTime", "EventReceivedTime"):
            if isinstance(obj.get(tk), int):
                obj[tk] = obj[tk] + epoch_offset
        return f"{pri}{syslog_month_day} {tod} {new_hname} {tag}{json.dumps(obj, separators=(',', ':'))}"

    out_dir = os.path.join(DIST_UC_DIR, cycle_name)
    ev_dir = os.path.join(out_dir, "EVENTS")
    ent_dir = os.path.join(out_dir, "ENTITIES")
    rules_dir = os.path.join(out_dir, "rules")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(ent_dir, exist_ok=True)
    os.makedirs(rules_dir, exist_ok=True)

    # 1. EVENTS/GCP_FIREWALL.log
    fw_out = []
    for idx, line in enumerate(raw_fw, 1):
        s = line
        s = s.replace("wordpress-project", PROJ_ID)
        s = s.replace("certain-router-352114", PROJ_ID)
        s = s.replace("prod-instance-1", ammyy_ws["hostname"].lower())
        s = s.replace("win-server", rmm_ws["hostname"].lower())
        s = s.replace("win-adfs", dc_asset["hostname"].lower())
        s = s.replace("10.130.10.7", ammyy_ws["ip"])
        s = s.replace("10.128.0.21", rmm_ws["ip"])
        s = s.replace("10.128.0.22", dc_asset["ip"])
        s = s.replace("10.128.0.0/20", "10.100.0.0/16")
        s = re.sub(r"2023-\d{2}-\d{2}", iso_date, s)
        obj = json.loads(s)
        fw_out.append(json.dumps(obj, separators=(",", ":")))
    with open(os.path.join(ev_dir, "GCP_FIREWALL.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(fw_out) + "\n")

    # 2. EVENTS/WINDOWS_DEFENDER_AV.log
    def_out = [transform_syslog_json_line(l) for l in raw_def]
    with open(os.path.join(ev_dir, "WINDOWS_DEFENDER_AV.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(def_out) + "\n")

    # 3. EVENTS/WINDOWS_SYSMON.log
    extra_raw_sysmon = [
        '<14>Jun 20 19:11:44 serhatg.local Microsoft-Windows-Sysmon[3228]: {"EventTime":1687288304,"Hostname":"serhatg.local","Keywords":-9223372036854775808,"EventType":"INFO","SeverityValue":2,"Severity":"INFO","EventID":1,"SourceName":"Microsoft-Windows-Sysmon","ProviderGuid":"{5770385F-C22A-43E0-BF4C-06F5698FFBD9}","Version":5,"Task":1,"OpcodeValue":0,"RecordNumber":266997,"ProcessID":3228,"ThreadID":4252,"Channel":"Microsoft-Windows-Sysmon/Operational","Domain":"NT AUTHORITY","AccountName":"SYSTEM","UserID":"S-1-5-18","AccountType":"User","Message":"Process Create:\\r\\nRuleName: -\\r\\nUtcTime: 2023-06-20 19:11:44.112\\r\\nProcessGuid: {f31bccf6-71bb-6491-bc0d-000000001800}\\r\\nProcessId: 8692\\r\\nImage: C:\\\\Windows\\\\System32\\\\cmd.exe\\r\\nCommandLine: cmd.exe /c whoami /all & netstat -ano\\r\\nCurrentDirectory: C:\\\\Windows\\\\system32\\\\\\r\\nUser: NT AUTHORITY\\\\SYSTEM\\r\\nLogonGuid: {f31bccf6-3a7a-6489-e703-000000000000}\\r\\nLogonId: 0x3E7\\r\\nTerminalSessionId: 0\\r\\nIntegrityLevel: System\\r\\nParentProcessGuid: {f31bccf6-71b8-6491-bb0d-000000001800}\\r\\nParentProcessId: 8660\\r\\nParentImage: C:\\\\Users\\\\serhatg\\\\Downloads\\\\AA_v3.exe\\r\\nParentCommandLine: \\"C:\\\\Users\\\\serhatg\\\\Downloads\\\\AA_v3.exe\\" -service -lunch\\r\\nParentUser: NT AUTHORITY\\\\SYSTEM","Category":"Process Create (rule: ProcessCreate)","Opcode":"Info","RuleName":"-","UtcTime":"2023-06-20 19:11:44.112","ProcessGuid":"{f31bccf6-71bb-6491-bc0d-000000001800}","Image":"C:\\\\Windows\\\\System32\\\\cmd.exe","CommandLine":"cmd.exe /c whoami /all & netstat -ano","CurrentDirectory":"C:\\\\Windows\\\\system32\\\\","User":"NT AUTHORITY\\\\SYSTEM","LogonGuid":"{f31bccf6-3a7a-6489-e703-000000000000}","LogonId":"0x3e7","TerminalSessionId":"0","IntegrityLevel":"System","ParentProcessGuid":"{f31bccf6-71b8-6491-bb0d-000000001800}","ParentProcessId":"8660","ParentImage":"C:\\\\Users\\\\serhatg\\\\Downloads\\\\AA_v3.exe","ParentCommandLine":"\\"C:\\\\Users\\\\serhatg\\\\Downloads\\\\AA_v3.exe\\" -service -lunch","ParentUser":"NT AUTHORITY\\\\SYSTEM","EventReceivedTime":1687288304,"SourceModuleName":"in_sysmon","SourceModuleType":"im_msvistalog"}',
        '<14>Jun 20 19:29:04 win-adfs.lunarstiiiness.com Microsoft-Windows-Sysmon[2556]: {"EventTime":1687289344,"Hostname":"win-adfs.lunarstiiiness.com","Keywords":-9223372036854775808,"EventType":"INFO","SeverityValue":2,"Severity":"INFO","EventID":1,"SourceName":"Microsoft-Windows-Sysmon","ProviderGuid":"{5770385F-C22A-43E0-BF4C-06F5698FFBD9}","Version":5,"Task":1,"OpcodeValue":0,"RecordNumber":5946425,"ProcessID":2556,"ThreadID":3972,"Channel":"Microsoft-Windows-Sysmon/Operational","Domain":"NT AUTHORITY","AccountName":"SYSTEM","UserID":"S-1-5-18","AccountType":"User","Message":"Process Create:\\r\\nRuleName: -\\r\\nUtcTime: 2023-06-20 19:29:04.118\\r\\nProcessGuid: {927d35bf-fdd0-6491-ca34-000000002900}\\r\\nProcessId: 12280\\r\\nImage: C:\\\\Scripts\\\\Rubeus-1.5.0.exe\\r\\nCommandLine: C:\\\\Scripts\\\\Rubeus-1.5.0.exe tgtdeleg /nowrap\\r\\nCurrentDirectory: C:\\\\Scripts\\\\\\r\\nUser: NT AUTHORITY\\\\SYSTEM\\r\\nLogonGuid: {927d35bf-3a7a-6489-e703-000000000000}\\r\\nLogonId: 0x3E7\\r\\nTerminalSessionId: 0\\r\\nIntegrityLevel: System\\r\\nParentProcessGuid: {927d35bf-fdcf-6491-c934-000000002900}\\r\\nParentProcessId: 12236\\r\\nParentImage: C:\\\\Program Files (x86)\\\\LogMeIn Rescue Applet\\\\LMIR111CF001.tmp\\\\LMI_Rescue_srv.exe\\r\\nParentCommandLine: \\"C:\\\\Program Files (x86)\\\\LogMeIn Rescue Applet\\\\LMIR111CF001.tmp\\\\LMI_Rescue_srv.exe\\"\\r\\nParentUser: NT AUTHORITY\\\\SYSTEM","Category":"Process Create (rule: ProcessCreate)","Opcode":"Info","RuleName":"-","UtcTime":"2023-06-20 19:29:04.118","ProcessGuid":"{927d35bf-fdd0-6491-ca34-000000002900}","Image":"C:\\\\Scripts\\\\Rubeus-1.5.0.exe","CommandLine":"C:\\\\Scripts\\\\Rubeus-1.5.0.exe tgtdeleg /nowrap","CurrentDirectory":"C:\\\\Scripts\\\\","User":"NT AUTHORITY\\\\SYSTEM","LogonGuid":"{927d35bf-3a7a-6489-e703-000000000000}","LogonId":"0x3e7","TerminalSessionId":"0","IntegrityLevel":"System","ParentProcessGuid":"{927d35bf-fdcf-6491-c934-000000002900}","ParentProcessId":"12236","ParentImage":"C:\\\\Program Files (x86)\\\\LogMeIn Rescue Applet\\\\LMIR111CF001.tmp\\\\LMI_Rescue_srv.exe","ParentCommandLine":"\\"C:\\\\Program Files (x86)\\\\LogMeIn Rescue Applet\\\\LMIR111CF001.tmp\\\\LMI_Rescue_srv.exe\\"","ParentUser":"NT AUTHORITY\\\\SYSTEM","EventReceivedTime":1687289344,"SourceModuleName":"in_sysmon","SourceModuleType":"im_msvistalog"}',
    ]
    sys_out = [transform_syslog_json_line(l) for l in (raw_sysmon + extra_raw_sysmon)]
    with open(os.path.join(ev_dir, "WINDOWS_SYSMON.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(sys_out) + "\n")

    # 4. EVENTS/WINEVTLOG.log
    wevt_out = [transform_syslog_json_line(l) for l in raw_wevt]
    with open(os.path.join(ev_dir, "WINEVTLOG.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(wevt_out) + "\n")

    # 5. ENTITIES/WORKSPACE_USERS.log and ENTITIES/WINDOWS_AD.log
    ws_lines = []
    ad_lines = []
    cohort_emails = set()
    cohort_hosts = {dc_asset["hostname"], jump_asset["hostname"]}
    for uid in cohort_uids:
        u = users_by_uid[uid]
        w = ws_by_uid[uid]
        cohort_emails.add(u["email"])
        cohort_hosts.add(w["hostname"])
        mgr_email = (
            reg["users"][u["manager"]]["email"]
            if u.get("manager") in reg["users"]
            else "cruz.f@cymbalgroup.com"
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
                    "isAdmin": True,
                    "isDelegatedAdmin": True,
                    "creationTime": "2024-01-15T09:00:00.000Z",
                    "lastLoginTime": f"{iso_date}T18:30:00.000Z",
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
                    "Manager": "CN=Cruz F.,OU=IT & Identity,DC=corp,DC=cymbalgroup,DC=com",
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

    # Also add CYM-HQ-DC01 and CYM-IT-JUMP01 to WINDOWS_AD.log
    for idx_srv, srv in enumerate((dc_asset, jump_asset), start=1):
        ad_lines.append(
            json.dumps(
                {
                    "ObjectClass": "computer",
                    "ObjectGUID": det_uuid(f"ad_srv_guid:{srv['hostname']}"),
                    "DNSHostName": srv["fqdn"],
                    "Name": srv["hostname"],
                    "CN": srv["hostname"],
                    "cn": srv["hostname"],
                    "SamAccountName": f"{srv['hostname']}$",
                    "UserPrincipalName": None,
                    "Enabled": True,
                    "IPv4Address": srv["ip"],
                    "OperatingSystem": srv["os"],
                    "OperatingSystemVersion": "10.0 (20348)",
                    "objectCategory": "CN=Computer,CN=Schema,CN=Configuration,DC=corp,DC=cymbalgroup,DC=com",
                    "DistinguishedName": f"CN={srv['hostname']},OU=Domain Controllers,DC=corp,DC=cymbalgroup,DC=com",
                    "SID": {
                        "BinaryLength": 28,
                        "AccountDomainSid": {
                            "BinaryLength": 24,
                            "AccountDomainSid": dom_sid,
                            "Value": dom_sid,
                        },
                        "Value": f"{dom_sid}-{1000 + idx_srv}",
                    },
                },
                separators=(",", ":"),
            )
        )

    with open(os.path.join(ent_dir, "WORKSPACE_USERS.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ws_lines) + "\n")
    with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(ad_lines) + "\n")

    # 6. ENTITIES/GCP_COMPUTE_CONTEXT.log (for CYM-HQ-DC01 and CYM-IT-JUMP01 + admin workstations)
    gce_lines = []
    for srv_idx, srv in enumerate((dc_asset, jump_asset), start=1):
        inst_id = f"7401928374650{srv_idx}"
        gce_lines.append(
            json.dumps(
                {
                    "name": f"//compute.googleapis.com/projects/{PROJ_ID}/zones/us-central1-a/instances/{srv['hostname'].lower()}",
                    "asset_type": "compute.googleapis.com/Instance",
                    "ancestors": [f"projects/{PROJ_NUM}", f"organizations/{ORG_ID}"],
                    "resource": {
                        "version": "v1",
                        "discovery_document_uri": "https://www.googleapis.com/discovery/v1/apis/compute/v1/rest",
                        "discovery_name": "Instance",
                        "parent": f"//cloudresourcemanager.googleapis.com/projects/{PROJ_NUM}",
                        "data": {
                            "id": inst_id,
                            "name": srv["hostname"].lower(),
                            "machineType": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/zones/us-central1-a/machineTypes/n2-standard-8",
                            "status": "RUNNING",
                            "zone": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/zones/us-central1-a",
                            "creationTimestamp": "2025-01-15T08:00:00.000-08:00",
                            "networkInterfaces": [
                                {
                                    "network": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/global/networks/cymbal-hq-vpc",
                                    "subnetwork": f"https://www.googleapis.com/compute/v1/projects/{PROJ_ID}/regions/us-central1/subnetworks/cymbal-hq-tier0",
                                    "networkIP": srv["ip"],
                                    "name": "nic0",
                                }
                            ],
                        },
                    },
                },
                separators=(",", ":"),
            )
        )
    with open(os.path.join(ent_dir, "GCP_COMPUTE_CONTEXT.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(gce_lines) + "\n")

    # 7. ENTITIES/UDM_ENTITY_CONTEXT.jsonl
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

    # 8. Rules
    for rname, rbody in build_rules().items():
        with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
            f.write(rbody)

    # 9. cycle_manifest.json
    manifest = {
        "use_case": "RAT",
        "cycle": cycle_name,
        "salt": salt,
        "business_unit": "cymbal-hq",
        "soar_environment": "Cymbal Group HQ",
        "siem_namespace": "cymbal-hq",
        "ad_domain": AD_DOMAIN,
        "netbios_domain": NETBIOS,
        "gcp_project_id": PROJ_ID,
        "ammyy_delivery_actor": {
            "uid": ammyy_u["uid"],
            "email": ammyy_u["email"],
            "workstation": ammyy_ws["hostname"],
            "fqdn": ammyy_ws["fqdn"],
            "ip": ammyy_ws["ip"],
        },
        "rmm_operator_actor": {
            "uid": rmm_u["uid"],
            "email": rmm_u["email"],
            "ad_sid": rmm_sid,
            "workstation": rmm_ws["hostname"],
            "fqdn": rmm_ws["fqdn"],
            "ip": rmm_ws["ip"],
        },
        "target_tier0_dc": {
            "hostname": dc_asset["hostname"],
            "fqdn": dc_asset["fqdn"],
            "ip": dc_asset["ip"],
        },
        "sanctioned_jump_host": {
            "hostname": jump_asset["hostname"],
            "fqdn": jump_asset["fqdn"],
            "ip": jump_asset["ip"],
        },
        "salted_binaries": [aa_exe, lmi_msi, rubeus_exe],
    }
    with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def main() -> None:
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    with open(os.path.join(RAW_DIR, "EVENTS/GCP_FIREWALL.log"), "r", encoding="utf-8") as f:
        raw_fw = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/WINDOWS_DEFENDER_AV.log"), "r", encoding="utf-8") as f:
        raw_def = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/WINDOWS_SYSMON.log"), "r", encoding="utf-8") as f:
        raw_sysmon = [l.strip() for l in f if l.strip()]
    with open(os.path.join(RAW_DIR, "EVENTS/WINEVTLOG.log"), "r", encoding="utf-8") as f:
        raw_wevt = [l.strip() for l in f if l.strip()]
    with open(SNAP_PATH, "r", encoding="utf-8") as f:
        udm_snap_lines = [l.strip() for l in f if l.strip()]

    for idx, cyc in enumerate(["cycle_01", "cycle_02"], start=1):
        m = compile_cycle(cyc, idx, reg, raw_fw, raw_def, raw_sysmon, raw_wevt, udm_snap_lines)
        print(
            f"[+] Compiled RAT/{cyc} (salt={m['salt']}, "
            f"ammyy={m['ammyy_delivery_actor']['email']} on {m['ammyy_delivery_actor']['workstation']}, "
            f"rmm={m['rmm_operator_actor']['email']} on {m['rmm_operator_actor']['workstation']}, "
            f"dc={m['target_tier0_dc']['hostname']})"
        )


if __name__ == "__main__":
    main()
