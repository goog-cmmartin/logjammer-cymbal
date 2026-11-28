#!/usr/bin/env python3
"""Rebuild RANSOMWARE_RECOVERY_DENIAL with realistic telemetry (431 events/cycle).

Preserves all 3 custom YARA-L rules, all 4 mapped Curated Detections, and ENTITIES/.
Replaces the thin 17-event logs with 150 AUDITD, 160 WINDOWS_SYSMON,
120 GCP_CLOUDAUDIT, and 1 GCP_SECURITYCENTER_THREAT events per cycle.
"""

import hashlib
import json
import os
import random
from datetime import datetime, timedelta, timezone

BASE_DIR = "."
REGISTRY_PATH = os.path.join(BASE_DIR, "cymbal_registry_v1_prototype.json")
DIST_UC_DIR = os.path.join(BASE_DIR, "dist", "use_cases", "RANSOMWARE_RECOVERY_DENIAL")

PROJECT_ID = "cymbal-hq-corp"
PROJECT_NUMBER = "740192837465"
JUMP_FQDN = "cym-it-jump01.corp.cymbalgroup.com"
DC_FQDN = "cym-hq-dc01.corp.cymbalgroup.com"

CYCLES = {
    "cycle_01": {
        "salt": "CFE6A3",
        "base_time": datetime(2026, 11, 12, 11, 0, 0, tzinfo=timezone.utc),
        "admin": {
            "uid": "dani.h",
            "email": "dani.h@cymbalgroup.com",
            "sid": "S-1-5-21-3104829101-1940281102-884120501-1107",
            "ip": "10.100.10.17",
        },
        "finding_id": "6e5d962fbe809c257c039a9601cfcd18",
        "seed": 20261112,
    },
    "cycle_02": {
        "salt": "C2B49A",
        "base_time": datetime(2026, 11, 18, 11, 0, 0, tzinfo=timezone.utc),
        "admin": {
            "uid": "hao.j",
            "email": "hao.j@cymbalgroup.com",
            "sid": "S-1-5-21-3104829101-1940281102-884120501-1108",
            "ip": "10.100.10.18",
        },
        "finding_id": "64a4a05cbdb5444b5426d44230f1ff40",
        "seed": 20261118,
    },
}


def load_hq_users():
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)
    users = []
    for uid, u in reg.get("users", {}).items():
        email = u.get("email", "")
        if email.endswith("@cymbalgroup.com"):
            users.append((uid, email))
    return sorted(users)


def h16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def make_auditd_line(
    dt: datetime,
    serial: int,
    pid: int,
    ppid: int,
    uid: int,
    comm: str,
    exe: str,
    key: str,
    argv: list[str],
    tty: str = "pts0",
) -> str:
    syslog_ts = dt.strftime("%b %d %H:%M:%S")
    epoch = f"{int(dt.timestamp())}.{int(dt.microsecond / 1000):03d}"
    execve_args = " ".join(f'a{i}="{arg}"' for i, arg in enumerate(argv))
    return (
        f"<182>{syslog_ts} {JUMP_FQDN} audispd: node={JUMP_FQDN} "
        f"type=SYSCALL msg=audit({epoch}:{serial}): arch=c000003e syscall=59 "
        f"success=yes exit=0 a0=55a1b2c3d4e0 a1=55a1b2c3d510 a2=55a1b2c3d540 a3=8 items=2 "
        f"ppid={ppid} pid={pid} auid={uid} uid={uid} gid={uid} "
        f"euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} "
        f'tty={tty} ses=1 comm="{comm}" exe="{exe}" subj=unconfined key="{key}" '
        f"type=EXECVE msg=audit({epoch}:{serial}): argc={len(argv)} {execve_args}"
    )


def build_auditd_events(cfg: dict, rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 11:00:00Z
    attack_t0 = base + timedelta(minutes=20)  # 11:20:00Z
    records: list[tuple[datetime, str]] = []
    serial = 91000
    pid = 4200

    # --- 10 attack-chain ESXi / hypervisor AUDITD events on cym-it-jump01 (11:20:00Z - 11:20:42Z) ---
    attack_cmds = [
        (0, "esxcli", "/bin/esxcli", ["esxcli", "system", "version", "get"]),
        (5, "esxcli", "/bin/esxcli", ["esxcli", "system", "hostname", "get"]),
        (11, "esxcli", "/bin/esxcli", ["esxcli", "system", "account", "list"]),
        (15, "esxcli", "/bin/esxcli", ["esxcli", "storage", "filesystem", "list"]),
        (18, "esxcli", "/bin/esxcli", ["esxcli", "vm", "process", "list"]),
        (22, "esxcli", "/bin/esxcli", ["esxcli", "network", "ip", "interface", "list"]),
        (26, "esxcli", "/bin/esxcli", ["esxcli", "network", "firewall", "set", "--enabled", "false"]),
        (31, "esxcli", "/bin/esxcli", ["esxcli", "system", "ssh", "set", "--enabled", "true"]),
        (35, "esxcli", "/bin/esxcli", ["esxcli", "vm", "process", "kill", "--type=force", "--world-id=2098412"]),
        (41, "esxcli", "/bin/esxcli", ["esxcli", "vm", "process", "kill", "--type=force", "--world-id=2098455"]),
    ]
    for offset_s, comm, exe, argv in attack_cmds:
        serial += 1
        pid += rng.randint(1, 5)
        dt = attack_t0 + timedelta(seconds=offset_s, microseconds=215000)
        records.append((dt, make_auditd_line(dt, serial, pid, 4120, 0, comm, exe, "exec", argv, tty="pts0")))

    # --- 140 benign jump-host Linux operational AUDITD events (never esxcli) ---
    benign_cmds = [
        (0, 1, "systemctl", "/usr/bin/systemctl", "sys_ops", ["systemctl", "is-active", "sshd"]),
        (0, 1, "systemctl", "/usr/bin/systemctl", "sys_ops", ["systemctl", "is-active", "chronyd"]),
        (0, 800, "journalctl", "/usr/bin/journalctl", "sys_ops", ["journalctl", "-u", "sshd", "--since", "10 minutes ago", "-n", "15"]),
        (0, 800, "chronyc", "/usr/bin/chronyc", "sys_ops", ["chronyc", "tracking"]),
        (1000, 2100, "ansible-playboo", "/usr/bin/ansible-playbook", "ops_mgmt", ["ansible-playbook", "/opt/cymbal/playbooks/patch_audit.yml", "--check"]),
        (1000, 2100, "ssh", "/usr/bin/ssh", "ops_mgmt", ["ssh", "-o", "BatchMode=yes", "ops@cym-hq-mon01.corp.cymbalgroup.com", "uptime"]),
        (0, 1100, "df", "/usr/bin/df", "metrics", ["df", "-h", "/var/log"]),
        (0, 1100, "uptime", "/usr/bin/uptime", "metrics", ["uptime"]),
        (0, 1100, "free", "/usr/bin/free", "metrics", ["free", "-m"]),
        (0, 800, "logrotate", "/usr/sbin/logrotate", "sys_ops", ["logrotate", "/etc/logrotate.d/rsyslog"]),
    ]
    benign_count = 150 - len(attack_cmds)
    for i in range(benign_count):
        serial += 1
        pid += rng.randint(1, 6)
        offset_s = int((i / benign_count) * 1950) + rng.randint(0, 8)
        dt = base + timedelta(seconds=offset_s, microseconds=rng.randint(10000, 950000))
        uid, ppid, comm, exe, key, argv = benign_cmds[i % len(benign_cmds)]
        records.append((dt, make_auditd_line(dt, serial, pid, ppid, uid, comm, exe, key, argv, tty="(none)")))

    records.sort(key=lambda x: x[0])
    return [line for _, line in records]


def make_sysmon_line(
    dt: datetime,
    rec_num: int,
    pid: int,
    ppid: int,
    image: str,
    orig_fn: str,
    desc: str,
    cmdline: str,
    parent_image: str,
    parent_cmdline: str,
    account: str,
    sid: str,
    guid_seed: str,
) -> str:
    syslog_ts = dt.strftime("%b %d %H:%M:%S")
    utc_str = dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    epoch_s = int(dt.timestamp())
    pg_hex = hashlib.sha256(guid_seed.encode("utf-8")).hexdigest()[:8]
    pguid = f"{{f31bccf6-{pg_hex[:4]}-6491-{pg_hex[4:8]}-000000001800}}"
    ppguid = "{f31bccf6-3a7a-6489-0b00-000000001800}"
    lguid = "{f31bccf6-3a7a-6489-e703-000000000000}"
    sha256 = hashlib.sha256(image.encode("utf-8")).hexdigest().upper()
    user_full = f"CYMBAL\\{account}"
    msg = (
        f"Process Create:\r\nRuleName: -\r\nUtcTime: {utc_str}\r\nProcessGuid: {pguid}\r\n"
        f"ProcessId: {pid}\r\nImage: {image}\r\nFileVersion: 10.0.20348.1\r\n"
        f"Description: {desc}\r\nProduct: Microsoft Windows Operating System\r\n"
        f"Company: Microsoft Corporation\r\nOriginalFileName: {image}\r\n"
        f"CommandLine: {cmdline}\r\nCurrentDirectory: C:\\Windows\\system32\\\r\n"
        f"User: {user_full}\r\nLogonGuid: {lguid}\r\nLogonId: 0x3E7\r\n"
        f"TerminalSessionId: 0\r\nIntegrityLevel: High\r\nHashes: SHA256={sha256}\r\n"
        f"ParentProcessGuid: {ppguid}\r\nParentProcessId: {ppid}\r\n"
        f"ParentImage: {parent_image}\r\nParentCommandLine: {parent_cmdline}\r\nParentUser: {user_full}"
    )
    payload = {
        "EventTime": epoch_s,
        "Hostname": DC_FQDN,
        "Keywords": -9223372036854775808,
        "EventType": "INFO",
        "SeverityValue": 2,
        "Severity": "INFO",
        "EventID": 1,
        "SourceName": "Microsoft-Windows-Sysmon",
        "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
        "Version": 5,
        "Task": 1,
        "OpcodeValue": 0,
        "RecordNumber": rec_num,
        "ProcessID": 3228,
        "ThreadID": 4252,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Domain": "CYMBAL",
        "AccountName": account,
        "UserID": sid,
        "AccountType": "User",
        "Message": msg,
        "Category": "Process Create (rule: ProcessCreate)",
        "Opcode": "Info",
        "RuleName": "-",
        "UtcTime": utc_str,
        "ProcessGuid": pguid,
        "Image": image,
        "FileVersion": "10.0.20348.1",
        "Description": desc,
        "Product": "Microsoft Windows Operating System",
        "Company": "Microsoft Corporation",
        "OriginalFileName": orig_fn,
        "CommandLine": cmdline,
        "CurrentDirectory": "C:\\Windows\\system32\\",
        "User": user_full,
        "LogonGuid": lguid,
        "LogonId": "0x3e7",
        "TerminalSessionId": "0",
        "IntegrityLevel": "High",
        "Hashes": f"SHA256={sha256}",
        "ParentProcessGuid": ppguid,
        "ParentProcessId": ppid,
        "ParentImage": parent_image,
        "ParentCommandLine": parent_cmdline,
        "ParentUser": user_full,
        "EventReceivedTime": epoch_s,
        "SourceModuleName": "in_sysmon",
        "SourceModuleType": "im_msvistalog",
    }
    return f"<14>{syslog_ts} {DC_FQDN} Microsoft-Windows-Sysmon[3228]: " + json.dumps(payload, separators=(",", ":"))


def build_sysmon_events(cfg: dict, hq_users: list[tuple[str, str]], rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 11:00:00Z
    attack_t0 = base + timedelta(minutes=20)  # 11:20:00Z
    adm = cfg["admin"]
    salt = cfg["salt"]
    records: list[tuple[datetime, str]] = []
    rec_num = 390100
    pid = 7200

    # --- 10 attack-chain WINDOWS_SYSMON EventID 1 events on cym-hq-dc01 (11:20:38Z - 11:21:30Z) ---
    attack_specs = [
        (38, "C:\\Windows\\System32\\sc.exe", "sc.exe", "Service Control Manager Configuration Tool",
         "sc.exe query vss"),
        (41, "C:\\Windows\\System32\\net.exe", "net.exe", "Net Command",
         "net.exe stop \"Volume Shadow Copy\""),
        (45, "C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe", "Volume Shadow Copy Service Administrative Command-Line Tool",
         "vssadmin.exe delete shadows /all /quiet"),
        (52, "C:\\Windows\\System32\\wbem\\WMIC.exe", "WMIC.exe", "WMI Commandline Utility",
         "wmic.exe shadowcopy delete /nointeractive"),
        (60, "C:\\Windows\\System32\\wbadmin.exe", "wbadmin.exe", "Backup Command-Line Tool",
         "wbadmin.exe delete catalog -quiet"),
        (68, "C:\\Windows\\System32\\bcdedit.exe", "bcdedit.exe", "Boot Configuration Data Editor",
         "bcdedit.exe /set {default} recoveryenabled No"),
        (74, "C:\\Windows\\System32\\bcdedit.exe", "bcdedit.exe", "Boot Configuration Data Editor",
         "bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures"),
        (82, "C:\\Windows\\System32\\wevtutil.exe", "wevtutil.exe", "Eventing Command Line Utility",
         "wevtutil.exe cl Security"),
        (86, "C:\\Windows\\System32\\wevtutil.exe", "wevtutil.exe", "Eventing Command Line Utility",
         "wevtutil.exe cl System"),
        (90, "C:\\Windows\\System32\\sc.exe", "sc.exe", "Service Control Manager Configuration Tool",
         "sc.exe config wbengine start= disabled"),
    ]
    for idx, (offset_s, img, ofn, desc, cmd) in enumerate(attack_specs):
        rec_num += 1
        pid += 1
        dt = attack_t0 + timedelta(seconds=offset_s, microseconds=347000)
        line = make_sysmon_line(
            dt, rec_num, pid, 4112, img, ofn, desc, cmd,
            "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\cmd.exe",
            adm["uid"], adm["sid"], f"atk-sysmon-{salt}-{idx}",
        )
        records.append((dt, line))

    # --- 150 benign Windows Server 2022 DC Sysmon EventID 1 processes ---
    benign_specs = [
        ("C:\\Windows\\System32\\repadmin.exe", "repadmin.exe", "Active Directory Replication Admin",
         "repadmin.exe /replsummary", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\dcdiag.exe", "dcdiag.exe", "Domain Controller Diagnostics Tool",
         "dcdiag.exe /test:replications /q", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\gpupdate.exe", "gpupdate.exe", "Microsoft Group Policy Refresh Utility",
         "gpupdate.exe /target:computer", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k GPSvcGroup"),
        ("C:\\Windows\\System32\\w32tm.exe", "w32tm.exe", "Windows Time Service Diagnostic Tool",
         "w32tm.exe /query /status", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k LocalService"),
        ("C:\\Windows\\System32\\nltest.exe", "nltest.exe", "Network Logon Test Utility",
         "nltest.exe /dsgetdc:corp.cymbalgroup.com", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\netdom.exe", "netdom.exe", "Windows Domain Manager",
         "netdom.exe query fsmo", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\conhost.exe", "conhost.exe", "Console Window Host",
         "\\??\\C:\\Windows\\system32\\conhost.exe 0x4", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\backgroundTaskHost.exe", "backgroundTaskHost.exe", "Background Task Host",
         "C:\\Windows\\system32\\backgroundTaskHost.exe -ServerName:BackgroundTaskHost.WebAccountProvider",
         "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k DcomLaunch"),
        ("C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe", "Host Process for Windows Tasks",
         "taskhostw.exe LocalUser", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\dnscmd.exe", "dnscmd.exe", "DNS Server Command-Line Administration Tool",
         "dnscmd.exe /statistics", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs"),
    ]
    benign_users = [u for u, _ in hq_users if u != adm["uid"]] or ["SYSTEM"]
    benign_count = 160 - len(attack_specs)
    for i in range(benign_count):
        rec_num += 1
        pid += rng.randint(1, 5)
        offset_s = int((i / benign_count) * 1950) + rng.randint(0, 8)
        dt = base + timedelta(seconds=offset_s, microseconds=rng.randint(10000, 950000))
        img, ofn, desc, cmd, pimg, pcmd = benign_specs[i % len(benign_specs)]
        acct = "SYSTEM" if i % 2 == 0 else benign_users[i % len(benign_users)]
        sid = "S-1-5-18" if acct == "SYSTEM" else f"S-1-5-21-3104829101-1940281102-884120501-{1200 + (i % 20)}"
        line = make_sysmon_line(
            dt, rec_num, pid, 712, img, ofn, desc, cmd, pimg, pcmd,
            acct, sid, f"ben-sysmon-{salt}-{i}",
        )
        records.append((dt, line))

    records.sort(key=lambda x: x[0])
    return [line for _, line in records]


def make_cloudaudit_event(
    dt: datetime,
    principal_email: str,
    caller_ip: str,
    user_agent: str,
    service_name: str,
    method_name: str,
    resource_name: str,
    resource_type: str,
    log_suffix: str,
    request_obj: dict,
    tag: str,
) -> dict:
    ts = dt.strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return {
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "status": {},
            "authenticationInfo": {"principalEmail": principal_email},
            "requestMetadata": {
                "callerIp": caller_ip,
                "callerSuppliedUserAgent": user_agent,
                "requestAttributes": {"time": ts, "auth": {}},
                "destinationAttributes": {},
            },
            "serviceName": service_name,
            "methodName": method_name,
            "resourceName": resource_name,
            "request": request_obj,
        },
        "insertId": h16(f"ca-{ts}-{method_name}-{tag}"),
        "resource": {"type": resource_type, "labels": {"project_id": PROJECT_ID}},
        "timestamp": ts,
        "severity": "NOTICE",
        "logName": f"projects/{PROJECT_ID}/logs/cloudaudit.googleapis.com%2F{log_suffix}",
        "receiveTimestamp": ts,
    }


def build_cloudaudit_events(cfg: dict, hq_users: list[tuple[str, str]], rng: random.Random) -> list[str]:
    base = cfg["base_time"]  # 11:00:00Z
    attack_t0 = base + timedelta(minutes=20)  # 11:20:00Z
    salt = cfg["salt"]
    salt_lower = salt.lower()
    adm = cfg["admin"]
    vault_res = f"projects/{PROJECT_ID}/locations/us-central1/backupVaults/cymbal-hq-tier0-dr-vault-{salt_lower}"
    snap1 = f"projects/{PROJECT_ID}/global/snapshots/cym-hq-dc01-daily-snap-01-{salt_lower}"
    snap2 = f"projects/{PROJECT_ID}/global/snapshots/cym-hq-dc01-daily-snap-02-{salt_lower}"

    records: list[tuple[datetime, dict]] = []

    # --- 8 attack-chain GCP_CLOUDAUDIT events (11:21:35Z - 11:22:25Z) ---
    atk_specs = [
        (95, "backupdr.googleapis.com", "google.cloud.backupdr.v1.BackupDR.ListBackupVaults",
         f"projects/{PROJECT_ID}/locations/us-central1", "audited_resource", "data_access",
         {"parent": f"projects/{PROJECT_ID}/locations/us-central1"}),
        (105, "backupdr.googleapis.com", "google.cloud.backupdr.v1.BackupDR.DeleteBackupVault",
         vault_res, "audited_resource", "activity",
         {"name": vault_res, "force": True}),
        (112, "compute.googleapis.com", "v1.compute.snapshots.list",
         f"projects/{PROJECT_ID}", "gce_snapshot", "data_access",
         {"project": PROJECT_ID}),
        (118, "compute.googleapis.com", "v1.compute.snapshots.delete",
         snap1, "gce_snapshot", "activity",
         {"snapshot": snap1}),
        (126, "compute.googleapis.com", "v1.compute.snapshots.delete",
         snap2, "gce_snapshot", "activity",
         {"snapshot": snap2}),
        (132, "compute.googleapis.com", "v1.compute.disks.list",
         f"projects/{PROJECT_ID}/zones/us-central1-a", "gce_disk", "data_access",
         {"zone": "us-central1-a"}),
        (138, "backupdr.googleapis.com", "google.cloud.backupdr.v1.BackupDR.ListBackupPlans",
         f"projects/{PROJECT_ID}/locations/us-central1", "audited_resource", "data_access",
         {"parent": f"projects/{PROJECT_ID}/locations/us-central1"}),
        (144, "cloudresourcemanager.googleapis.com", "google.cloud.resourcemanager.v1.Projects.GetIamPolicy",
         f"projects/{PROJECT_ID}", "project", "data_access",
         {"resource": PROJECT_ID}),
    ]
    for idx, (offset_s, svc, method, res, rtype, lsuf, req_obj) in enumerate(atk_specs):
        dt = attack_t0 + timedelta(seconds=offset_s)
        ev = make_cloudaudit_event(
            dt, adm["email"], adm["ip"], "google-cloud-sdk gcloud/498.0.0",
            svc, method, res, rtype, lsuf, req_obj, tag=f"atk-{salt}-{idx}",
        )
        records.append((dt, ev))

    # --- 112 benign cymbal-hq-corp GCP_CLOUDAUDIT events ---
    benign_users = [e for _, e in hq_users if e != adm["email"]] or ["alex.a@cymbalgroup.com"]
    benign_ops = [
        ("compute.googleapis.com", "v1.compute.instances.list",
         f"projects/{PROJECT_ID}/zones/us-central1-a", "gce_instance", "data_access",
         {"zone": "us-central1-a"}),
        ("monitoring.googleapis.com", "google.monitoring.v3.MetricService.ListTimeSeries",
         f"projects/{PROJECT_ID}", "audited_resource", "data_access",
         {"name": f"projects/{PROJECT_ID}"}),
        ("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.ListSinks",
         f"projects/{PROJECT_ID}", "audited_resource", "data_access",
         {"parent": f"projects/{PROJECT_ID}"}),
        ("storage.googleapis.com", "storage.objects.get",
         f"projects/_/buckets/cymbal-hq-ops-configs/objects/ntp_baseline.yaml", "gcs_bucket", "data_access",
         {"bucket": "cymbal-hq-ops-configs", "object": "ntp_baseline.yaml"}),
        ("cloudresourcemanager.googleapis.com", "google.cloud.resourcemanager.v1.Projects.GetProject",
         f"projects/{PROJECT_ID}", "project", "data_access",
         {"projectId": PROJECT_ID}),
    ]
    benign_count = 120 - len(atk_specs)
    for i in range(benign_count):
        offset_s = int((i / benign_count) * 1950) + rng.randint(0, 8)
        dt = base + timedelta(seconds=offset_s)
        svc, method, res, rtype, lsuf, req_obj = benign_ops[i % len(benign_ops)]
        princ = benign_users[i % len(benign_users)]
        ip = f"203.0.113.{70 + (i % 26)}"
        ev = make_cloudaudit_event(
            dt, princ, ip, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) CloudConsole/1.0",
            svc, method, res, rtype, lsuf, req_obj, tag=f"ben-{salt}-{i}",
        )
        records.append((dt, ev))

    records.sort(key=lambda x: x[0])
    return [json.dumps(ev, separators=(",", ":")) for _, ev in records]


def build_scc_events(cfg: dict) -> list[str]:
    attack_t0 = cfg["base_time"] + timedelta(minutes=20)
    t_evt = (attack_t0 + timedelta(seconds=110)).strftime("%Y-%m-%dT%H:%M:%S.819204511Z")
    t_crt = (attack_t0 + timedelta(seconds=112)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    salt_lower = cfg["salt"].lower()
    fid = cfg["finding_id"]
    ev = {
        "name": f"organizations/65929162616/sources/9571806398908373718/findings/{fid}",
        "parent": "organizations/65929162616/sources/9571806398908373718",
        "resourceName": f"//backupdr.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/backupVaults/cymbal-hq-tier0-dr-vault-{salt_lower}",
        "state": "ACTIVE",
        "category": "Inhibit System Recovery: Deleted Google Cloud Backup and DR Vault",
        "securityMarks": {
            "name": f"organizations/65929162616/sources/9571806398908373718/findings/{fid}/securityMarks"
        },
        "eventTime": t_evt,
        "createTime": t_crt,
        "severity": "CRITICAL",
        "canonicalName": f"projects/{PROJECT_NUMBER}/sources/9571806398908373718/findings/{fid}",
        "mute": "UNDEFINED",
        "findingClass": "THREAT",
        "mitreAttack": {"version": "15"},
        "parentDisplayName": "Event Threat Detection",
    }
    return [json.dumps(ev, separators=(",", ":"))]


def main():
    hq_users = load_hq_users()
    for cycle_name, cfg in CYCLES.items():
        rng = random.Random(cfg["seed"])
        cycle_dir = os.path.join(DIST_UC_DIR, cycle_name)
        events_dir = os.path.join(cycle_dir, "EVENTS")
        os.makedirs(events_dir, exist_ok=True)

        auditd_lines = build_auditd_events(cfg, rng)
        sysmon_lines = build_sysmon_events(cfg, hq_users, rng)
        ca_lines = build_cloudaudit_events(cfg, hq_users, rng)
        scc_lines = build_scc_events(cfg)

        for fname, lines in [
            ("AUDITD.log", auditd_lines),
            ("WINDOWS_SYSMON.log", sysmon_lines),
            ("GCP_CLOUDAUDIT.log", ca_lines),
            ("GCP_SECURITYCENTER_THREAT.log", scc_lines),
        ]:
            with open(os.path.join(events_dir, fname), "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        manifest_path = os.path.join(cycle_dir, "cycle_manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        manifest["counts"]["AUDITD"] = len(auditd_lines)
        manifest["counts"]["WINDOWS_SYSMON"] = len(sysmon_lines)
        manifest["counts"]["GCP_CLOUDAUDIT"] = len(ca_lines)
        manifest["counts"]["GCP_SECURITYCENTER_THREAT"] = len(scc_lines)
        manifest["event_counts"] = {
            "AUDITD": len(auditd_lines),
            "WINDOWS_SYSMON": len(sysmon_lines),
            "GCP_CLOUDAUDIT": len(ca_lines),
            "GCP_SECURITYCENTER_THREAT": len(scc_lines),
        }
        manifest["total_events"] = len(auditd_lines) + len(sysmon_lines) + len(ca_lines) + len(scc_lines)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
            f.write("\n")

        print(
            f"{cycle_name}: AUDITD={len(auditd_lines)}, WINDOWS_SYSMON={len(sysmon_lines)}, "
            f"GCP_CLOUDAUDIT={len(ca_lines)}, GCP_SECURITYCENTER_THREAT={len(scc_lines)}, "
            f"total={manifest['total_events']}"
        )


if __name__ == "__main__":
    main()
