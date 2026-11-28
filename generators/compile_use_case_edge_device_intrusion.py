#!/usr/bin/env python3
"""Compiles Use Case 26 (EDGE_DEVICE_ZERO_DAY_INTRUSION) in Cymbal Bank.

An attacker exploits the internet-facing FortiGate SSL-VPN gateway, opens the
admin console from a public address, creates an admin account and a VPN user,
then tunnels in. The internal Palo Alto firewall sees a sweep of the ledger
subnet from the VPN pool, command-and-control alerts from a ledger server, and
a large outbound transfer. 2026 Risk 1 (edge devices and zero-day exploits).

Log shapes follow the LogJammer guides for FORTINET_FIREWALL and PAN_FIREWALL.
Field mappings were confirmed by dry-run parsing (scratch/edge_uc/probe_*.out).
The two firewalls, the VPN pool, and the scanner are defined here because the
registry holds no network devices. Benign look-alikes sit below the thresholds
of the custom rules.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import random

PROTO_DIR = "."
USE_CASE = "EDGE_DEVICE_ZERO_DAY_INTRUSION"

FGT = {"hostname": "CYM-BNK-FGT-EDGE01", "devid": "FG200FT920902954", "wan_ip": "203.0.113.10", "mgmt_ip": "10.110.1.1", "vpn_fqdn": "vpn.bank.cymbalgroup.com", "role": "Internet edge firewall and SSL-VPN gateway"}
PAN = {"hostname": "CYM-BNK-PA-CORE01", "serial": "013101009958", "role": "Internal segmentation firewall for the ledger data plane"}
VPN_POOL = "10.110.250.0/24"
SCANNER_IP = "10.110.20.50"  # CYM-BNK-VULNSCAN01, scheduled internal vulnerability scanner
SNAT_IP = "203.0.113.11"
LEDGER = {"10.110.20.15": "cym-bank-bq-runner01", "10.110.20.21": "CYM-BNK-SQL01", "10.110.20.22": "CYM-BNK-SQL02", "10.110.20.25": "CYM-BNK-APP01", "10.110.20.26": "CYM-BNK-APP02", "10.110.20.30": "CYM-BNK-FS01"}
PIVOT_SERVER = "10.110.20.21"
NET_ADMIN = "nur.c"
REMOTE_USERS = ["kai.p", "kim.s", "luka.z"]

# Countries are what your-gcp-project-id geo enrichment returned for each address on 2026-11-16.
ATTACKER = {1: {"exploit": ("185.220.101.64", "Germany"), "vpn": ("185.175.208.12", "Bulgaria")},
            2: {"exploit": ("185.175.208.12", "Bulgaria"), "vpn": ("185.220.101.64", "Germany")}}
HOME_IPS = ["198.51.100.42", "198.51.100.43", "198.51.100.88"]
INTERNET = [("142.250.190.46", "HTTPS", 443, "United States"), ("52.96.165.18", "HTTPS", 443, "United States"), ("13.107.136.10", "HTTPS", 443, "United States"), ("198.51.100.11", "HTTPS", 443, "Reserved"), ("8.8.8.8", "DNS", 53, "United States")]
BG_SCANNERS = [("198.51.100.142", "Reserved"), ("198.51.100.204", "Reserved"), ("198.51.100.219", "Reserved")]


def det_hex(seed, n): return hashlib.sha256(seed.encode()).hexdigest()[:n]
def det_uuid(seed):
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


class Cycle:
    def __init__(self, reg, idx, t0):
        self.reg, self.idx, self.t0 = reg, idx, t0
        self.name = f"cycle_{idx:02d}"
        self.salt = hashlib.sha256(f"{USE_CASE}:{self.name}".encode()).hexdigest()[:6].upper()
        self.rng = random.Random(f"{USE_CASE}:{self.name}")
        self.users, self.ws = reg["users"], reg["workstations"]
        self.ev = {"FORTINET_FIREWALL": [], "PAN_FIREWALL": []}
        self.n = 0
        self.att = ATTACKER[idx]
        s = self.salt[:3].lower()
        self.rogue_admin = f"svc-fortisync-{s}"
        self.rogue_vpn = f"vpn-support-{s}"
        self.vpn_ip = "10.110.250.37" if idx == 1 else "10.110.250.52"

    def at(self, minutes, seconds=0): return (self.t0 + timedelta(minutes=minutes, seconds=seconds)).replace(microsecond=0)
    def seq(self):
        self.n += 1
        return self.n

    # ------------------------------------------------------------------ FortiOS
    def fgt(self, dt, pri, body):
        ep = int(dt.timestamp())
        line = (f'<{pri}>logver=704021234 timestamp={ep} tz="+0000" devname="{FGT["hostname"]}" devid="{FGT["devid"]}" vd="root" '
                f'date={dt:%Y-%m-%d} time={dt:%H:%M:%S} eventtime={ep} {body}')
        self.ev["FORTINET_FIREWALL"].append((dt, line))

    def fgt_traffic(self, dt, src, dst, service, dport, country, sent, rcvd, srcname=None):
        name = f' srcname="{srcname}"' if srcname else ""
        self.fgt(dt, 189, f'logid="0000000013" type="traffic" subtype="forward" level="notice" srcip={src}{name} srcport={self.rng.randrange(49200, 65000)} srcintf="lan" srcintfrole="lan" '
                 f'dstip={dst} dstport={dport} dstintf="wan1" dstintfrole="wan" sessionid={280000000 + self.seq()} proto={17 if service == "DNS" else 6} action="close" policyid=12 policytype="policy" service="{service}" '
                 f'dstcountry="{country}" srccountry="Reserved" trandisp="snat" transip={SNAT_IP} transport={self.rng.randrange(49200, 65000)} duration={self.rng.randrange(2, 240)} sentbyte={sent} rcvdbyte={rcvd} sentpkt={max(2, sent // 900)} rcvdpkt={max(2, rcvd // 1100)}')

    def fgt_ips(self, dt, src, country, attack, attack_id, severity, action, url, crscore):
        self.fgt(dt, 185, f'logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" severity="{severity}" srcip={src} srccountry="{country}" dstip={FGT["wan_ip"]} srcintf="wan1" srcintfrole="wan" '
                 f'dstintf="root" dstintfrole="undefined" sessionid={890000000 + self.seq()} action="{action}" proto=6 service="HTTPS" policyid=0 attack="{attack}" srcport={self.rng.randrange(30000, 65000)} dstport=443 '
                 f'hostname="{FGT["vpn_fqdn"]}" url="{url}" direction="incoming" attackid={attack_id} profile="edge_ips" ref="https://www.fortiguard.com/encyclopedia/ips/{attack_id}" incidentserialno={900000000 + self.n} '
                 f'msg="vpn: {attack}," crscore={crscore} craction={4096 if action == "detected" else 8192} crlevel="{severity}"')

    def fgt_admin_login(self, dt, user, method, src, dst):
        self.fgt(dt, 189, f'logid="0100032001" type="event" subtype="system" level="information" logdesc="Admin login successful" sn="{int(dt.timestamp())}" user="{user}" ui="{method}({src})" method="{method}" '
                 f'srcip={src} dstip={dst} action="login" status="success" reason="none" profile="super_admin" msg="Administrator {user} logged in successfully from {method}({src})"')

    def fgt_config(self, dt, user, method, src, action, cfgpath, cfgobj, cfgattr):
        self.fgt(dt, 189, f'logid="0100044547" type="event" subtype="system" level="information" logdesc="Object attribute configured" user="{user}" ui="{method}({src})" action="{action}" cfgtid={1310000 + self.seq()} '
                 f'cfgpath="{cfgpath}" cfgobj="{cfgobj}" cfgattr="{cfgattr}" msg="{action} {cfgpath} {cfgobj}"')

    def fgt_backup(self, dt, user, method, src):
        self.fgt(dt, 188, f'logid="0100032095" type="event" subtype="system" level="warning" logdesc="System configuration backed up" user="{user}" ui="{method}({src})" action="backup" status="success" '
                 f'msg="System config file has been backed up by user {user} via {method}({src})"')

    def fgt_vpn(self, dt, action, user, remip, tunnelip, group="VPN-Staff", duration=None):
        up = action == "tunnel-up"
        extra = "" if up else f" duration={duration} sentbyte={self.rng.randrange(900000, 9000000)} rcvdbyte={self.rng.randrange(4000000, 90000000)}"
        self.fgt(dt, 189, f'logid="{"0101039947" if up else "0101039948"}" type="event" subtype="vpn" level="information" logdesc="SSL VPN tunnel {"up" if up else "down"}" action="{action}" tunneltype="ssl-tunnel" '
                 f'tunnelid={981000000 + self.seq()} remip={remip} tunnelip={tunnelip} user="{user}" group="{group}" dst_host="N/A" reason="{"tunnel established" if up else "Client sent termination request"}"{extra} '
                 f'msg="SSL tunnel {"established" if up else "shutdown"}"')

    # ------------------------------------------------------------------ PAN-OS
    def pan_hdr(self, dt, pri): return f'<{pri}>1 {dt:%Y-%m-%dT%H:%M:%S}.000Z {PAN["hostname"]} - - - - '

    def pan_traffic(self, dt, src, dst, dport, app, action, rule, szone, dzone, sent, rcvd, user=""):
        slash, reason = f"{dt:%Y/%m/%d %H:%M:%S}", ("tcp-fin" if action == "allow" else "policy-deny")
        start = f"{dt - timedelta(seconds=35):%Y/%m/%d %H:%M:%S}"
        line = (self.pan_hdr(dt, 14) + f'1,{slash},{PAN["serial"]},TRAFFIC,{"end" if action == "allow" else "deny"},2561,{slash},{src},{dst},0.0.0.0,0.0.0.0,{rule},{user},,{app},vsys1,{szone},{dzone},ae1.250,ae1.20,LogToPanorama,{slash},'
                f'{4800000 + self.seq()},1,{self.rng.randrange(49200, 65000)},{dport},0,0,0x19,tcp,{action},{sent + rcvd},{sent},{rcvd},{max(2, (sent + rcvd) // 1000)},{start},35,any,,{7448799336706000000 + self.n},0x8000000000000000,'
                f'10.0.0.0-10.255.255.255,{"10.0.0.0-10.255.255.255" if dst.startswith("10.") else "Bulgaria" if dst.startswith("185.175") else "Germany" if dst.startswith("185.220") else "United States"},,{max(1, sent // 1000)},{max(1, rcvd // 1000)},{reason},12,4,0,0,,{PAN["hostname"]},from-policy,,,0,,0,,N/A,0,0,0,0,'
                f'{det_uuid("pan_rule:" + rule)},0,0,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,{dt:%Y-%m-%dT%H:%M:%S}.000+00:00,,,general-internet,networking,client-server,2,"",,{app},no,no,0')
        self.ev["PAN_FIREWALL"].append((dt, line))

    def pan_threat(self, dt, subtype, src, dst, dport, app, action, signature, severity, rule="Ledger-Egress", szone="Ledger", dzone="Untrust", country="United States"):
        slash = f"{dt:%Y/%m/%d %H:%M:%S}"
        line = (self.pan_hdr(dt, 10) + f'1,{slash},{PAN["serial"]},THREAT,{subtype},2561,{slash},{src},{dst},0.0.0.0,0.0.0.0,{rule},,,{app},vsys1,{szone},{dzone},ethernet1/2,ethernet1/1,SOC-Alerts,{slash},'
                f'{9480000 + self.seq()},1,{self.rng.randrange(40000, 65000)},{dport},0,0,0x2000,tcp,{action},"","{signature}",any,{severity},client-to-server,{7458528154831000000 + self.n},0x8000000000000000,'
                f'10.0.0.0-10.255.255.255,{country},,,0,,,0,,,,,,,,0,1835,0,0,0,,{PAN["hostname"]},,,,,0,,0,,N/A,{subtype},AppThreat-8957-9347,0x0,0,4294967295,,,{det_uuid("pan_rule:" + rule)},0,,,,,,,,,,,,,,,,,,,,,,,,,{dt:%Y-%m-%dT%H:%M:%S}.000+00:00')
        self.ev["PAN_FIREWALL"].append((dt, line))

    # ------------------------------------------------------------------ story
    def baseline(self):
        r = self.rng
        bank = [u for u in self.users.values() if u["business_unit"] == "cymbal-bank"]
        for u in bank:
            w = self.ws[u["primary_workstation"]]
            for _ in range(5):
                dst, svc, port, country = r.choice(INTERNET)
                self.fgt_traffic(self.at(r.randrange(-60, 95), r.randrange(0, 60)), w["ip"], dst, svc, port, country, r.randrange(600, 9000), r.randrange(900, 240000), srcname=w["hostname"])
            for _ in range(5):
                dst = r.choice(list(LEDGER))
                port, app = r.choice([(443, "ssl"), (1433, "mssql-db-encrypted"), (443, "web-browsing")])
                self.pan_traffic(self.at(r.randrange(-60, 95), r.randrange(0, 60)), w["ip"], dst, port, app, "allow", "Allow-Staff-To-Ledger-Apps", "Bank-Staff", "Ledger", r.randrange(900, 20000), r.randrange(2000, 400000), user=f"CYMBANK\\{u['ad_samaccountname']}")
        for ip in LEDGER:  # ordinary server egress for updates
            for _ in range(3):
                self.pan_traffic(self.at(r.randrange(-60, 95), r.randrange(0, 60)), ip, "13.107.136.10", 443, "ms-update", "allow", "Ledger-Egress", "Ledger", "Untrust", r.randrange(900, 9000), r.randrange(40000, 4000000))

    def lookalikes(self):
        r, U = self.rng, self.users
        # 1. Network admin signs in from an internal laptop and changes a policy.
        adm = U[NET_ADMIN]
        aip = self.ws[adm["primary_workstation"]]["ip"]
        self.fgt_admin_login(self.at(-34), adm["ad_samaccountname"], "https", aip, FGT["mgmt_ip"])
        self.fgt_config(self.at(-31), adm["ad_samaccountname"], "GUI", aip, "Edit", "firewall.policy", "12", "comments[Quarterly review 2026-Q4]")
        self.fgt_backup(self.at(-29), adm["ad_samaccountname"], "GUI", aip)
        # 2. Remote employees on the VPN from their usual home addresses.
        for k, uid in enumerate(REMOTE_USERS):
            u, tip = U[uid], f"10.110.250.{11 + k}"
            self.fgt_vpn(self.at(-48 + k * 9), "tunnel-up", u["ad_samaccountname"], HOME_IPS[k], tip)
            for _ in range(6):
                dst = r.choice(["10.110.20.25", "10.110.20.26", "10.110.20.30"])
                self.pan_traffic(self.at(r.randrange(-40, 80), r.randrange(0, 60)), tip, dst, 443, "ssl", "allow", "Allow-VPN-Staff-To-Apps", "VPN-Users", "Ledger", r.randrange(900, 20000), r.randrange(2000, 400000), user=f"CYMBANK\\{u['ad_samaccountname']}")
            self.fgt_vpn(self.at(84 + k), "tunnel-down", u["ad_samaccountname"], HOME_IPS[k], tip, duration=7900)
        # 3. Scheduled internal vulnerability scan of the ledger subnet. Not from the VPN pool.
        k = 0
        for host in range(10, 40):
            for port, app in [(445, "ms-ds-smbv3"), (3389, "ms-rdp")]:
                self.pan_traffic(self.at(-20, k * 2), SCANNER_IP, f"10.110.20.{host}", port, app, "allow", "Allow-VulnScan", "Ledger", "Ledger", 74, 60)
                k += 1
        # 4. Routine internet background scanning, blocked at low and medium severity.
        for k in range(10):
            src, country = r.choice(BG_SCANNERS)
            attack, aid, sev = r.choice([("ZGrab.Scanner", 49322, "low"), ("Masscan.Scanner", 43618, "low"), ("Apache.Log4j.Error.Log.Remote.Code.Execution", 51006, "medium")])
            self.fgt_ips(self.at(-55 + k * 14, r.randrange(0, 50)), src, country, attack, aid, sev, "dropped", "/", 5 if sev == "low" else 10)

    def attack(self):
        r = self.rng
        xip, xcc = self.att["exploit"]
        vip, vcc = self.att["vpn"]
        # Stage 1: probing and exploit attempts against the SSL-VPN web interface.
        for k in range(6):
            self.fgt_ips(self.at(0, k * 21), xip, xcc, "FortiOS.SSL-VPN.Web.Portal.Directory.Traversal", 51098, "high", "dropped", "/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession", 30)
        for k in range(4):
            self.fgt_ips(self.at(4, k * 33), xip, xcc, "FortiOS.Node.js.Websocket.Authentication.Bypass", 51235, "high", "dropped", "/ws/cli/open?cols=162&rows=100&local_access_token=", 30)
        for k in range(3):
            self.fgt_ips(self.at(8, k * 40), xip, xcc, "FortiOS.SSL-VPN.Heap.Buffer.Overflow", 51234, "critical", "detected", "/remote/logincheck", 50)
        # Stage 2: the exploit lands. Admin console from a public address, new admin, config download.
        self.fgt_admin_login(self.at(11), "admin", "jsconsole", xip, FGT["wan_ip"])
        self.fgt_config(self.at(12), "admin", "jsconsole", xip, "Add", "system.admin", self.rogue_admin, "accprofile[super_admin]vdom[root]password[*]")
        self.fgt_admin_login(self.at(13), self.rogue_admin, "jsconsole", xip, FGT["wan_ip"])
        self.fgt_backup(self.at(14), self.rogue_admin, "jsconsole", xip)
        # Stage 3: a local VPN user, then a tunnel from a second country.
        self.fgt_config(self.at(15), self.rogue_admin, "jsconsole", xip, "Add", "user.local", self.rogue_vpn, "type[password]passwd[*]")
        self.fgt_config(self.at(15, 20), self.rogue_admin, "jsconsole", xip, "Edit", "user.group", "VPN-FullAccess", f"member[{self.rogue_vpn}]")
        self.fgt_vpn(self.at(19), "tunnel-up", self.rogue_vpn, vip, self.vpn_ip, group="VPN-FullAccess")
        # Stage 4: sweep of the ledger subnet from the VPN address.
        k = 0
        for host in range(10, 36):
            for port, app in [(445, "ms-ds-smbv3"), (3389, "ms-rdp"), (1433, "mssql-db-encrypted")]:
                ip = f"10.110.20.{host}"
                allowed = ip == PIVOT_SERVER and port in (3389, 1433)
                self.pan_traffic(self.at(21, k), self.vpn_ip, ip, port, app, "allow" if allowed else "deny", "Allow-VPN-Admin-To-SQL" if allowed else "Deny-VPN-To-Ledger", "VPN-Users", "Ledger", 48211 if allowed else 74, 90211 if allowed else 0)
                k += 1
        for k in range(4):
            self.pan_traffic(self.at(24, k * 40), self.vpn_ip, PIVOT_SERVER, 3389, "ms-rdp", "allow", "Allow-VPN-Admin-To-SQL", "VPN-Users", "Ledger", r.randrange(200000, 900000), r.randrange(900000, 9000000))
        # Stage 5: command and control from the ledger server, then a large outbound transfer.
        self.pan_threat(self.at(28), "spyware", PIVOT_SERVER, vip, 443, "ssl", "alert", "Cobalt Strike Beacon Command and Control Traffic Detection(86672)", "critical", country=vcc)
        for k in range(3):
            self.pan_threat(self.at(29, k * 50), "spyware", PIVOT_SERVER, vip, 443, "ssl", "alert", "Suspicious TLS Evasion Found(14978)", "high", country=vcc)
        for k in range(8):
            self.pan_traffic(self.at(28, 10 + k * 45), PIVOT_SERVER, vip, 443, "ssl", "allow", "Ledger-Egress", "Ledger", "Untrust", r.randrange(3000, 9000), r.randrange(2000, 6000))
        self.exfil_bytes = 0
        for k in range(3):
            sent = r.randrange(600_000_000, 900_000_000)
            self.exfil_bytes += sent
            self.pan_traffic(self.at(34 + k * 2), PIVOT_SERVER, vip, 443, "ssl", "allow", "Ledger-Egress", "Ledger", "Untrust", sent, r.randrange(40000, 90000))

    # ------------------------------------------------------------------ output
    def write(self):
        out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", USE_CASE, self.name)
        ev_dir, ent_dir, rules_dir = (os.path.join(out_dir, d) for d in ("EVENTS", "ENTITIES", "rules"))
        for d in (ev_dir, ent_dir, rules_dir): os.makedirs(d, exist_ok=True)
        counts = {}
        for lt, items in self.ev.items():
            items.sort(key=lambda x: x[0])
            with open(os.path.join(ev_dir, f"{lt}.log"), "w", encoding="utf-8") as f:
                f.write("\n".join(line for _, line in items) + "\n")
            counts[lt] = len(items)
        # Entity context: Active Directory records for the admin and the remote users and their workstations.
        import compile_use_case_oauth_supply_chain as ctx
        bu_cfg = self.reg["business_units"]["cymbal-bank"]
        ad_lines = []
        for uid in sorted([NET_ADMIN] + REMOTE_USERS):
            u = self.users[uid]
            ad_lines.append(json.dumps(ctx.build_ad_user_record(u, self.users, bu_cfg), separators=(",", ":")))
            ad_lines.append(json.dumps(ctx.build_ad_computer_record(self.ws[u["primary_workstation"]], "-".join(u["ad_sid"].split("-")[:-1]), bu_cfg), separators=(",", ":")))
        with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(ad_lines) + "\n")
        counts["WINDOWS_AD"] = len(ad_lines)
        rules = build_yaral_rules()
        for rname, rtext in rules.items():
            with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
                f.write(rtext)
        manifest = {"use_case": USE_CASE, "cycle": self.name, "salt": self.salt, "business_unit": "cymbal-bank", "soar_environment": "Cymbal Bank", "siem_namespace": "cymbal-bank",
                    "scenario_start_utc": self.t0.strftime("%Y-%m-%dT%H:%M:%SZ"), "edge_gateway": FGT, "internal_firewall": PAN, "vpn_pool": VPN_POOL,
                    "exploit_source": {"ip": self.att["exploit"][0], "country": self.att["exploit"][1]}, "vpn_source": {"ip": self.att["vpn"][0], "country": self.att["vpn"][1]},
                    "rogue_admin_account": self.rogue_admin, "rogue_vpn_user": self.rogue_vpn, "attacker_vpn_address": self.vpn_ip, "pivot_server": {"ip": PIVOT_SERVER, "hostname": LEDGER[PIVOT_SERVER]},
                    "exfil_bytes": self.exfil_bytes,
                    "benign_lookalikes": ["internal admin console login, policy edit and backup", "three remote employees on the VPN", "scheduled internal vulnerability scan", "low and medium severity IPS blocks of internet scanning"],
                    "counts": dict(counts, rules=len(rules))}
        with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest


def _meta(description, severity, tactic, technique, tactic_names):
    return f"""  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "{description}"
    severity = "{severity}"
    priority = "{severity}"
    tactic = "{tactic}"
    technique = "{technique}"
    mitre_attack_tactic = "{tactic_names}"
    mitre_attack_technique = "{technique}"
    soar_environment = "Cymbal Bank"
    siem_namespace = "cymbal-bank"
"""


PRIVATE_UI = r"\((10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)"


def build_yaral_rules() -> dict[str, str]:
    r1 = "rule demoverse_edge_fortigate_external_admin_console_and_account_creation {\n" + _meta(
        "Detects a FortiGate administrator login from a public address, followed within 30 minutes by a new admin account, a new local user, or a configuration backup from the same address on the same Cymbal device. The pattern follows exploitation of an internet-facing management or SSL-VPN interface.",
        "Critical", "TA0001, TA0003", "T1190, T1136.001", "Initial Access, Persistence") + f"""
  events:
    $login.metadata.log_type = "FORTINET_FIREWALL"
    $login.metadata.event_type = "USER_LOGIN"
    $login.security_result.action = "ALLOW"
    $login.additional.fields["ui"] = /\\(\\d+\\.\\d+\\.\\d+\\.\\d+\\)/
    not $login.additional.fields["ui"] = /{PRIVATE_UI}/
    $login.target.hostname = $device
    $login.principal.ip = $source_ip

    $change.metadata.log_type = "FORTINET_FIREWALL"
    $change.metadata.product_event_type = /^event - system/ nocase
    (
      (
        $change.security_result.action_details = "Add" and
        $change.additional.fields["cfgpath"] = /^(system\\.admin|user\\.local)$/
      ) or
      $change.security_result.action_details = "backup"
    )
    $change.target.hostname = $device
    $change.principal.ip = $source_ip
    $login.metadata.event_timestamp.seconds <= $change.metadata.event_timestamp.seconds

    $device = /^CYM-/

  match:
    $device, $source_ip over 30m

  outcome:
    $risk_score = max(95)
    $admin_accounts_used = array_distinct($login.target.user.userid)
    $accounts_created = array_distinct($change.target.user.userid)
    $changes = array_distinct($change.security_result.summary)

  condition:
    $login and $change
}}
"""
    r2 = "rule demoverse_edge_ips_exploit_then_new_vpn_user_tunnel {\n" + _meta(
        "Detects a high or critical IPS exploit alert on a Cymbal FortiGate gateway, followed within 45 minutes by a new local user on that gateway and an SSL-VPN tunnel opened by that same user.",
        "Critical", "TA0001, TA0003", "T1190, T1136.001, T1133", "Initial Access, Persistence") + """
  events:
    $ips.metadata.log_type = "FORTINET_FIREWALL"
    $ips.metadata.product_event_type = /^IPS/ nocase
    ($ips.security_result.severity = "CRITICAL" or $ips.security_result.severity = "HIGH")
    $ips.intermediary.hostname = $device

    $create.metadata.log_type = "FORTINET_FIREWALL"
    $create.metadata.product_event_type = /^event - system/ nocase
    $create.security_result.action_details = "Add"
    $create.additional.fields["cfgpath"] = "user.local"
    $create.target.hostname = $device
    $create.target.user.userid = $vpn_user

    $tunnel.metadata.log_type = "FORTINET_FIREWALL"
    $tunnel.security_result.action_details = "tunnel-up"
    $tunnel.intermediary.hostname = $device
    $tunnel.principal.user.userid = $vpn_user
    $create.metadata.event_timestamp.seconds <= $tunnel.metadata.event_timestamp.seconds

    $device = /^CYM-/

  match:
    $device, $vpn_user over 45m

  outcome:
    $risk_score = max(90)
    $exploit_signatures = array_distinct($ips.security_result.threat_name)
    $exploit_sources = array_distinct($ips.principal.ip)
    $tunnel_sources = array_distinct($tunnel.principal.ip)
    $assigned_vpn_addresses = array_distinct($tunnel.target.ip)

  condition:
    $ips and $create and $tunnel
}
"""
    r3 = "rule demoverse_edge_vpn_pool_internal_sweep_and_c2 {\n" + _meta(
        "Detects an address in the Cymbal Bank VPN pool touching 15 or more internal hosts on SMB, RDP, or SQL ports through the Palo Alto firewall, reaching one of them, and that host then raising a high or critical threat alert, all within 45 minutes.",
        "Critical", "TA0007, TA0008, TA0011", "T1046, T1021.001, T1071.001", "Discovery, Lateral Movement, Command and Control") + f"""
  events:
    $sweep.metadata.log_type = "PAN_FIREWALL"
    $sweep.metadata.product_event_type = /^TRAFFIC/
    $sweep.intermediary.hostname = /^CYM-BNK-PA-/
    net.ip_in_range_cidr($sweep.principal.ip, "{VPN_POOL}")
    ($sweep.target.port = 445 or $sweep.target.port = 3389 or $sweep.target.port = 1433)
    $sweep.principal.ip = $vpn_address

    $pivot.metadata.log_type = "PAN_FIREWALL"
    $pivot.metadata.product_event_type = /^TRAFFIC/
    $pivot.intermediary.hostname = /^CYM-BNK-PA-/
    $pivot.security_result.action = "ALLOW"
    ($pivot.target.port = 445 or $pivot.target.port = 3389 or $pivot.target.port = 1433)
    $pivot.principal.ip = $vpn_address
    $pivot.target.ip = $server

    $c2.metadata.log_type = "PAN_FIREWALL"
    $c2.metadata.product_event_type = /^THREAT/
    $c2.intermediary.hostname = /^CYM-BNK-PA-/
    ($c2.security_result.severity = "CRITICAL" or $c2.security_result.severity = "HIGH")
    $c2.principal.ip = $server
    $pivot.metadata.event_timestamp.seconds <= $c2.metadata.event_timestamp.seconds

  match:
    $vpn_address over 45m

  outcome:
    $risk_score = max(95)
    $internal_hosts_touched = count_distinct($sweep.target.ip)
    $pivot_servers = array_distinct($pivot.target.ip)
    $threat_names = array_distinct($c2.security_result.threat_name)
    $c2_destinations = array_distinct($c2.target.ip)

  condition:
    $sweep and $pivot and $c2 and $internal_hosts_touched >= 15
}}
"""
    return {"demoverse_edge_fortigate_external_admin_console_and_account_creation.yaral": r1,
            "demoverse_edge_ips_exploit_then_new_vpn_user_tunnel.yaral": r2,
            "demoverse_edge_vpn_pool_internal_sweep_and_c2.yaral": r3}


def compile_cycle(reg, idx, t0):
    c = Cycle(reg, idx, t0)
    c.baseline()
    c.lookalikes()
    c.attack()
    return c.write()


def main() -> None:
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    m1 = compile_cycle(reg, 1, datetime(2026, 11, 11, 14, 0, 0, tzinfo=timezone.utc))
    m2 = compile_cycle(reg, 2, datetime(2026, 11, 17, 14, 0, 0, tzinfo=timezone.utc))
    print(json.dumps({"cycle_01": m1["counts"], "cycle_02": m2["counts"]}))


if __name__ == "__main__":
    main()
