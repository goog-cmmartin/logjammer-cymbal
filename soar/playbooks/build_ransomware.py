"""Phase 3: endpoint containment block, network block, and the ransomware and endpoint intrusion playbook. Reuses the saved
intake and close-out blocks without rebuilding them.
Usage: build_ransomware.py --save [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

CHAIN_RULES = ["cymbal_labs_ransomware_sysmon_rmm_foothold_to_lsass_dump", "cymbal_labs_ransomware_sysmon_archive_and_rclone_exfil", "cymbal_labs_ransomware_sysmon_recovery_wipe_then_mass_file_rename"]
DENIAL_RULES = ["cymbal_hq_ransomware_esxi_hypervisor_discovery_and_vm_kill", "cymbal_hq_ransomware_gcp_backupdr_vault_and_snapshot_destruction", "cymbal_hq_ransomware_sysmon_shadow_copy_and_recovery_wipe"]
RG = "[Alert.RuleGenerator]"; SIM = "Simulated step. No call was made to the product."
ENDPOINT, NETWORK, PLAYBOOK = "Cymbal Block Endpoint Containment", "Cymbal Block Network Block", "Cymbal Ransomware and Endpoint Intrusion Response"
GROUP = "Cymbal-SOAR-Blocked-Addresses"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]), c.remove_existing(a, [ENDPOINT, NETWORK]))
intake, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Close Out"))

ep = c.Playbook(ENDPOINT, "Cymbal Demoverse 2026 shared block. Isolates the affected hosts in Microsoft Defender for Endpoint and starts a full antivirus scan. All product steps are simulated.", c.CYMBAL_ENVS, kind="NESTED")
e1 = ep.action("Isolate hosts", "MicrosoftDefenderATP", "Create Isolate Machine Task", {"Isolation Type": "Full", "Comment": "Isolated by the Cymbal response playbook"}, mock="True", scope="All hostnames", description=SIM)
e2 = ep.action("Run full antivirus scan", "MicrosoftDefenderATP", "Create Run Antivirus Scan Task", {"Antivirus Scan Type": "Full", "Comment": "Scan started by the Cymbal response playbook"}, mock="True", scope="All hostnames", description=SIM)
e3 = ep.action("Record endpoint containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: endpoints", "Message": "Affected hosts isolated in Microsoft Defender for Endpoint and a full antivirus scan started. These steps were simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
ep.chain(e1, e2, e3, ep.output())
print("SAVED", json.dumps(c.save(a, ep)))

nb = c.Playbook(NETWORK, "Cymbal Demoverse 2026 shared block. Adds external addresses to a block group on the Palo Alto firewall, and on the FortiGate in Cymbal Bank. All product steps are simulated.", c.CYMBAL_ENVS, kind="NESTED")
cond, dflt = nb.condition("Does the environment have a FortiGate", [("Cymbal Bank", [("[Environment.Name]", 0, "Cymbal Bank")], True)])
f1 = nb.action("FortiGate add address to block group", "Fortigate", "Add Entities To Address Group", {"Address Group Name": GROUP}, mock="True", scope="All IP addresses", description=SIM)
p1 = nb.action("Palo Alto add address to block group", "PaloAltoNGFW", "Add Ips to group", {"Device Name": "", "Vsys Name": "", "Address Group Name": GROUP, "Use Shared Objects": "false"}, mock="True", scope="All IP addresses", description=SIM)
p2 = nb.action("Palo Alto commit changes", "PaloAltoNGFW", "Commit Changes", {"Only My Changes": "true"}, mock="True", description=SIM)
p3 = nb.action("Record network block", "Siemplify", "Add General Insight", {"Title": "Simulated containment: network", "Message": f"External addresses added to the firewall block group {GROUP} and the change committed. These steps were simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
nb.then(cond, f1, 1); nb.then(f1, p1); nb.then(cond, p1, dflt); nb.chain(p1, p2, p3, nb.output())
print("SAVED", json.dumps(c.save(a, nb)))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to ransomware and hands-on-keyboard endpoint intrusion. Investigates, asks an analyst to approve, then runs simulated host isolation, account lockout, and network blocking.",
                ["Cymbal Labs", "Cymbal Group HQ"], priority=1, rule_names=(CHAIN_RULES + DENIAL_RULES) if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Ransomware", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action("Active Directory enrich users and hosts", "ActiveDirectory", "Enrich entities", {"Mark entities as internal": "", "Specific Attribute Names To Enrich With": "", "Should Case Wall Table be filtered by the specified Attributes?": "false", "Should JSON result be filtered by the specified Attributes?": "false"}, mock="True", description=SIM,
    mock_json=[{"Entity": "svc-lab-backup", "EntityResult": {"sAMAccountName": "svc-lab-backup", "description": "Backup and patch management service account", "memberOf": ["CN=Backup Operators,CN=Builtin,DC=ot,DC=labs,DC=cymbalgroup,DC=com"], "userAccountControl": "NORMAL_ACCOUNT", "servicePrincipalName": ["backup/cym-lab-bkp01.ot.labs.cymbalgroup.com"]}},
               {"Entity": "CYM-LAB-FS01", "EntityResult": {"dNSHostName": "cym-lab-fs01.ot.labs.cymbalgroup.com", "description": "Research and batch record file server", "operatingSystem": "Windows Server 2022 Standard"}}])
i2 = pb.action("Defender list machine logon users", "MicrosoftDefenderATP", "Get Machine Logon Users", {}, mock="True", scope="All hostnames", description=SIM,
    mock_json=[{"Entity": "CYM-LAB-OTWS-005", "EntityResult": [{"accountName": "sasha.h", "logonTypes": "Interactive", "isDomainAdmin": False}, {"accountName": "svc-lab-backup", "logonTypes": "Network", "isDomainAdmin": False}]}])
q = pb.question("Approve containment", "Approve containment? Affected hosts will be isolated and the compromised account disabled. Product steps are simulated.", scope="All hostnames")
b2 = pb.block("Endpoint containment", ep)
d1 = pb.action("Active Directory disable account", "ActiveDirectory", "Disable account", {}, mock="True", scope="All users", description=SIM)
d2 = pb.action("Active Directory force password update", "ActiveDirectory", "Force password update", {}, mock="True", scope="All users", description=SIM)
d3 = pb.action("Record account lockout", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Active Directory", "Message": "Compromised account disabled and a password update forced in Active Directory. These steps were simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
cond2, dflt2 = pb.condition("Is an external address involved", [("Remote access or upload", [(RG, 1, "rmm_foothold"), (RG, 1, "rclone_exfil")], True)])
b3 = pb.block("Network block", nb)
b4 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, i1, i2, q)
pb.then(q, b2, 1); pb.then(q, no, 2); pb.chain(b2, d1, d2, d3, cond2)
pb.then(cond2, b3, 1); pb.then(b3, b4); pb.then(cond2, b4, dflt2)
print("SAVED", json.dumps(c.save(a, pb)))
