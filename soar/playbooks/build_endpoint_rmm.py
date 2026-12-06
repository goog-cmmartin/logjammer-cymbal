"""Builds 'Cymbal Endpoint RMM and Tier0 Intrusion Response' for Cymbal Group HQ (use cases RAT and MANDIANT_FRONTLINE).
Reuses the saved intake, endpoint containment, network block, and close-out blocks without modifying them.
Usage: build_endpoint_rmm.py            saves with a placeholder trigger that matches no rule
       build_endpoint_rmm.py --live     saves with the 7 rule names as the trigger"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = [
    "cymbal_hq_endpoint_defender_tier0_entra_connect_and_rubeus",
    "cymbal_hq_endpoint_multi_source_tier0_dc_lateral_pivot_and_rmm_service",
    "cymbal_hq_endpoint_sysmon_access_broker_to_rmm_handoff",
    "cymbal_hq_endpoint_windows_unsanctioned_rmm_and_ldifde_discovery",
    "cymbal_hq_endpoint_sysmon_credential_access_and_lsa_downgrade",
    "cymbal_hq_endpoint_sysmon_lolbin_proxy_execution",
    "cymbal_hq_endpoint_sysmon_netsupport_rat_and_persistence",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Endpoint RMM and Tier0 Intrusion Response"
BY = "Cymbal Demoverse playbook"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ep, nb, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Endpoint Containment",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    "Cymbal Demoverse 2026. Response to unsanctioned RMM handoffs, LOLBin execution, credential access, and Tier-0 Domain Controller intrusion in Cymbal Group HQ. Investigates, asks an analyst to approve, then runs simulated endpoint, Active Directory, and network containment.",
    ["Cymbal Group HQ"],
    priority=1,
    rule_names=RULES if live else None,
)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Endpoint RMM and Tier0", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action(
    "Active Directory enrich users and hosts",
    "ActiveDirectory",
    "Enrich entities",
    {
        "Mark entities as internal": "",
        "Specific Attribute Names To Enrich With": "",
        "Should Case Wall Table be filtered by the specified Attributes?": "false",
        "Should JSON result be filtered by the specified Attributes?": "false",
    },
    mock="True",
    description=SIM,
    mock_json=[
        {"Entity": "CYM-HQ-DC01", "EntityResult": {"dNSHostName": "cym-hq-dc01.corp.cymbalgroup.com", "description": "Primary Active Directory Domain Controller (Tier-0, auto_isolate_allowed=false)", "operatingSystem": "Windows Server 2022 Datacenter"}},
        {"Entity": "CYM-HQ-ADM-005", "EntityResult": {"dNSHostName": "cym-hq-adm-005.corp.cymbalgroup.com", "description": "IT Administration Workstation", "operatingSystem": "Windows 11 Enterprise"}},
    ],
)
i2 = pb.action(
    "Defender list machine logon users",
    "MicrosoftDefenderATP",
    "Get Machine Logon Users",
    {},
    mock="True",
    description=SIM,
    mock_json=[
        {"Entity": "CYM-HQ-ADM-005", "EntityResult": [{"accountName": "ira.k", "logonTypes": "Interactive", "isDomainAdmin": False}, {"accountName": "hao.j", "logonTypes": "Network", "isDomainAdmin": True}]}
    ],
         scope="All hostnames",
)
q = pb.question(
    "Approve containment",
    "Approve containment? Affected workstations will be isolated in Defender, compromised Active Directory accounts disabled, and external addresses blocked. Tier-0 Domain Controller CYM-HQ-DC01 requires manual containment review. Product steps are simulated.",
        scope="All hostnames",
)
b2 = pb.block("Endpoint containment", ep)
d1 = pb.action("Active Directory disable account", "ActiveDirectory", "Disable account", {}, mock="True", scope="All users", description=SIM)
d2 = pb.action("Active Directory force password update", "ActiveDirectory", "Force password update", {}, mock="True", scope="All users", description=SIM)
d3 = pb.action(
    "Record Active Directory containment",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: Active Directory",
        "Message": "Compromised account disabled and password reset forced in Active Directory. These steps were simulated. Follow up: inspect CYM-HQ-DC01 for Kerberos ticket delegation abuse and remove unsanctioned RMM services (Ammyy Admin, LogMeIn Rescue, NetSupport).",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
b3 = pb.block("Network block", nb)
b4 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)

pb.chain(t, b1, i1, i2, q)
pb.then(q, b2, 1)
pb.then(q, no, 2)
pb.chain(b2, d1, d2, d3, b3, b4)

print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps([x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]), "| enabled", d.get("isEnabled"), "| simulated", d.get("isDebugMode"))
