"""OT Lateral Movement and ICS Response playbook for Cymbal Labs (OT_LATERAL_MOVEMENT).
Reuses the saved intake, endpoint containment, network block, and close-out blocks.
Usage: build_ot.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

OT_RULES = [
    "cymbal_labs_ot_multi_source_it_to_plc_lateral_killchain",
    "cymbal_labs_ot_nozomi_plc_ethernetip_flood",
    "cymbal_labs_ot_windows_jumphost_cip_scan_execution",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal OT Lateral Movement and ICS Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()

print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ep, net, close = (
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
    (
        "Cymbal Demoverse 2026. Response to IT-to-OT lateral movement and EtherNet/IP (CIP) PLC flood "
        "in Cymbal Labs. Enriches the Purdue Level 3.5 jump host and user in Active Directory and Defender ATP, "
        "asks an analyst to approve IT/OT boundary containment (isolating the jump host, locking the AD account, "
        "and blocking TCP/44818 at Palo Alto NGFW without touching Level 1 PLCs), and logs OT plant-ops escalation."
    ),
    ["Cymbal Labs"],
    priority=1,
    rule_names=OT_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal OT Lateral Movement", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i1 = pb.action(
    "Active Directory enrich OT user and jump host",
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
        {
            "Entity": "nur.d",
            "EntityResult": {
                "sAMAccountName": "nur.d",
                "description": "Cymbal Labs OT Automation Engineer",
                "memberOf": [
                    "CN=OT-JumpHost-Users,OU=OT,DC=ot,DC=labs,DC=cymbalgroup,DC=com",
                    "CN=HMI-Operators,OU=OT,DC=ot,DC=labs,DC=cymbalgroup,DC=com",
                ],
                "userAccountControl": "NORMAL_ACCOUNT",
            },
        },
        {
            "Entity": "cym-lab-otjump01.ot.labs.cymbalgroup.com",
            "EntityResult": {
                "dNSHostName": "cym-lab-otjump01.ot.labs.cymbalgroup.com",
                "description": "Purdue Level 3.5 IT/OT DMZ Jump Host",
                "operatingSystem": "Windows Server 2022 Standard",
            },
        },
    ],
)

i2 = pb.action(
    "Defender list jump host logon users",
    "MicrosoftDefenderATP",
    "Get Machine Logon Users",
    {},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "cym-lab-otjump01.ot.labs.cymbalgroup.com",
            "EntityResult": [
                {"accountName": "nur.d", "logonTypes": "RemoteInteractive", "isDomainAdmin": False},
            ],
        }
    ],
         scope="All hostnames",
)

ot_ctx = pb.action(
    "Record OT Purdue safety boundary",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "OT/ICS safety boundary (Purdue Level 3.5 containment)",
        "Message": (
            "Nozomi Guardian passive OT telemetry flagged an EtherNet/IP (TCP/44818) flood from HMI 192.168.1.11 "
            "toward Level 1 Rockwell ControlLogix PLC 192.168.1.10 following a CIP_Scan.ps1 pivot from jump host "
            "cym-lab-otjump01.ot.labs.cymbalgroup.com (user nur.d). Automated containment is scoped strictly to "
            "the IT/OT Level 3.5 jump host, AD account, and Palo Alto NGFW boundary; Level 1 PLC assets are never "
            "auto-isolated."
        ),
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)

q = pb.question(
    "Approve IT/OT boundary containment",
    (
        "Approve IT/OT containment? The Level 3.5 jump host (cym-lab-otjump01) will be isolated in Defender ATP, "
        "account nur.d will be disabled in Active Directory, and the pivot IP will be blocked on Palo Alto NGFW. "
        "Level 1 PLCs will NOT be touched. Product steps are simulated."
    ),
        scope="All hostnames",
)

b_ep = pb.block("Endpoint containment (jump host)", ep)
d1 = pb.action("Active Directory disable account", "ActiveDirectory", "Disable account", {}, mock="True", scope="All users", description=SIM)
d2 = pb.action("Active Directory force password update", "ActiveDirectory", "Force password update", {}, mock="True", scope="All users", description=SIM)
d3 = pb.action(
    "Record AD account lockout",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: Active Directory",
        "Message": "Compromised OT jump-host account disabled and password reset forced in Cymbal_Labs_ActiveDirectory. These steps were simulated.",
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)
b_net = pb.block("Network block (IT/OT firewall)", net)
ot_esc = pb.action(
    "Escalate to OT plant operations",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Manual follow-up required: OT Plant Ops inspection",
        "Message": (
            "Nozomi Networks Guardian is a passive sensor with no active PLC containment. Cymbal Labs OT Plant Ops "
            "must manually verify CYM-LAB-HMI01 (192.168.1.11) and Rockwell ControlLogix CYM-LAB-PLC01 (192.168.1.10) "
            "process control integrity before lifting the Level 3.5 firewall block."
        ),
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)
b_close = pb.block("Close out", close)
no = pb.action(
    "Record containment declined",
    "Siemplify",
    "Case Comment",
    {"Comment": "IT/OT containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i1, i2, ot_ctx, q)
pb.then(q, b_ep, 1)
pb.then(q, no, 2)
pb.chain(b_ep, d1, d2, d3, b_net, ot_esc, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
