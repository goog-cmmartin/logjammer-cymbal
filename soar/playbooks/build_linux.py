"""Linux Endpoint Privilege Escalation and Persistence Response playbook for Cymbal Fintech (LINUX).
Uses CrowdStrikeFalcon (Linux EDR) plus shared intake, network block, and close-out blocks.
Usage: build_linux.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

LINUX_RULES = [
    "cymbal_fin_endpoint_auditd_suid_recon_and_sudoers_tampering",
    "cymbal_fin_endpoint_linux_cron_c2_and_sudo_group_persistence",
    "cymbal_fin_endpoint_linux_su_bruteforce_then_root_escalation",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Linux Endpoint Privilege Escalation and Persistence Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"


def defaults(integration: str, action: str) -> dict:
    acts = {
        x["displayName"]: x
        for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 200}).get("actions", [])
    }
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}


print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, net, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Response to Linux auditd SUID/sudoers tampering, root su brute-force escalation, "
        "and malicious root CRON C2 persistence on Cymbal Fintech Ubuntu workstations. Enriches the Linux host via "
        "CrowdStrike Falcon, prompts analyst approval, then runs simulated Falcon endpoint containment, IOC upload, "
        "firewall blocking, and logs sudoers/cron remediation guidance."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=LINUX_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal Linux Endpoint", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_host = pb.action(
    "CrowdStrike Falcon get Linux host info",
    "CrowdStrikeFalcon",
    "Get Host Information",
    defaults("CrowdStrikeFalcon", "Get Host Information"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "cym-fin-mbp-015.cymbal.dev",
            "EntityResult": {
                "hostname": "cym-fin-mbp-015.cymbal.dev",
                "os_version": "Ubuntu 24.04 LTS",
                "local_ip": "10.120.10.24",
                "status": "normal",
                "platform_name": "Linux",
            },
        }
    ],
             scope="All hostnames",
)

i_vuln = pb.action(
    "CrowdStrike Falcon list host vulnerabilities",
    "CrowdStrikeFalcon",
    "List Host Vulnerabilities",
    defaults("CrowdStrikeFalcon", "List Host Vulnerabilities"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "cym-fin-mbp-015.cymbal.dev",
            "EntityResult": [
                {"cve_id": "CVE-2024-1086", "severity": "HIGH", "status": "open"},
            ],
        }
    ],
             scope="All hostnames",
)

q = pb.question(
    "Approve Linux host containment",
    (
        "Approve containment for Linux workstation cym-fin-mbp-015.cymbal.dev? "
        "CrowdStrike Falcon will network-contain the endpoint, upload the C2 IOC (manygoodnews.com), "
        "and Palo Alto NGFW will block external C2 traffic. Product steps are simulated."
    ),
        scope="All hostnames",
)

c_iso = pb.action(
    "CrowdStrike Falcon contain Linux endpoint",
    "CrowdStrikeFalcon",
    "Contain Endpoint",
    defaults("CrowdStrikeFalcon", "Contain Endpoint"),
    mock="True",
    scope="All hostnames",
    description=SIM,
)

c_ioc = pb.action(
    "CrowdStrike Falcon upload C2 IOC",
    "CrowdStrikeFalcon",
    "Upload IOCs",
    defaults("CrowdStrikeFalcon", "Upload IOCs"),
    mock="True",
    description=SIM,
            scope="All IP addresses",
)

b_net = pb.block("Network block (C2 domain/IP)", net)

rec = pb.action(
    "Record Linux containment and persistence cleanup",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: Linux EDR & persistence cleanup",
        "Message": (
            "Linux workstation cym-fin-mbp-015.cymbal.dev network-contained in CrowdStrike Falcon and C2 IOC "
            "uploaded (manygoodnews.com); external traffic blocked on Palo Alto NGFW. "
            "SysAdmin manual recovery checklist: revert unauthorized /etc/sudoers edits, remove rogue root CRON "
            "entries, strip unauthorized sudo group memberships (usermod), and rotate local root credentials."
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
    {"Comment": "Linux host containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_host, i_vuln, q)
pb.then(q, c_iso, 1)
pb.then(q, no, 2)
pb.chain(c_iso, c_ioc, b_net, rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
