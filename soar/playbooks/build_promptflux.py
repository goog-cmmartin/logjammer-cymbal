"""PROMPTFLUX AI-Polymorphic Malware Response playbook for Cymbal Fintech (PROMPTFLUX).
Uses CrowdStrikeFalcon (EDR), GoogleCloudIAM, and shared intake, network block,
cloud identity containment, and close-out blocks.
Usage: build_promptflux.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

PROMPTFLUX_RULES = [
    "cymbal_fin_endpoint_composite_promptflux_ai_assisted_dropper",
    "cymbal_fin_endpoint_windows_wscript_dropper_and_spread",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal PROMPTFLUX AI Polymorphic Malware Response"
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
intake, net, cloud, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Network Block",
        "Cymbal Block Cloud Identity Containment",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Response to PROMPTFLUX AI-assisted polymorphic VBScript dropper activity "
        "(wscript.exe/cscript.exe Startup persistence, Temp payload drops, UNC/removable-drive lateral spread, "
        "and Gemini API self-rewriting calls to generativelanguage.googleapis.com) in Cymbal Fintech. "
        "Enriches CYM-FIN-WEB01 via CrowdStrike Falcon and checks sa-fintech-portal IAM bindings, prompts "
        "analyst approval, then isolates the host, uploads IOCs, blocks malicious staging infrastructure "
        "(without globally blocking generativelanguage.googleapis.com), and rotates the abused cloud identity."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=PROMPTFLUX_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal PROMPTFLUX", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_host = pb.action(
    "CrowdStrike Falcon get Windows host info",
    "CrowdStrikeFalcon",
    "Get Host Information",
    defaults("CrowdStrikeFalcon", "Get Host Information"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "CYM-FIN-WEB01",
            "EntityResult": {
                "hostname": "CYM-FIN-WEB01",
                "os_version": "Windows Server 2022",
                "local_ip": "10.120.20.25",
                "status": "normal",
                "platform_name": "Windows",
                "service_account": "svc-fintech-web",
            },
        }
    ],
             scope="All hostnames",
)

i_iam = pb.action(
    "Get abused Gemini API service account IAM policy",
    "GoogleCloudIAM",
    "Get Service Account IAM Policy",
    {},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "sa-fintech-portal@cymbal-fintech.iam.gserviceaccount.com",
            "EntityResult": {
                "bindings": [
                    {
                        "role": "roles/serviceusage.apiKeysViewer",
                        "members": ["serviceAccount:sa-fintech-portal@cymbal-fintech.iam.gserviceaccount.com"],
                    },
                    {
                        "role": "roles/aiplatform.user",
                        "members": ["serviceAccount:sa-fintech-portal@cymbal-fintech.iam.gserviceaccount.com"],
                    },
                ]
            },
        }
    ],
)

q = pb.question(
    "Approve PROMPTFLUX containment",
    (
        "Approve containment for PROMPTFLUX AI-polymorphic dropper on CYM-FIN-WEB01 (10.120.20.25)? "
        "CrowdStrike Falcon will network-contain CYM-FIN-WEB01 and upload staging IOCs, Palo Alto NGFW will "
        "block staging infrastructure (cdn-screenrec-mirror.example.net, 203.0.113.25, 198.51.100.44) WITHOUT "
        "globally blocking generativelanguage.googleapis.com, and Google Cloud IAM will disable/rotate "
        "sa-fintech-portal. Product steps are simulated."
    ),
        scope="All hostnames",
)

c_iso = pb.action(
    "CrowdStrike Falcon contain Windows host",
    "CrowdStrikeFalcon",
    "Contain Endpoint",
    defaults("CrowdStrikeFalcon", "Contain Endpoint"),
    mock="True",
    scope="All hostnames",
    description=SIM,
)

c_ioc = pb.action(
    "CrowdStrike Falcon upload PROMPTFLUX IOCs",
    "CrowdStrikeFalcon",
    "Upload IOCs",
    defaults("CrowdStrikeFalcon", "Upload IOCs"),
    mock="True",
    description=SIM,
            scope="All file hashes",
)

b_net = pb.block("Network block (staging domain/IPs only)", net)
b_cloud = pb.block("Cloud identity containment (Gemini API SA)", cloud)

rec = pb.action(
    "Record PROMPTFLUX remediation checklist",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: PROMPTFLUX polymorphic malware & Gemini API key rotation",
        "Message": (
            "CYM-FIN-WEB01 (10.120.20.25) network-contained in CrowdStrike Falcon, staging IOCs uploaded and "
            "blocked on Palo Alto NGFW (cdn-screenrec-mirror.example.net, 203.0.113.25, 198.51.100.44), and "
            "sa-fintech-portal contained in Google Cloud IAM. "
            "IMPORTANT: Do NOT globally block generativelanguage.googleapis.com on the firewall because "
            "legitimate Cymbal Fintech AI workloads depend on it; instead revoke the abused Gemini API key in "
            "GCP APIs & Services Credentials. "
            "Manual IR checklist: purge Startup-folder .vbs droppers and \\Temp\\*.exe payloads on "
            "CYM-FIN-WEB01, inspect SMB/UNC shares on CYM-FIN-FILE01 (10.120.20.26) for laterally spread .vbs "
            "files, and rotate svc-fintech-web credentials."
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
    {"Comment": "PROMPTFLUX containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_host, i_iam, q)
pb.then(q, c_iso, 1)
pb.then(q, no, 2)
pb.chain(c_iso, c_ioc, b_net, b_cloud, rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
