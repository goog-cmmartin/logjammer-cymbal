"""GCE Cryptomining and VMTD Response playbook for Cymbal Fintech (CRYPTOCURRENCY_MINING).
Modernizes the legacy cryptomining playbook into the Cymbal category using GoogleSecurityCommandCenter,
GoogleCloudCompute, CrowdStrikeFalcon, and shared intake, network block, and close-out blocks.
Usage: build_cryptomining.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

CRYPTOCURRENCY_MINING_RULES = [
    "cymbal_fin_cloud_multi_source_cryptominer_then_audit_log_cleared",
    "cymbal_fin_cloud_scc_vmtd_cryptocurrency_mining",
    "cymbal_fin_endpoint_sysmon_cryptominer_persistence_and_driver_load",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal GCE Cryptomining and VMTD Response"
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
        "Cymbal Demoverse 2026. Response to Google Cloud SCC Virtual Machine Threat Detection (VMTD) "
        "cryptocurrency mining findings, Windows Sysmon XMRig persistence + unsigned WinRing0 kernel driver "
        "loads, and Windows Event Log clearing (EventID 104 / 1102) on Cymbal Fintech GCE Windows Servers. "
        "Enriches the SCC VMTD finding, GCE instance, and CrowdStrike host, prompts analyst approval, then "
        "isolates the host, strips external IPs, stops the compromised GCE VM, blocks mining pool traffic, "
        "and updates the SCC finding."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=CRYPTOCURRENCY_MINING_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal Cryptomining", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_scc = pb.action(
    "SCC get VMTD finding details",
    "GoogleSecurityCommandCenter",
    "Get Finding Details",
    defaults("GoogleSecurityCommandCenter", "Get Finding Details"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "finding_category": "Execution: Cryptocurrency Mining YARA Rule",
            "severity": "HIGH",
            "resource": "//compute.googleapis.com/projects/cymbal-fintech-ai/zones/us-central1-a/instances/cym-fin-win-build01",
            "detector": "VM_THREAT_DETECTION",
        }
    ],
)

i_gce = pb.action(
    "GCE enrich compute instance",
    "GoogleCloudCompute",
    "Enrich Entities",
    defaults("GoogleCloudCompute", "Enrich Entities"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "cym-fin-win-build01",
            "EntityResult": {
                "project": "cymbal-fintech-ai",
                "zone": "us-central1-a",
                "status": "RUNNING",
                "machine_type": "n2-standard-8",
            },
        }
    ],
            scope="All hostnames",
)

i_host = pb.action(
    "CrowdStrike Falcon get Windows host info",
    "CrowdStrikeFalcon",
    "Get Host Information",
    defaults("CrowdStrikeFalcon", "Get Host Information"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "cym-fin-win-build01",
            "EntityResult": {
                "hostname": "cym-fin-win-build01",
                "os_version": "Windows Server 2022",
                "platform_name": "Windows",
                "status": "normal",
            },
        }
    ],
             scope="All hostnames",
)

q = pb.question(
    "Approve GCE cryptominer containment",
    (
        "Approve containment for GCE cryptominer compromise on cym-fin-win-build01 (cymbal-fintech-ai / us-central1-a)? "
        "CrowdStrike Falcon will network-contain the host, Google Cloud Compute will remove external IP addresses "
        "and stop the VM, Palo Alto NGFW will block mining pool IP 198.51.100.214, and SCC VMTD finding will be "
        "updated. Product steps are simulated."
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

c_extip = pb.action(
    "GCE remove external IP addresses",
    "GoogleCloudCompute",
    "Remove External IP Addresses",
    defaults("GoogleCloudCompute", "Remove External IP Addresses"),
    mock="True",
    description=SIM,
              scope="All hostnames",
)

c_stop = pb.action(
    "GCE stop compromised instance",
    "GoogleCloudCompute",
    "Stop Instance",
    defaults("GoogleCloudCompute", "Stop Instance"),
    mock="True",
    description=SIM,
             scope="All hostnames",
)

b_net = pb.block("Network block (mining pool IP)", net)

c_scc = pb.action(
    "SCC update VMTD finding",
    "GoogleSecurityCommandCenter",
    "Update Finding",
    defaults("GoogleSecurityCommandCenter", "Update Finding"),
    mock="True",
    description=SIM,
)

rec = pb.action(
    "Record cryptomining forensic and recovery checklist",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: GCE VMTD cryptomining & forensic rebuild",
        "Message": (
            "cym-fin-win-build01 (cymbal-fintech-ai / us-central1-a) network-contained in CrowdStrike Falcon, "
            "external IPs removed and VM stopped in Google Cloud Compute, mining pool IP 198.51.100.214 blocked "
            "on Palo Alto NGFW, and SCC VMTD finding updated. "
            "Manual IR & rebuild checklist: capture a forensic disk snapshot before re-imaging (WinRing0 "
            "unsigned kernel driver was loaded and Windows Event Logs were cleared via EventID 104/1102), "
            "verify XMRig CurrentVersion\\Run persistence is eradicated, rotate credentials for hao.l and build "
            "service accounts, and audit sibling hosts CYM-FIN-WEB02 and cym-fin-sql01."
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
    {"Comment": "GCE cryptominer containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_scc, i_gce, i_host, q)
pb.then(q, c_iso, 1)
pb.then(q, no, 2)
pb.chain(c_iso, c_extip, c_stop, b_net, c_scc, rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
