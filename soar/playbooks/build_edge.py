"""Phase 4: the edge and perimeter intrusion playbook for Cymbal Bank. Builds no new blocks: it reuses the saved intake,
network block, cloud identity containment and close-out blocks.
Usage: build_edge.py --save [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

DEVICE_RULES = ["cymbal_bank_edge_fortigate_external_admin_console_and_account_creation", "cymbal_bank_edge_fortigate_ips_exploit_then_new_vpn_user_tunnel", "cymbal_bank_edge_paloalto_vpn_pool_internal_sweep_and_c2"]
APPLIANCE_RULES = ["cymbal_bank_edge_auditd_webshell_drop_and_metadata_token_theft", "cymbal_bank_edge_gcp_foothold_dormant_sa_key_creation", "cymbal_bank_edge_gcp_foothold_unrotated_sa_key_reentry_and_ssh_persistence"]
RG = "[Alert.RuleGenerator]"; SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Edge and Perimeter Intrusion Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter(); base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
def defaults(integration, action):
    """Parameter names and default values from the action definition on the tenant."""
    acts = {x["displayName"]: x for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 300}).get("actions", [])}
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, net, cloud, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Network Block", "Cymbal Block Cloud Identity Containment", "Cymbal Block Close Out"))
APPLIANCE = [(RG, 1, "webshell"), (RG, 1, "foothold")]

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to intrusion through an internet edge firewall or edge appliance. Investigates, asks an analyst to approve, then runs simulated network blocking and, for the appliance, service account containment.",
                ["Cymbal Bank"], priority=1, rule_names=(DEVICE_RULES + APPLIANCE_RULES) if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Edge Intrusion", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
cond, dflt = pb.condition("Which edge system to investigate", [("Edge appliance", APPLIANCE, True)])
lag = defaults("Fortigate", "List Address Groups"); print("FortiGate List Address Groups params:", lag)
i_fw = pb.action("FortiGate list address groups", "Fortigate", "List Address Groups", lag, mock="True", description=SIM,
    mock_json=[{"name": "Cymbal-SOAR-Blocked-Addresses", "type": "default", "category": "default", "member": [], "comment": "Addresses blocked by SOAR playbooks"},
               {"name": "SSLVPN_TUNNEL_ADDR1", "type": "default", "category": "default", "member": [{"name": "SSLVPN_TUNNEL_POOL"}], "comment": "SSL-VPN client pool 10.110.250.0/24"}])
i_app = pb.action("Get policy of appliance service account", "GoogleCloudIAM", "Get Service Account IAM Policy", {}, mock="True", description=SIM,
    mock_json=[{"Entity": "918273645011-compute@developer.gserviceaccount.com", "EntityResult": {"bindings": [{"role": "roles/iam.serviceAccountKeyAdmin", "members": ["user:mahan.a@bank.cymbalgroup.com"]}]}}])
q = pb.question("Approve containment", "Approve containment? External addresses will be blocked on the firewalls. Product steps are simulated.", scope="All IP addresses")
cond2, dflt2 = pb.condition("Which containment applies", [("Edge appliance", APPLIANCE, True)])
b_cloud = pb.block("Cloud identity containment", cloud)
tags = defaults("GoogleCloudCompute", "Add Network Tags"); tags["Network Tags"] = "soar-quarantine"
quarantine = pb.action("Quarantine appliance instance", "GoogleCloudCompute", "Add Network Tags", tags, mock="True", scope="All hostnames", description=SIM)
follow = pb.action("Record firewall follow up", "Siemplify", "Add General Insight", {"Title": "Follow up needed on the edge firewall", "Message": "Remove the administrator and VPN accounts created during the intrusion and review the firewall configuration. No marketplace action exists for this, so it is a manual task for the firewall owner.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
b_net = pb.block("Network block", net)
b_close = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, cond)
pb.then(cond, i_app, 1); pb.then(i_app, q); pb.then(cond, i_fw, dflt); pb.then(i_fw, q)
pb.then(q, cond2, 1); pb.then(q, no, 2)
pb.then(cond2, b_cloud, 1); pb.chain(b_cloud, quarantine, b_net); pb.then(cond2, follow, dflt2); pb.then(follow, b_net)
pb.then(b_net, b_close)
print("SAVED", json.dumps(c.save(a, pb)))
