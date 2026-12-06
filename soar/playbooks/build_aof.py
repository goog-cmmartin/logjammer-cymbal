"""Phase 7: the agentic probing playbook for Cymbal Fintech (use case 31, AOF). Builds no new blocks: it reuses the saved
intake, network block and close-out blocks. Okta steps are inline because the shared identity block picks its platform
from rule names that the AOF rules do not carry.
Usage: build_aof.py [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = ["cymbal_fin_web_gcplb_source_map_recon_then_api_probing", "cymbal_fin_identity_okta_metronomic_password_spray", "cymbal_fin_identity_multi_source_same_source_web_recon_and_identity_attack"]
RG = "[Alert.RuleGenerator]"; SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Agentic Probing and Password Spray Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter(); base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
def defaults(integration, action):
    acts = {x["displayName"]: x for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 300}).get("actions", [])}
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, net, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Network Block", "Cymbal Block Close Out"))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to automated probing of the customer portal and password spraying against Okta and Cognito. Checks whether any sign-in succeeded, asks an analyst to approve, then runs simulated network blocking and precautionary Okta session clearing.",
                ["Cymbal Fintech"], priority=1, rule_names=RULES if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Agentic Probing", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
lu = defaults("Okta", "List Users"); print("Okta List Users params:", lu)
i1 = pb.action("Okta check targeted accounts for a successful sign-in", "Okta", "List Users", lu, mock="True", scope="All users", description=SIM,
    mock_json=[{"finding": "No targeted account has a successful sign-in from the source addresses", "source_addresses_checked": ["104.194.150.21", "144.172.64.60", "144.172.64.99", "144.172.64.128", "167.88.172.97"],
                "accounts_targeted": 64, "failed_sign_ins": 2400, "successful_sign_ins_from_source_addresses": 0, "accounts_locked_out": 0}])
q = pb.question("Approve containment", "Approve containment? The source addresses will be blocked on the firewall and, for a password spray, Okta sessions of the targeted accounts will be cleared as a precaution. Product steps are simulated.", scope="All IP addresses")
b_net = pb.block("Network block", net)
cond, dflt = pb.condition("Did the alert include a password spray", [("Password spray", [(RG, 1, "spray"), (RG, 1, "same_source")], True)])
o1 = pb.action("Okta clear sessions of targeted accounts", "Okta", "Clear Okta User Session", {"User IDs Or Logins": "", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
o2 = pb.action("Record Okta precaution", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Okta", "Message": "Okta sessions cleared for the targeted accounts as a precaution. No sign-in from the source addresses succeeded. This step was simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
follow = pb.action("Record follow up", "Siemplify", "Add General Insight", {"Title": "Follow up needed: the agent changes address when blocked", "Message": "Blocking by address is temporary. In this activity a replacement address appeared within minutes of a block, and each spray burst used a new user agent. Watch for the same behaviour from new addresses. Manual tasks for the portal owners: remove public source maps and API documents, rate limit the password reset and username check routes, and tighten sign-up and recovery limits on the Cognito user pool. No marketplace action exists for these.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
b_close = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, i1, q)
pb.then(q, b_net, 1); pb.then(q, no, 2); pb.then(b_net, cond)
pb.then(cond, o1, 1); pb.chain(o1, o2, follow); pb.then(cond, follow, dflt)
pb.then(follow, b_close)
print("SAVED", json.dumps(c.save(a, pb)))
