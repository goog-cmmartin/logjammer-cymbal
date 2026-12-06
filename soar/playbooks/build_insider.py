"""Phase 5: the insider and data loss playbook for Cymbal Fintech. Builds no new blocks: it reuses the saved intake,
identity containment (Workspace branch) and close-out blocks.
Usage: build_insider.py --save [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = ["cymbal_fin_insider_workspace_departing_user_bulk_data_movement", "cymbal_fin_insider_workday_resignation_then_hr_data_access", "cymbal_fin_insider_multi_source_notice_period_exfil"]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Insider and Data Loss Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter(); base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
def defaults(integration, action):
    acts = {x["displayName"]: x for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 300}).get("actions", [])}
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ident, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Identity Containment", "Cymbal Block Close Out"))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to a departing employee moving data out. Investigates, asks an analyst to approve, then runs simulated session revocation and notifies the manager.",
                ["Cymbal Fintech"], priority=1, rule_names=RULES if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Insider", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action("Workspace enrich user", "GSuite", "Enrich Entities", {}, mock="True", scope="All users", description=SIM,
    mock_json=[{"Entity": "ariel.e@cymbal.dev", "EntityResult": {"primaryEmail": "ariel.e@cymbal.dev", "name": {"fullName": "Ariel E."}, "orgUnitPath": "/Cymbal Fintech/Applied AI & Agent Platform", "suspended": False, "isEnrolledIn2Sv": True,
                                                                     "relations": [{"type": "manager", "value": "taylor.j@cymbal.dev"}], "organizations": [{"title": "Staff ML & GenAI Engineer", "department": "Applied AI & Agent Platform"}]}}])
q = pb.question("Approve containment", "Approve containment of the departing user? Workspace sessions will be revoked and the manager notified. Product steps are simulated.", scope="All users")
b2 = pb.block("Identity containment", ident)
mail = defaults("EmailV2", "Send Email"); print("EmailV2 Send Email params:", list(mail))
mail.update({"Recipients": "taylor.j@cymbal.dev", "Subject": "Security notice: data movement by a departing team member", "Content": "The security team has contained an account in your team after data movement during a notice period. Please contact the security operations centre before discussing this with the employee."})
n1 = pb.action("Notify manager", "EmailV2", "Send Email", mail, mock="True", description=SIM)
f1 = pb.action("Record follow up", "Siemplify", "Add General Insight", {"Title": "Follow up needed with application owners", "Message": "Revoke the personal access token in GitHub, remove the external sharing on the Drive files, and inform HR through Workday. No marketplace action exists for these, so they are manual tasks. The manager notification was simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
b3 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, i1, q)
pb.then(q, b2, 1); pb.then(q, no, 2); pb.chain(b2, n1, f1, b3)
print("SAVED", json.dumps(c.save(a, pb)))
