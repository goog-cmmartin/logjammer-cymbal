"""Phase 6: the business email compromise and fraud playbook for Cymbal Bank. Builds no new blocks: it reuses the saved
intake, identity containment (Workspace branch) and close-out blocks.
Usage: build_bec.py --save [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = ["cymbal_bank_fraud_gmail_executive_impersonation_and_forwarding_rule", "cymbal_bank_fraud_workspace_message_recall_and_alert_center_evasion", "cymbal_bank_fraud_gcp_unauthorized_swift_wire_settlement_change"]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Business Email Compromise and Fraud Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter(); base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
def defaults(integration, action):
    acts = {x["displayName"]: x for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 300}).get("actions", [])}
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ident, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Identity Containment", "Cymbal Block Close Out"))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to executive impersonation and payment fraud. Investigates, asks an analyst to approve, then runs simulated session revocation and asks treasury to hold the payment.",
                ["Cymbal Bank"], priority=1, rule_names=RULES if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Payment Fraud", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action("Workspace enrich user", "GSuite", "Enrich Entities", {}, mock="True", scope="All users", description=SIM,
    mock_json=[{"Entity": "bola.e@bank.cymbalgroup.com", "EntityResult": {"primaryEmail": "bola.e@bank.cymbalgroup.com", "name": {"fullName": "Bola E."}, "orgUnitPath": "/Cymbal Bank/Wealth & Treasury Operations", "suspended": False, "isEnrolledIn2Sv": True,
                                                                              "relations": [{"type": "manager", "value": "amal.c@bank.cymbalgroup.com"}], "organizations": [{"title": "Senior Treasury Analyst", "department": "Wealth & Treasury Operations"}]}}])
q = pb.question("Approve containment and payment hold", "Approve containment of the affected mailbox and a payment hold request to treasury? Product steps are simulated.", scope="All users")
b2 = pb.block("Identity containment", ident)
mail = defaults("EmailV2", "Send Email")
mail.update({"Recipients": "amal.c@bank.cymbalgroup.com", "Subject": "Urgent: hold the wire settlement pending security review", "Content": "The security team has found signs of executive impersonation and an unauthorised change to a wire settlement record. Please hold the settlement and call the security operations centre to confirm before release. Do not reply to the original email thread."})
n1 = pb.action("Ask treasury to hold the payment", "EmailV2", "Send Email", mail, mock="True", description=SIM)
f1 = pb.action("Record follow up", "Siemplify", "Add General Insight", {"Title": "Follow up needed: payment hold and mailbox clean up", "Message": "Confirm the payment hold with treasury by phone. Remove the external forwarding rule from the mailbox and revoke the third party mail app. No marketplace action exists for the last two, so they are manual tasks. The email to treasury was simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
b3 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, i1, q)
pb.then(q, b2, 1); pb.then(q, no, 2); pb.chain(b2, n1, f1, b3)
print("SAVED", json.dumps(c.save(a, pb)))
