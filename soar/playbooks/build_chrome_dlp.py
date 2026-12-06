"""Builds 'Cymbal Chrome Enterprise DLP and Shadow AI Response' for Cymbal Bank (use cases CEP_GUS and CEP_STREAM).
Reuses the saved intake, identity containment (Workspace default branch), and close-out blocks without modifying them.
Priority 1 preempts legacy 'Chrome  Alert' (priority 2) on Cymbal Bank alerts.
Usage: build_chrome_dlp.py            saves with a placeholder trigger that matches no rule
       build_chrome_dlp.py --live     saves with the 11 rule names as the trigger"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = [
    "cymbal_bank_browser_chrome_shadow_ai_extension_exfil",
    "cymbal_bank_browser_chrome_sideloaded_extension",
    "cymbal_bank_dlp_chrome_blocked_file_transfer",
    "cymbal_bank_dlp_chrome_sensitive_paste",
    "cymbal_bank_browser_chrome_password_reuse",
    "cymbal_bank_browser_chrome_safe_browsing_user_bypass",
    "cymbal_bank_dlp_chrome_audit_low_volume_pastes",
    "cymbal_bank_dlp_chrome_egress_blocked",
    "cymbal_bank_dlp_chrome_warn_bypassed",
    "cymbal_bank_dlp_chrome_warn_shown",
    "cymbal_bank_dlp_composite_paste_egress_after_upload_declined",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Chrome Enterprise DLP and Shadow AI Response"
BY = "Cymbal Demoverse playbook"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ident, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Identity Containment",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    "Cymbal Demoverse 2026. Response to Chrome Enterprise Premium DLP violations, sensitive clipboard pastes, and Shadow AI browser extensions in Cymbal Bank. Investigates, asks an analyst to approve, then runs simulated Workspace session revocation and records Chrome Admin follow-up.",
    ["Cymbal Bank"],
    priority=1,
    rule_names=RULES if live else None,
)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Chrome DLP and Shadow AI", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action(
    "Workspace enrich user",
    "GSuite",
    "Enrich Entities",
    {},
    mock="True",
    scope="All users",
    description=SIM,
    mock_json=[
        {
            "Entity": "amal.c@cymbalbank.com",
            "EntityResult": {
                "primaryEmail": "amal.c@cymbalbank.com",
                "name": {"fullName": "Amal C."},
                "orgUnitPath": "/Cymbal Bank/Treasury and Wire Operations",
                "suspended": False,
                "isEnrolledIn2Sv": True,
                "organizations": [{"title": "Senior Treasury Analyst", "department": "Treasury and Wire Operations"}],
            },
        }
    ],
)
q = pb.question(
    "Approve containment",
    "Approve containment? Affected user Workspace sessions will be revoked and Chrome Enterprise follow-up recorded for unsanctioned extension removal and DLP review. Product steps are simulated.",
        scope="All users",
)
b2 = pb.block("Identity containment", ident)
f1 = pb.action(
    "Record Chrome follow up",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Follow up needed: Chrome Enterprise Admin",
        "Message": "Workspace sessions were revoked (simulated). Manual tasks for Chrome Enterprise administrators, which have no marketplace action: blocklist the unsanctioned AI extension ID in Google Admin Console, review the DLP rule hit and pasted/uploaded payload, and follow up with the user on sanctioned AI tools.",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
b3 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)

pb.chain(t, b1, i1, q)
pb.then(q, b2, 1)
pb.then(q, no, 2)
pb.chain(b2, f1, b3)

print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps([x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]), "| enabled", d.get("isEnabled"), "| simulated", d.get("isDebugMode"))
