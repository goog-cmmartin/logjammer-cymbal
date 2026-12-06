"""Google Workspace Admin Takeover and DLP Response playbook for Cymbal Group HQ (WORKSPACE).
Modernizes the legacy Workspace playbook into the Cymbal category using GSuite actions
plus shared intake, identity containment, and close-out blocks.
Usage: build_workspace.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

WORKSPACE_RULES = [
    "cymbal_hq_identity_workspace_admin_role_escalation_and_domain_trust",
    "cymbal_hq_identity_workspace_auth_downgrade_and_external_forwarding",
    "cymbal_hq_dlp_workspace_drive_label_removal_and_external_exfil",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Google Workspace Admin Takeover and DLP Response"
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
    (
        "Cymbal Demoverse 2026. Response to Google Workspace admin role escalation (_SEED_ADMIN_ROLE / "
        "_SERVICE_ADMIN_ROLE), external trusted-domain or SAML SP tampering, 2SV/OAuth allowlist downgrade "
        "with out-of-domain email forwarding, and Sensitive Drive label removal + external exfiltration in "
        "Cymbal Group HQ. Enriches user privileges and admin/Drive activity via GSuite, prompts analyst "
        "approval, then revokes Workspace sessions, runs identity containment, and logs Workspace recovery steps."
    ),
    ["Cymbal Group HQ"],
    priority=1,
    rule_names=WORKSPACE_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal Workspace Security", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_priv = pb.action(
    "GSuite list user privileges",
    "GSuite",
    "List User Privileges",
    defaults("GSuite", "List User Privileges"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "izumi.l@cymbalgroup.com",
            "EntityResult": {
                "roles": ["_SEED_ADMIN_ROLE", "_SERVICE_ADMIN_ROLE"],
                "trusted_domains_added": ["my-own-personal-domain.com"],
                "two_step_verification": "disabled",
            },
        }
    ],
             scope="All users",
)

i_act = pb.action(
    "GSuite search admin and Drive activity",
    "GSuite",
    "Search User Activity Events",
    {"Application Name": "drive"},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "izumi.l@cymbalgroup.com",
            "EntityResult": [
                {
                    "ipAddress": "198.51.100.142",
                    "event": "change_user_access",
                    "target_recipient": "exfil-operator-ff7802@my-own-personal-domain.com",
                    "documents": [
                        "Project_Northstar_MA_Target_Valuation_FF7802.xlsx",
                        "Cymbal_Board_Audit_Committee_Deck_Q4_FF7802.pptx",
                        "Cymbal_Merger_Regulatory_Filing_Draft_FF7802_v1.docx",
                    ],
                }
            ],
        }
    ],
            scope="All users",
)

q = pb.question(
    "Approve Workspace containment",
    (
        "Approve containment for Google Workspace admin/DLP incident in Cymbal Group HQ? "
        "Active Workspace sessions will be revoked (GSuite), compromised identities contained (Okta/AD), "
        "and a Workspace Admin/DLP recovery checklist logged for external shares and domain trust rollback. "
        "Product steps are simulated."
    ),
        scope="All users",
)

c_rev = pb.action(
    "GSuite revoke user session",
    "GSuite",
    "Revoke User Session",
    defaults("GSuite", "Revoke User Session"),
    mock="True",
    description=SIM,
            scope="All users",
)

b_ident = pb.block("Identity containment (Workspace and Okta)", ident)

rec = pb.action(
    "Record Workspace admin and DLP recovery checklist",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: Google Workspace Admin & DLP recovery",
        "Message": (
            "Active Google Workspace sessions revoked and identity containment executed for compromised "
            "Cymbal Group HQ accounts. "
            "Workspace Super Admin manual recovery checklist: revoke unauthorized _SEED_ADMIN_ROLE / "
            "_SERVICE_ADMIN_ROLE grants, remove untrusted domains (my-own-personal-domain.com) and rogue "
            "SAML2 service providers, re-enable 2SV and OAuth app allowlists, delete out-of-domain Gmail "
            "forwarding rules, revoke external Drive shares to exfil-operator-ff7802@my-own-personal-domain.com, "
            "and restore Sensitive classification labels on M&A and Board documents."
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
    {"Comment": "Google Workspace containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_priv, i_act, q)
pb.then(q, c_rev, 1)
pb.then(q, no, 2)
pb.chain(c_rev, b_ident, rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
