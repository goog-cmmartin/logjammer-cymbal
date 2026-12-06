"""Builds 'Cymbal Bank Endpoint and Hybrid Identity Response' for Cymbal Bank and Cymbal Group HQ
(use cases EDR_DETECTION, AZURE_ADMIN_COMPROMISE, IMPOSSIBLE_TRAVEL, and SUSPECTED_COMPROMISED_USER).
Reuses the saved intake, identity containment, endpoint containment, network block, and close-out blocks without modifying them.
Usage: build_hybrid_endpoint.py            saves with a placeholder trigger that matches no rule
       build_hybrid_endpoint.py --live     saves with the 11 rule names as the trigger"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = [
    "cymbal_bank_endpoint_crowdstrike_excel_spawned_downloaded_executable",
    "cymbal_bank_endpoint_crowdstrike_macro_dropper_chrome_credential_access",
    "cymbal_bank_endpoint_multi_source_endpoint_to_gcp_rogue_service_account",
    "cymbal_hq_endpoint_edr_tar_archive_staging_and_curl_exfil",
    "cymbal_hq_identity_azure_entra_mfa_fatigue_then_nsg_modification",
    "cymbal_hq_identity_azure_hybrid_admin_compromise_composite",
    "cymbal_hq_identity_workspace_impossible_travel_oauth_then_drive_exfil",
    "cymbal_hq_identity_workspace_impossible_travel_sso",
    "cymbal_bank_browser_workspace_malware_file_download",
    "cymbal_bank_identity_multi_source_workspace_login_to_chrome_killchain",
    "cymbal_bank_identity_workspace_suspicious_login_then_drive_mass_download",
]
RG = "[Alert.RuleGenerator]"
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Bank Endpoint and Hybrid Identity Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, ident, ep, nb, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Identity Containment",
        "Cymbal Block Endpoint Containment",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    "Cymbal Demoverse 2026. Response to endpoint malware/EDR detections, Azure hybrid admin compromise, impossible travel, and compromised Workspace/Chrome users in Cymbal Bank and Cymbal Group HQ. Investigates, asks an analyst to approve, then runs simulated identity, endpoint, and network containment.",
    ["Cymbal Bank", "Cymbal Group HQ"],
    priority=1,
    rule_names=RULES if live else None,
)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Hybrid Identity and Endpoint", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)

cond_inv, dflt_inv = pb.condition(
    "Is this an endpoint or identity alert",
    [("Endpoint EDR", [(RG, 1, "endpoint"), (RG, 1, "edr"), (RG, 1, "crowdstrike")], True)],
)
i_ep = pb.action(
    "Defender list machine logon users",
    "MicrosoftDefenderATP",
    "Get Machine Logon Users",
    {},
    mock="True",
    description=SIM,
    mock_json=[{"Entity": "CYM-BNK-WS-014", "EntityResult": [{"accountName": "dana.h", "logonTypes": "Interactive", "isDomainAdmin": False}]}],
           scope="All hostnames",
)
i_id = pb.action(
    "Workspace enrich user",
    "GSuite",
    "Enrich Entities",
    {},
    mock="True",
    scope="All users",
    description=SIM,
    mock_json=[{"Entity": "dana.h@cymbalbank.com", "EntityResult": {"primaryEmail": "dana.h@cymbalbank.com", "name": {"fullName": "Dana H."}, "suspended": False, "isEnrolledIn2Sv": True}}],
)

q = pb.question(
    "Approve containment",
    "Approve containment? Affected user accounts will be contained in Entra ID or Workspace, and endpoint alerts will trigger simulated host isolation and network blocking. Product steps are simulated.",
        scope="All users",
)
b_id = pb.block("Identity containment", ident)
cond_ep, dflt_ep = pb.condition(
    "Does the alert involve an endpoint",
    [("Endpoint involved", [(RG, 1, "endpoint"), (RG, 1, "edr"), (RG, 1, "crowdstrike")], True)],
)
b_ep = pb.block("Endpoint containment", ep)
b_nb = pb.block("Network block", nb)
b_close = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)

pb.chain(t, b1, cond_inv)
pb.then(cond_inv, i_ep, 1)
pb.then(i_ep, q)
pb.then(cond_inv, i_id, dflt_inv)
pb.then(i_id, q)
pb.then(q, b_id, 1)
pb.then(q, no, 2)
pb.then(b_id, cond_ep)
pb.then(cond_ep, b_ep, 1)
pb.chain(b_ep, b_nb, b_close)
pb.then(cond_ep, b_close, dflt_ep)

print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps([x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]), "| enabled", d.get("isEnabled"), "| simulated", d.get("isDebugMode"))
