"""The Okta identity attack playbook for Cymbal Group HQ (use case OKTA). Builds no new blocks: it reuses the saved intake,
network block and close-out blocks. Okta steps are inline because the shared identity block's Okta text describes the SaaS
use case. Touches no other playbook: remove_existing only targets this playbook's own name.
Usage: build_okta_identity.py            saves with a placeholder trigger that matches no rule
       build_okta_identity.py --live     saves with the four rule names as the trigger"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = ["cymbal_hq_identity_okta_password_spray_and_credential_stuffing",
         "cymbal_hq_identity_okta_mfa_push_fatigue_and_suspicious_activity_report",
         "cymbal_hq_identity_okta_session_cookie_hijack_then_api_token_created",
         "cymbal_hq_identity_okta_helpdesk_vishing_mfa_reset_then_new_factor"]
RG = "[Alert.RuleGenerator]"; SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Okta Identity Attack Response"
BY = "Cymbal Demoverse playbook"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter(); base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
def defaults(integration, action):
    acts = {x["displayName"]: x for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 300}).get("actions", [])}
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, net, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage Conditional", "Cymbal Block Network Block", "Cymbal Block Close Out"))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to attacks on Okta identities at Cymbal Group HQ: password spraying, MFA push fatigue, session cookie hijack and help desk vishing. Investigates, asks an analyst to approve, then runs simulated containment.",
                ["Cymbal Group HQ"], priority=1, rule_names=RULES if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Okta Identity Attack", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
cond, dflt = pb.condition("Is this a password spray", [("Password spray", [(RG, 1, "spray")], True)])

# ---- spray path: no account is known to be compromised, so block the source and clear sessions as a precaution
lu = defaults("Okta", "List Users"); print("Okta List Users params:", lu)
s1 = pb.action("Okta check targeted accounts for a successful sign-in", "Okta", "List Users", lu, mock="True", scope="All users", description=SIM,
               mock_json=[{"finding": "No targeted account has a successful sign-in from the source address", "successful_sign_ins_from_source_address": 0, "accounts_locked_out": 0}])
sq = pb.question("Approve source block", "Approve containment? The source address will be blocked on the firewall and Okta sessions of the targeted accounts will be cleared as a precaution. Product steps are simulated.", scope="All IP addresses")
s_net = pb.block("Network block", net)
s2 = pb.action("Okta clear sessions of targeted accounts", "Okta", "Clear Okta User Session", {"User IDs Or Logins": "", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
s3 = pb.action("Record spray containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Okta password spray", "Message": "The source address was blocked and Okta sessions were cleared for the targeted accounts as a precaution. No sign-in from the source address succeeded. These steps were simulated. Follow up: confirm the targeted accounts have MFA enrolled and watch for the same pattern from a new address.", "Triggered By": BY}, skip_on_failure=True)

# ---- account path: push fatigue, session cookie hijack, help desk vishing. One account is treated as compromised
k1 = pb.action("Okta get user", "Okta", "Get User", {}, mock="True", scope="All users", description=SIM,
               mock_json=[{"finding": "Account is active. Recent session and factor changes need review", "status": "ACTIVE"}])
kq = pb.question("Approve account containment", "Approve containment of the affected account? Okta sessions will be cleared and the password reset. Product steps are simulated.", scope="All users")
k2 = pb.action("Okta clear user sessions", "Okta", "Clear Okta User Session", {"User IDs Or Logins": "", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
k3 = pb.action("Okta reset password", "Okta", "Reset Password", {"User IDs Or Logins": "", "Send Email": "false", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
k4 = pb.action("Record account containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Okta account", "Message": "Okta sessions were cleared and the password reset for the affected account. These steps were simulated. Manual tasks for the Okta administrators, which have no marketplace action: revoke any API token created during the activity, remove MFA factors enrolled during the activity, and confirm any help desk reset with the user through a known contact.", "Triggered By": BY}, skip_on_failure=True)

b_close = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)

# ---- one prompt per case and containment type (repeat_containment_plan.md, stage 1)
# No Lock Playbook step: it waits for every playbook on the previous alert to complete, and in mixed cases that alert often
# holds a failed or paused run of another playbook, so the lock never releases. The "requested" key written before the question
# is what stops a second prompt. Two alerts a second apart could in theory both read an empty key and both ask.
def once_per_case(tag, key, what):
    """Returns (first step, ask-path entry setter, approved setter, declined setter) for one containment type."""
    get = pb.action(f"Check earlier {tag} decision", "Tools", "Get Context Value", {"Scope": "Case", "Key": key}, skip_on_failure=True)
    res = f"[Check earlier {tag} decision.ScriptResult]"
    cnd, d = pb.condition(f"Was {tag} containment already raised in this case", [("Already raised", [(res, 1, "requested"), (res, 1, "approved"), (res, 1, "declined")], True)])
    skip = pb.action(f"Record {tag} containment already raised", "Siemplify", "Add General Insight", {"Title": "No new approval requested", "Message": f"{what} was already raised on an earlier alert in this case, so the analyst is not asked again. Recorded decision: {res}. Check that the targets of this alert match the earlier one.", "Triggered By": BY}, skip_on_failure=True)
    req = pb.action(f"Record {tag} approval requested", "Tools", "Set Context Value", {"Value": "requested", "Key": key, "Scope": "Case"}, skip_on_failure=True)
    app = pb.action(f"Record {tag} containment approved", "Tools", "Set Context Value", {"Value": "approved", "Key": key, "Scope": "Case"}, skip_on_failure=True)
    dec = pb.action(f"Record {tag} containment declined", "Tools", "Set Context Value", {"Value": "declined", "Key": key, "Scope": "Case"}, skip_on_failure=True)
    pb.then(get, cnd); pb.then(cnd, skip, 1); pb.then(cnd, req, d)
    return get, req, app, dec

def once_per_entity_in_case(tag, key, scope, what):
    """Per-target gate within a case using a Case-scoped context list + Tools/Search Text (comma-split regex overlap)."""
    get = pb.action(f"Check earlier {tag} users", "Tools", "Get Context Value", {"Scope": "Case", "Key": key}, skip_on_failure=True)
    users_res = f"[Check earlier {tag} users.ScriptResult]"
    chk = pb.action(
        f"Match current {tag} users against earlier decisions",
        "Tools",
        "Search Text",
        {"Text": users_res, "Search For": "", "Search For Regex": "[Entity.Identifier]", "Case Sensitive": "false"},
        scope=scope,
        skip_on_failure=True,
    )
    hit = f"[Match current {tag} users against earlier decisions.ScriptResult]"
    cnd, d = pb.condition(f"Was {tag} containment already raised for this user", [("Already raised", [(hit, 0, "true")], True)])
    skip = pb.action(
        f"Record {tag} containment already raised",
        "Siemplify",
        "Add General Insight",
        {
            "Title": "No new approval requested",
            "Message": f"{what} was already raised for this user on an earlier alert in this case, so the analyst is not asked again. Users already raised in this case: {users_res}.",
            "Triggered By": BY,
        },
        skip_on_failure=True,
    )
    req = pb.action(
        f"Record {tag} approval requested",
        "Tools",
        "Append to Context Value",
        {"Scope": "Case", "Key": key, "Value": "[Entity.Identifier]", "Delimiter": ","},
        scope=scope,
        skip_on_failure=True,
    )
    app = pb.action(f"Record {tag} containment approved", "Tools", "Set Context Value", {"Value": "approved", "Key": f"{key}_last_decision", "Scope": "Case"}, skip_on_failure=True)
    dec = pb.action(f"Record {tag} containment declined", "Tools", "Set Context Value", {"Value": "declined", "Key": f"{key}_last_decision", "Scope": "Case"}, skip_on_failure=True)
    pb.chain(get, chk, cnd)
    pb.then(cnd, skip, 1)
    pb.then(cnd, req, d)
    return get, req, app, dec

s_lock, s_req, s_app, s_dec = once_per_case("source", "cymbal_contained_source", "Blocking the source address")
k_lock, k_req, k_app, k_dec = once_per_entity_in_case("account", "cymbal_account_users", "All users", "Containment of the affected account")

pb.chain(t, b1, cond)
pb.then(cond, s1, 1); pb.then(s1, s_lock); pb.then(s_req, sq); pb.then(sq, s_app, 1); pb.then(sq, s_dec, 2); pb.then(s_dec, no); pb.chain(s_app, s_net, s2, s3, b_close)
pb.then(cond, k1, dflt); pb.then(k1, k_lock); pb.then(k_req, kq); pb.then(kq, k_app, 1); pb.then(kq, k_dec, 2); pb.then(k_dec, no); pb.chain(k_app, k2, k3, k4, b_close)
print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps([x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]), "| enabled", d.get("isEnabled"), "| simulated", d.get("isDebugMode"))
