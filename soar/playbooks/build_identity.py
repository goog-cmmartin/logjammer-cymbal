"""Phase 1 of the Cymbal playbook build: three shared blocks and the identity account takeover playbook.
Usage: build_identity.py            writes payloads locally only
       build_identity.py --save     saves to your-gcp-project-id (trigger stays on a rule name that does not exist until --live)
       build_identity.py --save --live   same, with the real rule-name trigger
"""
import json, sys
import cymbal_pb as c

M365_RULES = ["cymbal_hq_identity_m365_token_theft_then_mfa_registration", "cymbal_hq_identity_m365_inbox_rule_concealment_and_external_forwarding", "cymbal_hq_identity_m365_account_takeover_to_sharepoint_exfil"]
SAAS_RULES = ["cymbal_hq_saas_okta_session_from_new_network_then_app_access", "cymbal_hq_saas_salesforce_connected_app_bulk_api_export", "cymbal_hq_saas_slack_bulk_file_download_after_new_ip_login"]
RG = "[Alert.RuleGenerator]"
SIM = "Simulated step. No call was made to the product."

# ---------------------------------------------------------------- block 1: intake and triage
intake = c.Playbook("Cymbal Block Intake and Triage", "Cymbal Demoverse 2026 shared block. Moves the case to Assessment, runs the Triage and Investigation Agent, and records that containment steps are simulated.", c.CYMBAL_ENVS, kind="NESTED")
i1 = intake.action("Move case to Assessment", "Siemplify", "Change Case Stage", {"Stage": "Assessment"}, skip_on_failure=True)
i2 = intake.action("Run Triage and Investigation Agent", "GoogleSecOpsAiAgents", "Triage and Investigation Agent", {}, skip_on_failure=True)
i3 = intake.action("Record playbook start", "Siemplify", "Add General Insight", {"Title": "Cymbal response playbook started", "Message": "Automated intake finished for [Alert.RuleGenerator] in [Environment.Name]. Containment steps in this playbook are simulated and make no change in the source product.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
intake.chain(i1, i2, i3, intake.output())

# ---------------------------------------------------------------- block 2: identity containment
ident = c.Playbook("Cymbal Block Identity Containment", "Cymbal Demoverse 2026 shared block. Contains a user account in Microsoft Entra ID, Okta, or Google Workspace, chosen from the detection rule. All product steps are simulated.", c.CYMBAL_ENVS, kind="NESTED")
cond, dflt = ident.condition("Which identity platform", [("Microsoft 365", [(RG, 1, "m365"), (RG, 1, "azure")], True), ("Okta and SaaS", [(RG, 1, "saas"), (RG, 1, "okta")], True)])
e1 = ident.action("Entra ID revoke user sessions", "AzureActiveDirectory", "Revoke User Session", {}, mock="True", scope="All users", description=SIM)
e2 = ident.action("Entra ID disable account", "AzureActiveDirectory", "Disable Account", {}, mock="True", scope="All users", description=SIM)
e3 = ident.action("Remove malicious inbox rules", "MicrosoftGraphMail", "Delete Inbox Rules", {"Mailboxes": "Default Mailbox", "Rule Name": ".", "How many mailboxes to process in a single batch": "25"}, mock="True", scope="All users", description=SIM)
e4 = ident.action("Record Entra ID containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Microsoft 365", "Message": "Sessions revoked and account disabled in Microsoft Entra ID. Inbox rules removed from the mailbox. These steps were simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
o1 = ident.action("Okta clear user sessions", "Okta", "Clear Okta User Session", {"User IDs Or Logins": "", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
o2 = ident.action("Okta reset password", "Okta", "Reset Password", {"User IDs Or Logins": "", "Send Email": "false", "Also Run On Scope": "true"}, mock="True", scope="All users", description=SIM)
o3 = ident.action("Record Okta containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Okta", "Message": "Okta sessions cleared and password reset for the affected user. These steps were simulated. Revoking the Salesforce connected app and the Slack sessions has no marketplace action and needs the application owners.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
g1 = ident.action("Workspace revoke user sessions", "GSuite", "Revoke User Session", {"User Email Addresses": ""}, mock="True", scope="All users", description=SIM)
g2 = ident.action("Record Workspace containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Google Workspace", "Message": "Google Workspace sessions revoked for the affected user. This step was simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
out = ident.output()
ident.then(cond, e1, 1); ident.chain(e1, e2, e3, e4, out)
ident.then(cond, o1, 2); ident.chain(o1, o2, o3, out)
ident.then(cond, g1, dflt); ident.chain(g1, g2, out)

# ---------------------------------------------------------------- block 3: close out
close = c.Playbook("Cymbal Block Close Out", "Cymbal Demoverse 2026 shared block. Writes the Gemini case summary, tags the case as contained, and moves it to Incident.", c.CYMBAL_ENVS, kind="NESTED")
c1 = close.action("Write Gemini case summary", "Siemplify", "Create Gemini Case Summary", {}, skip_on_failure=True)
c2 = close.action("Tag case as contained", "Siemplify", "Case Tag", {"Tag": "Cymbal Simulated Containment", "Delimiter": ""}, skip_on_failure=True)
c3 = close.action("Move case to Incident", "Siemplify", "Change Case Stage", {"Stage": "Incident"}, skip_on_failure=True)
close.chain(c1, c2, c3, close.output())

# ---------------------------------------------------------------- playbook: identity account takeover response
def build_playbook(live):
    pb = c.Playbook("Cymbal Identity Account Takeover Response", "Cymbal Demoverse 2026. Response to account takeover in Microsoft 365 or in Okta with Salesforce and Slack. Investigates, asks an analyst to approve, then runs simulated containment.",
                    ["Cymbal Group HQ"], priority=1, rule_names=(M365_RULES + SAAS_RULES) if live else None)
    t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Identity Account Takeover", "Delimiter": ""}, skip_on_failure=True)
    b1 = pb.block("Intake and triage", intake)
    cond, dflt = pb.condition("Which platform to investigate", [("Microsoft 365", [(RG, 1, "m365")], True)])
    m1 = pb.action("Entra ID enrich user", "AzureActiveDirectory", "Enrich User", {}, mock="True", scope="All users", description=SIM,
                   mock_json=[{"Entity": "raha.d@cymbalgroup.com", "EntityResult": {"displayName": "Raha D.", "accountEnabled": True, "department": "People & Legal", "jobTitle": "Director, People & Legal", "lastPasswordChangeDateTime": "2026-09-02T08:14:11Z", "country": "US"}}])
    m2 = pb.action("List mailbox inbox rules", "MicrosoftGraphMail", "List Rules", {"Mailboxes": "Default Mailbox", "Rule Name": "", "Limit": "20"}, mock="True", scope="All users", description=SIM,
                   mock_json=[{"mailbox": "raha.d@cymbalgroup.com", "rules": [{"displayName": ".", "isEnabled": True, "actions": {"moveToFolder": "RSS Feeds", "markAsRead": True}},
                                                                                {"displayName": "..", "isEnabled": True, "actions": {"forwardTo": [{"emailAddress": {"address": "baklavainthebalkans@gmail.com"}}]}}]}])
    k1 = pb.action("Okta get user", "Okta", "Get User", {}, mock="True", scope="All users", description=SIM,
                   mock_json=[{"Entity": "lucian.v@cymbalgroup.com", "EntityResult": {"status": "ACTIVE", "profile": {"login": "lucian.v@cymbalgroup.com", "title": "Account Director"}, "lastLogin": "2026-11-16T20:41:07Z"}}])
    q = pb.question("Approve containment", "Approve containment of the affected account? Sessions will be revoked and the account locked. Product steps are simulated.", scope="All users")
    b2 = pb.block("Identity containment", ident)
    b3 = pb.block("Close out", close)
    no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
    pb.chain(t, b1, cond)
    pb.then(cond, m1, 1); pb.chain(m1, m2, q)
    pb.then(cond, k1, dflt); pb.then(k1, q)
    pb.then(q, b2, 1); pb.then(b2, b3); pb.then(q, no, 2)
    return pb

if __name__ == "__main__":
    live = "--live" in sys.argv
    print("built blocks:", [(p.name, len(p.steps), len(p.rel)) for p in (intake, ident, close)])
    if "--save" not in sys.argv:
        pb = build_playbook(live); print("built playbook:", pb.name, len(pb.steps), len(pb.rel)); sys.exit()
    from adapters.google_secops import GoogleSecOpsAdapter
    a = GoogleSecOpsAdapter(); res = []
    print("removed:", c.remove_existing(a, ["Cymbal Identity Account Takeover Response"]), c.remove_existing(a, [p.name for p in (intake, ident, close)]))
    for p in (intake, ident, close): r = c.save(a, p); res.append(r); print("SAVED", json.dumps(r))
    pb = build_playbook(live); r = c.save(a, pb); res.append(r); print("SAVED", json.dumps(r))
    json.dump(res, open(f"{c.HERE}/identity_saved.json", "w"), indent=1)
