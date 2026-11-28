"""Phase 2: cloud identity containment block and the cloud and non-human identity playbook. Reuses the saved intake,
identity containment and close-out blocks without rebuilding them.
Usage: build_cloud.py --save [--live]"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

AGENT_RULES = ["cymbal_fin_ai_agent_modelarmor_prompt_injection_then_out_of_scope_api_calls", "cymbal_fin_ai_agent_gcp_impersonation_then_cross_project_bigquery_read", "cymbal_fin_ai_agent_gcp_service_account_key_created_then_used_externally"]
SUPPLY_RULES = ["cymbal_fin_supply_chain_workspace_oauth_grant_then_drive_exfil", "cymbal_fin_supply_chain_github_oauth_repo_dump_and_secret_bypass", "cymbal_fin_supply_chain_gcp_cicd_secret_manager_harvest"]
RG = "[Alert.RuleGenerator]"; SIM = "Simulated step. No call was made to the product."
BLOCK, PLAYBOOK = "Cymbal Block Cloud Identity Containment", "Cymbal Cloud and Non Human Identity Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]), c.remove_existing(a, [BLOCK]))
intake, ident, close = (c.SavedBlock(a, n) for n in ("Cymbal Block Intake and Triage", "Cymbal Block Identity Containment", "Cymbal Block Close Out"))

cloud = c.Playbook(BLOCK, "Cymbal Demoverse 2026 shared block. Contains a Google Cloud service account: disables it, rotates its keys, and removes token creator grants. All product steps are simulated.", c.CYMBAL_ENVS, kind="NESTED")
k1 = cloud.action("Disable service account", "GoogleCloudIAM", "Disable Service Account", {}, mock="True", description=SIM)
k2 = cloud.action("Rotate service account keys", "GoogleCloudIAM", "Rotate Service Account Keys", {"Service Account": ""}, mock="True", description=SIM)
k3 = cloud.action("Remove token creator grants", "GoogleCloudIAM", "Set Service Account IAM Policy", {"Policy": json.dumps({"bindings": []})}, mock="True", description=SIM)
k4 = cloud.action("Record cloud identity containment", "Siemplify", "Add General Insight", {"Title": "Simulated containment: Google Cloud service account", "Message": "Service account disabled, user-managed keys rotated, and token creator grants removed. These steps were simulated.", "Triggered By": "Cymbal Demoverse playbook"}, skip_on_failure=True)
cloud.chain(k1, k2, k3, k4, cloud.output())
print("SAVED", json.dumps(c.save(a, cloud)))

pb = c.Playbook(PLAYBOOK, "Cymbal Demoverse 2026. Response to a hijacked AI agent or an abused pipeline identity in Google Cloud. Investigates, asks an analyst to approve, then runs simulated containment.",
                ["Cymbal Fintech"], priority=1, rule_names=(AGENT_RULES + SUPPLY_RULES) if live else None)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal Cloud Identity", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
cond, dflt = pb.condition("Which identity to investigate", [("AI agent", [(RG, 1, "ai_agent")], True)])
p_agent = pb.action("Get policy of borrowed service account", "GoogleCloudIAM", "Get Service Account IAM Policy", {}, mock="True", description=SIM,
    mock_json=[{"Entity": "sa-dispute-ledger-reader@cymbal-bank-prod.iam.gserviceaccount.com", "EntityResult": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:dani.k@cymbal.dev", "serviceAccount:sa-vertex-agent-prod@cymbal-fintech-ai.iam.gserviceaccount.com"]}]}}])
p_cicd = pb.action("Get policy of pipeline service account", "GoogleCloudIAM", "Get Service Account IAM Policy", {}, mock="True", description=SIM,
    mock_json=[{"Entity": "sa-cicd-deployer@cymbal-fintech-ai.iam.gserviceaccount.com", "EntityResult": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:dani.k@cymbal.dev"]}]}}])
q = pb.question("Approve containment", "Approve containment of the affected service account? It will be disabled and its keys rotated. Product steps are simulated.")
b2 = pb.block("Cloud identity containment", cloud)
cond2, dflt2 = pb.condition("Is a user account also involved", [("Supply chain", [(RG, 1, "supply_chain")], True)])
b3 = pb.block("Identity containment", ident)
b4 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)
pb.chain(t, b1, cond)
pb.then(cond, p_agent, 1); pb.then(p_agent, q); pb.then(cond, p_cicd, dflt); pb.then(p_cicd, q)
pb.then(q, b2, 1); pb.then(q, no, 2); pb.then(b2, cond2)
pb.then(cond2, b3, 1); pb.then(b3, b4); pb.then(cond2, b4, dflt2)
print("SAVED", json.dumps(c.save(a, pb)))
