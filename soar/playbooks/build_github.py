"""GitHub Enterprise and Code Repository Response playbook for Cymbal Fintech (GITHUB).
Reuses saved intake, identity containment, network block, and close-out blocks, plus simulated HTTPV2
calls for GitHub Enterprise REST API PAT/SSH-key revocation (since no native GitHub integration exists in Content Hub).
Usage: build_github.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

GITHUB_RULES = [
    "cymbal_fin_code_github_audit_stream_destroyed_and_auth_controls_disabled",
    "cymbal_fin_code_github_pat_granted_then_mass_private_repo_clones",
    "cymbal_fin_code_github_secret_scanning_disabled_and_ssh_key_persistence",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal GitHub Enterprise and Code Repository Response"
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
intake, ident, net, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Identity Containment",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Response to GitHub Enterprise audit-stream destruction, SAML/2FA disablement, "
        "fine-grained PAT mass private repository cloning, and secret-scanning disablement + rogue SSH deploy key "
        "persistence in Cymbal Fintech (cymbal-dev). Enriches caller SSO activity, prompts analyst approval, then "
        "runs simulated SSO/identity containment, firewall IP blocking, and GitHub Enterprise REST API token revocation."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=GITHUB_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal GitHub Security", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_gs = pb.action(
    "GSuite search developer activity",
    "GSuite",
    "Search User Activity Events",
    {"Application Name": "login"},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "yuri.l@cymbal.dev",
            "EntityResult": [
                {"ipAddress": "198.51.100.142", "event": "login_success", "org": "cymbal-dev"},
            ],
        }
    ],
           scope="All users",
)

http_get_params = defaults("HTTPV2", "Execute HTTP Request")
http_get_params.update({"Method": "GET", "URL": "https://api.github.com/orgs/cymbal-dev/personal-access-tokens"})
i_gh = pb.action(
    "GitHub API list active org PATs and deploy keys",
    "HTTPV2",
    "Execute HTTP Request",
    http_get_params,
    mock="True",
    description=SIM,
    mock_json=[
        {
            "org": "cymbal-dev",
            "active_pats": [
                {
                    "owner": "yuri.l",
                    "repos_accessed": [
                        "cymbal-dev/payment-tokenizer-core",
                        "cymbal-dev/instant-settlement-ledger",
                        "cymbal-dev/card-vault-enclave",
                        "cymbal-dev/vertex-fraud-models",
                    ],
                }
            ],
            "audit_log_stream": "destroyed",
            "secret_scanning": "disabled",
        }
    ],
)

q = pb.question(
    "Approve GitHub and SSO containment",
    (
        "Approve containment for GitHub Enterprise compromise in cymbal-dev? "
        "Developer SSO sessions will be revoked (Okta/Workspace), external IP 198.51.100.142 blocked on Palo Alto NGFW, "
        "and fine-grained PATs / rogue SSH deploy keys revoked via GitHub Enterprise API. Product steps are simulated."
    ),
        scope="All users",
)

b_ident = pb.block("Identity containment (developer SSO)", ident)
b_net = pb.block("Network block (external IP)", net)

http_del_params = defaults("HTTPV2", "Execute HTTP Request")
http_del_params.update({"Method": "POST", "URL": "https://api.github.com/orgs/cymbal-dev/personal-access-tokens/revoke"})
c_gh = pb.action(
    "GitHub API revoke fine-grained PATs and rogue SSH keys",
    "HTTPV2",
    "Execute HTTP Request",
    http_del_params,
    mock="True",
    description=SIM,
)

rec = pb.action(
    "Record GitHub Enterprise recovery checklist",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: GitHub Enterprise & DevSecOps recovery",
        "Message": (
            "Developer SSO sessions revoked, external IP blocked on Palo Alto NGFW, and fine-grained PATs / rogue "
            "SSH deploy keys revoked via simulated GitHub Enterprise API call. "
            "GitHub Org Admin manual recovery checklist for cymbal-dev: restore audit log streaming, re-enable SAML SSO "
            "and 2FA requirements, re-enable secret scanning and branch protection, and rotate secrets in cloned repos "
            "(payment-tokenizer-core, card-vault-enclave, instant-settlement-ledger)."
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
    {"Comment": "GitHub & SSO containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_gs, i_gh, q)
pb.then(q, b_ident, 1)
pb.then(q, no, 2)
pb.chain(b_ident, b_net, c_gh, rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
