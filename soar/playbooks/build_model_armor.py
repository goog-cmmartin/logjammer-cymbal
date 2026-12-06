"""Model Armor AI Guardrail Response playbook for Cymbal Fintech (MODEL_ARMOR).
Reuses the saved intake, cloud identity containment, identity containment, and close-out blocks.
Usage: build_model_armor.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

MODEL_ARMOR_RULES = [
    "cymbal_fin_ai_modelarmor_prompt_injection_and_sdp_block",
    "cymbal_fin_ai_modelarmor_sanitization_verdict",
]
RG = "[Alert.RuleGenerator]"
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal Model Armor AI Guardrail Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()

print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, cloud, ident, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Cloud Identity Containment",
        "Cymbal Block Identity Containment",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Response to Vertex AI Model Armor BLOCK verdicts (Prompt Injection, "
        "Jailbreak, Malicious URIs, SDP/PII leaks, and Responsible AI Safety violations) in Cymbal Fintech. "
        "Branches by severity: high-severity prompt-injection/SDP alerts prompt for analyst-approved cloud "
        "service-account and user session containment; low-severity Responsible AI safety bursts notify and "
        "record guardrail tuning guidance without disrupting production AI services."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=MODEL_ARMOR_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal Model Armor", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_iam = pb.action(
    "Get Vertex AI agent service account IAM policy",
    "GoogleCloudIAM",
    "Get Service Account IAM Policy",
    {},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "sa-vertex-agent-prod@cymbal-fintech-ai.iam.gserviceaccount.com",
            "EntityResult": {
                "bindings": [
                    {
                        "role": "roles/aiplatform.user",
                        "members": ["user:taylor.j@cymbal.dev"],
                    },
                    {
                        "role": "roles/modelarmor.user",
                        "members": ["serviceAccount:sa-vertex-agent-prod@cymbal-fintech-ai.iam.gserviceaccount.com"],
                    },
                ]
            },
        }
    ],
)

i_gs = pb.action(
    "GSuite search caller activity",
    "GSuite",
    "Search User Activity Events",
    {"Application Name": "login"},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "taylor.j@cymbal.dev",
            "EntityResult": [
                {
                    "ipAddress": "10.120.20.20",
                    "event": "login_success",
                    "template_id": "cymbal-fintech-dispute-agent-strict",
                }
            ],
        }
    ],
           scope="All users",
)

cond, dflt = pb.condition(
    "Is this a high-severity Prompt Injection or SDP/PII block",
    [("Prompt Injection or SDP/PII", [(RG, 1, "prompt_injection_and_sdp_block")], True)],
)

# High-severity branch: Prompt Injection / Malicious URI / SDP-PII leak
q = pb.question(
    "Approve AI guardrail containment",
    (
        "Approve containment for high-severity Model Armor Prompt Injection / SDP block? "
        "The caller's Workspace session will be revoked and sa-vertex-agent-prod keys rotated. "
        "Product steps are simulated."
    ),
)
b_ident = pb.block("Identity containment (caller user)", ident)
b_cloud = pb.block("Cloud identity containment (AI service account)", cloud)
harden = pb.action(
    "Record Model Armor template hardening",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Model Armor guardrail follow-up",
        "Message": (
            "Review blocked prompts against templates cymbal-fintech-dispute-agent-strict and "
            "cymbal-fintech-gemini-enterprise-sdp in Vertex AI Model Armor. Confirm SDP/PII redaction "
            "and prompt-injection confidence thresholds remain set to HIGH_AND_ABOVE."
        ),
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)
no = pb.action(
    "Record containment declined",
    "Siemplify",
    "Case Comment",
    {"Comment": "AI guardrail containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

# Low-severity branch: Responsible AI Safety threshold (>9 blocks) — notify & tune without service disruption
low_note = pb.action(
    "Record Responsible AI safety burst (no service disruption)",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Low-severity Responsible AI Safety burst",
        "Message": (
            "Model Armor blocked >9 prompts violating Responsible AI Safety settings. "
            "Production AI service account was NOT disabled; notify the AI application owner to review "
            "caller prompt patterns and template policy."
        ),
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)

b_close = pb.block("Close out", close)

pb.chain(t, b_intake, i_iam, i_gs, cond)
pb.then(cond, q, 1)
pb.then(q, b_ident, 1)
pb.then(q, no, 2)
pb.chain(b_ident, b_cloud, harden, b_close)
pb.then(cond, low_note, dflt)
pb.chain(low_note, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
