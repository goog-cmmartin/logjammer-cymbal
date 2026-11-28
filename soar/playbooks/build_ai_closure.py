"""Case-level AI Closure and Classification playbook for Cymbal Demoverse.
Triggered by Reaction Trigger CASE_TAG_ADDED = 'Ready For Closure Review'.
Calls GoogleDecisions (Gemini Decision 1 via GoogleDecisions_1) to evaluate whether
the case is malicious, false positive, and safe to auto-close, then advances the Case
Stage to 'Close' and closes the case (or tags 'Needs Analyst Review' if low confidence).
Usage: build_ai_closure.py --save"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

PLAYBOOK = "Cymbal AI Case Closure and Classification"
TRIGGER_TAG = "Ready For Closure Review"
GOOGLE_DECISIONS_INSTANCE_ID = "01a21891-3943-75d3-9ecd-891797f77589"
GOOGLE_ADK_INSTANCE_ID = "01a1f73b-1464-7b15-bd17-ff2d9d5e4887"

QUESTIONS_JSON = json.dumps(
    {
        "is_malicious": {
            "type": "noul",
            "instructions": (
                "Does the evidence (alerts, TINA findings, Case Insights, analyst comments, stage, and tags) "
                "indicate confirmed or likely malicious activity or a true-positive security incident? "
                "Answer false if the activity is benign, authorized, or a false positive, or if the latest "
                "analyst review confirms no suspicious behavior."
            ),
        },
        "remediation_completed": {
            "type": "noul",
            "instructions": (
                "Have the required SOC response steps finished so this case can be closed? "
                "Answer true if ANY of the following hold: (1) case stage is Recover or Close, "
                "(2) containment or remediation actions have been executed (including simulated "
                "Demoverse containment/remediation), or (3) the case is benign/false positive in "
                "Review or an analyst comment explicitly confirms manual review found no suspicious "
                "activity and no further action is needed. Do NOT answer false solely because the "
                "underlying alert was malicious or high severity; a triaged and contained/recovered "
                "true-positive incident IS complete and ready to close."
            ),
        },
    }
)

a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Case-level Reaction Trigger playbook (CASE_TAG_ADDED: Ready For Closure Review). "
        "Gathers case details and alerts, evaluates closure decisions via GoogleDecisions (Gemini Decision 1), "
        "advances eligible cases to Stage 'Close' and closes them as Malicious or Not Malicious, or holds "
        "low-confidence cases open with a 'Needs Analyst Review' tag."
    ),
    c.CYMBAL_ENVS,
    priority=1,
)

# Configure CASE executionScope + CASE_TAG_ADDED Reaction Trigger
# Use CONTAINS on [Case.Tags] (so cases with existing tags like 'Cymbal General Triage' match
# AND the UI lets you edit/save the playbook), plus reactionConditions on [AddedCaseTag].
pb.doc["executionScope"] = "CASE"
pb.doc["trigger"] = {
    "identifier": c.det("trigger", PLAYBOOK),
    "type": "CASE_TAG_ADDED",
    "logicalOperator": "OR",
    "conditions": [
        {
            "fieldName": "[Case.Tags]",
            "value": TRIGGER_TAG,
            "matchType": "CONTAINS",
        }
    ],
    "reactionLogicalOperator": "OR",
    "reactionConditions": [
        {
            "logicalOperator": "OR",
            "conditions": [
                {
                    "fieldName": "[AddedCaseTag]",
                    "value": json.dumps([TRIGGER_TAG]),
                    "matchType": "EQUALS_ANY",
                    "enabled": True,
                }
            ],
        }
    ],
    "executionMode": "RESTART",
    "maxReactionDepth": 5,
}

# Allow GoogleDecisions and GoogleADK to run live (unmocked) against their configured instances
c.INTERNAL.add("GoogleDecisions")
c.INTERNAL.add("GoogleADK")
c.FALLBACK["GoogleDecisions"] = GOOGLE_DECISIONS_INSTANCE_ID
c.FALLBACK["GoogleADK"] = GOOGLE_ADK_INSTANCE_ID

s_case = pb.action(
    "Get Case Details",
    "Siemplify",
    "Get Case Details",
    {},
    skip_on_failure=True,
)
s_alerts = pb.action(
    "Get Case Alerts",
    "Siemplify",
    "Get Case Alerts",
    {"Case ID": "[Case.Id]"},
    skip_on_failure=True,
)
s_comments = pb.action(
    "Fetch Case Comments and TINA",
    "GoogleADK",
    "Run Hosted MCP ADK Agent",
    {
        "User Prompt": (
            "Call list_case_comments for Case [Case.Id] (and get_alert_latest_investigation if alert IDs are present). "
            "Return a concise, chronological transcript of all analyst comments, automated remediation plans, "
            "and any TINA investigation verdicts. Preserve analyst conclusions verbatim. "
            "Exclude any prior automated comments starting with 'AI Closure Review (Gemini Decision 1)' so previous "
            "closure scores do not bias this fresh evaluation."
        ),
        "Thinking Budget": "0",
        "Tool Filter": "list_case_comments,get_alert_latest_investigation",
        "Enable Memory": "false",
        "Session ID": "",
    },
    skip_on_failure=True,
)
s_dec = pb.action(
    "Evaluate Closure Decisions",
    "GoogleDecisions",
    "Evaluate Decisions",
    {
        "Input Text or JSON": (
            "=== CASE DETAILS ===\n[Get Case Details.JsonResult]\n\n"
            "=== CASE ALERTS ===\n[Get Case Alerts.JsonResult]\n\n"
            "=== CASE COMMENTS & TINA ===\n[Fetch Case Comments and TINA.JsonResult | \"final_response\"]"
        ),
        "Include Alert Context": "true",
        "Questions JSON": QUESTIONS_JSON,
        "Media Input (Base64 or HTTPS URI)": "",
        "Media MIME Type": "",
        "Confidence Threshold": "0.75",
        "Max Input Characters": "60000",
    },
    skip_on_failure=False,
)

# 2x2 orthogonal decision matrix: (is_malicious x remediation_completed)
CONF_FIELD = '[Evaluate Closure Decisions.JsonResult | "all_confident"]'
REM_FIELD = '[Evaluate Closure Decisions.JsonResult | "summary.remediation_completed"]'
MAL_FIELD = '[Evaluate Closure Decisions.JsonResult | "summary.is_malicious"]'
SUMMARY_JSON = '[Evaluate Closure Decisions.JsonResult | "summary"]'

cond, dflt = pb.condition(
    "Evaluate AI Closure Verdict",
    [
        (
            "Auto Close Malicious",
            [
                (CONF_FIELD, 0, "True"),
                (REM_FIELD, 0, "True"),
                (MAL_FIELD, 0, "True"),
            ],
            False,
        ),
        (
            "Auto Close False Positive",
            [
                (CONF_FIELD, 0, "True"),
                (REM_FIELD, 0, "True"),
                (MAL_FIELD, 0, "False"),
            ],
            False,
        ),
    ],
)

# Branch 1: Malicious -> Close
rm_mal = pb.action("Remove Review Tag Malicious", "Siemplify", "Remove Tag", {"Tag": TRIGGER_TAG}, skip_on_failure=True)
st_mal = pb.action("Move Stage to Close Malicious", "Siemplify", "Change Case Stage", {"Stage": "Close"}, skip_on_failure=True)
cl_mal = pb.action(
    "Close Case as Malicious",
    "Siemplify",
    "Close Case",
    {
        "Reason": "Malicious",
        "Root Cause": "Other",
        "Comment": f"Auto-closed by Cymbal AI Case Closure (Gemini Decision 1). Summary: {SUMMARY_JSON}",
        "Custom Fields": "",
        "Append Custom Field Values": "false",
    },
)

# Branch 2: False Positive -> Close
rm_fp = pb.action("Remove Review Tag FP", "Siemplify", "Remove Tag", {"Tag": TRIGGER_TAG}, skip_on_failure=True)
st_fp = pb.action("Move Stage to Close FP", "Siemplify", "Change Case Stage", {"Stage": "Close"}, skip_on_failure=True)
cl_fp = pb.action(
    "Close Case as Not Malicious",
    "Siemplify",
    "Close Case",
    {
        "Reason": "Not Malicious",
        "Root Cause": "Normal behavior",
        "Comment": f"Auto-closed by Cymbal AI Case Closure (Gemini Decision 1). Summary: {SUMMARY_JSON}",
        "Custom Fields": "",
        "Append Custom Field Values": "false",
    },
)

# Default branch: Hold for analyst review (single Case Comment avoids per-alert duplicate insights)
rm_hold = pb.action("Remove Review Tag Hold", "Siemplify", "Remove Tag", {"Tag": TRIGGER_TAG}, skip_on_failure=True)
tag_hold = pb.action("Tag Needs Analyst Review", "Siemplify", "Case Tag", {"Tag": "Needs Analyst Review", "Delimiter": ""}, skip_on_failure=True)
ins_hold = pb.action(
    "Log AI Closure Hold Comment",
    "Siemplify",
    "Case Comment",
    {
        "Comment": (
            f"AI Closure Review (Gemini Decision 1): Held for analyst review "
            f"(all_confident={CONF_FIELD}, remediation_completed={REM_FIELD}, "
            f"is_malicious={MAL_FIELD}).\n"
            f"Summary: {SUMMARY_JSON}"
        ),
    },
    skip_on_failure=True,
)

pb.chain(s_case, s_alerts, s_comments, s_dec, cond)
pb.then(cond, rm_mal, 1)
pb.chain(rm_mal, st_mal, cl_mal)
pb.then(cond, rm_fp, 2)
pb.chain(rm_fp, st_fp, cl_fp)
pb.then(cond, rm_hold, dflt)
pb.chain(rm_hold, tag_hold, ins_hold)

if "--save" in sys.argv:
    saved = c.save(a, pb)
    # Read back trigger & scope to verify exact persisted Reaction Trigger
    full = a.get_playbook_full_info(saved["identifier"])
    print("SAVED", json.dumps(saved))
    print("VERIFY executionScope:", full.get("executionScope"), "| trigger:", json.dumps(full.get("trigger")))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
