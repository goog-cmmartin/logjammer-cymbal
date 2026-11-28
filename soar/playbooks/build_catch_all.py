"""Builds 'Cymbal General Triage Catch All' scoped to the four Cymbal environments at priority 2.
Handles Google Curated Detections and any Cymbal rule without a dedicated priority-1 playbook, preempting legacy
'SecOps Response' (priority 3) on Cymbal environments while leaving 'Demoverse' untouched.
Uses lightweight intake (Option B: Assessment stage + tag + insight, no automatic TINA call to preserve daily Gemini tokens).
Usage: build_catch_all.py"""
import json
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

PLAYBOOK = "Cymbal General Triage Catch All"
BY = "Cymbal Demoverse playbook"
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))

pb = c.Playbook(
    PLAYBOOK,
    "Cymbal Demoverse 2026 catch-all triage playbook (priority 2) for curated detections and uncovered rules across the four Cymbal environments. Moves the case to Assessment, tags it, and records a triage insight without calling the Triage Agent automatically.",
    c.CYMBAL_ENVS,
    priority=2,
)
# Override trigger to CASE_DATA matching any Chronicle alert (same match condition as SecOps Response, scoped to Cymbal envs).
pb.doc["trigger"] = {
    "identifier": c.det("trigger", PLAYBOOK),
    "type": "CASE_DATA",
    "logicalOperator": "OR",
    "reactionLogicalOperator": "OR",
    "conditions": [{"fieldName": "[Alert.DeviceVendor]", "value": "Chronicle", "matchType": "CONTAINS"}],
}

s1 = pb.action("Move case to Assessment", "Siemplify", "Change Case Stage", {"Stage": "Assessment"}, skip_on_failure=True)
s2 = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal General Triage", "Delimiter": ""}, skip_on_failure=True)
s3 = pb.action(
    "Record general triage",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Cymbal general triage completed",
        "Message": "Alert [Alert.RuleGenerator] in [Environment.Name] did not match a specialized Cymbal containment playbook. Case moved to Assessment for analyst review; run the Triage and Investigation Agent on demand if deeper analysis is needed.",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
pb.chain(s1, s2, s3)

print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps(d.get("trigger")), "| envs", d.get("environments"), "| priority", d.get("priority"), "| enabled", d.get("isEnabled"))
