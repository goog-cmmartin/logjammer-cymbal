"""Builds 'Cymbal Block Intake and Triage Conditional' as a new shared nested block (does NOT touch the existing
'Cymbal Block Intake and Triage'). Uses live NIST case stages: moves to Analysis only if [Case.Stage] == Triage,
then runs the Triage and Investigation Agent and records playbook start.
Usage: build_intake_conditional.py"""
import json
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

BLOCK = "Cymbal Block Intake and Triage Conditional"
BY = "Cymbal Demoverse playbook"
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [BLOCK]))

blk = c.Playbook(
    BLOCK,
    "Cymbal Demoverse 2026 shared block. Moves the case to Analysis only when still in Triage, runs the Triage and Investigation Agent, and records that containment steps are simulated.",
    c.CYMBAL_ENVS,
    kind="NESTED",
)
cond, dflt = blk.condition("Is case still in Triage", [("Still in Triage", [("[Case.Stage]", 0, "Triage")], True)])
i1 = blk.action("Move case to Analysis", "Siemplify", "Change Case Stage", {"Stage": "Analysis"}, skip_on_failure=True)
i2 = blk.action("Run Triage and Investigation Agent", "GoogleSecOpsAiAgents", "Triage and Investigation Agent", {}, skip_on_failure=True)
i3 = blk.action(
    "Record playbook start",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Cymbal response playbook started",
        "Message": "Automated intake finished for [Alert.RuleGenerator] in [Environment.Name]. Containment steps in this playbook are simulated and make no change in the source product.",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
out = blk.output()

blk.then(cond, i1, 1)
blk.then(i1, i2)
blk.then(cond, i2, dflt)
blk.chain(i2, i3, out)

print("SAVED", json.dumps(c.save(a, blk)))
d = a.get_playbook_full_info(blk.id)
print("VERIFIED", d.get("name"), "| type", d.get("playbookType"), "| steps", len(d.get("steps", [])), "| rels", len(d.get("stepsRelations", [])), "| envs", d.get("environments"))
