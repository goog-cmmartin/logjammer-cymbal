#!/usr/bin/env python3
"""In-place update for 'Cymbal General Triage Catch All':
Wraps 'Move case to Analysis' behind 'Is case still in Triage' ([Case.Stage] == Triage)
so curated alerts landing on an already-progressed case never regress its stage.
"""
import copy
import json
import os
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

NAME = "Cymbal General Triage Catch All"
BAK_DIR = "./soar/backup_conditional_intake"


def main():
    os.makedirs(BAK_DIR, exist_ok=True)
    a = GoogleSecOpsAdapter()
    cards = [x for x in a.get_playbook_menu_cards() if x.get("name") == NAME]
    assert len(cards) == 1, f"expected 1 {NAME!r}, found {len(cards)}"
    wf_id = cards[0]["identifier"]
    d = a.get_playbook_full_info(wf_id)

    if any(s.get("instanceName") == "Is case still in Triage" for s in d.get("steps", [])):
        print(f"SKIP | {NAME} already guarded")
        return

    with open(os.path.join(BAK_DIR, "Cymbal_General_Triage_Catch_All.json"), "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)

    stage_step = [s for s in d["steps"] if s.get("actionName") == "Siemplify_Change Case Stage"]
    assert len(stage_step) == 1
    stage_id = stage_step[0]["identifier"]
    orig_trigger = json.dumps(d.get("trigger"), sort_keys=True)

    # Find downstream targets of Move case to Analysis
    downstream = [r["toStep"] for r in d["stepsRelations"] if r.get("fromStep") == stage_id]
    assert downstream, "expected downstream step after Move case to Analysis"

    tmp = c.Playbook(NAME, d.get("description", ""), d.get("environments", []), priority=d.get("priority", 2))
    tmp.id = wf_id
    cond_id, dflt = tmp.condition("Is case still in Triage", [("Still in Triage", [("[Case.Stage]", 0, "Triage")], True)])

    doc = copy.deepcopy(d)
    doc["steps"].extend(tmp.steps)

    new_rels = []
    for r in doc["stepsRelations"]:
        if r.get("toStep") == stage_id:
            r2 = dict(r)
            r2["toStep"] = cond_id
            new_rels.append(r2)
        else:
            new_rels.append(r)

    new_rels.append({"condition": "1", "fromStep": cond_id, "toStep": stage_id, "destinationActionStatus": "FAULTED"})
    for dst_id in downstream:
        new_rels.append({"condition": str(dflt), "fromStep": cond_id, "toStep": dst_id, "destinationActionStatus": "FAULTED"})
    doc["stepsRelations"] = new_rels

    resp = a.save_playbook(doc)
    saved_id = resp.get("identifier") or wf_id
    v = a.get_playbook_full_info(saved_id)
    trig_ok = json.dumps(v.get("trigger"), sort_keys=True) == orig_trigger
    copies = sum(1 for x in a.get_playbook_menu_cards() if x.get("name") == NAME)
    print(
        f"SAVED | {NAME} ({saved_id}) | steps {len(d['steps'])}->{len(v['steps'])} "
        f"| rels {len(d['stepsRelations'])}->{len(v['stepsRelations'])} "
        f"| trigger_intact={trig_ok} | copies={copies}"
    )


if __name__ == "__main__":
    main()
