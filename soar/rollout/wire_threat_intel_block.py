#!/usr/bin/env python3
"""Reusable in-place updater: inserts 'Cymbal Block Threat Intelligence' right after
'Intake and triage' in a Cymbal response playbook.

Usage: wire_threat_intel_block.py "<Playbook Name>" [--apply]
"""
import copy
import json
import os
import re
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

TI_BLOCK_NAME = "Cymbal Block Threat Intelligence"
BAK_DIR = "./soar/backup_threat_intel"


def main():
    name = sys.argv[1]
    apply = "--apply" in sys.argv
    os.makedirs(BAK_DIR, exist_ok=True)
    a = GoogleSecOpsAdapter()

    cards = [x for x in a.get_playbook_menu_cards() if x.get("name") == name]
    assert len(cards) == 1, f"expected 1 {name!r}, found {len(cards)}"
    wf_id = cards[0]["identifier"]
    d = a.get_playbook_full_info(wf_id)

    ti_blk = c.SavedBlock(a, TI_BLOCK_NAME)
    if ti_blk.id in json.dumps(d):
        print(f"SKIP | {name} already references {TI_BLOCK_NAME}")
        return

    intake_steps = [
        s for s in d.get("steps", [])
        if s.get("actionName") == "NestedAction" and "intake" in (s.get("instanceName") or "").lower()
    ]
    assert len(intake_steps) == 1, f"expected 1 intake block in {name!r}, found {len(intake_steps)}"
    intake_id = intake_steps[0]["identifier"]

    if not apply:
        print(f"PLAN | {name} ({wf_id}): insert {TI_BLOCK_NAME} after {intake_steps[0]['instanceName']!r}")
        return

    bak_file = os.path.join(BAK_DIR, re.sub(r"[^A-Za-z0-9]+", "_", name) + ".json")
    with open(bak_file, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)

    orig_trigger = json.dumps(d.get("trigger"), sort_keys=True)
    tmp = c.Playbook(name, d.get("description", ""), d.get("environments", []), priority=d.get("priority", 1))
    tmp.id = wf_id
    ti_step_id = tmp.block("Threat intelligence", ti_blk)

    doc = copy.deepcopy(d)
    doc["steps"].extend(tmp.steps)

    new_rels = []
    for r in doc.get("stepsRelations", []):
        if r.get("fromStep") == intake_id:
            r2 = dict(r)
            r2["fromStep"] = ti_step_id
            new_rels.append(r2)
        else:
            new_rels.append(r)
    new_rels.append({"fromStep": intake_id, "toStep": ti_step_id, "destinationActionStatus": "FAULTED"})
    doc["stepsRelations"] = new_rels

    resp = a.save_playbook(doc)
    saved_id = resp.get("identifier") or wf_id
    v = a.get_playbook_full_info(saved_id)
    trig_ok = json.dumps(v.get("trigger"), sort_keys=True) == orig_trigger
    has_ti = ti_blk.id in json.dumps(v)
    copies = sum(1 for x in a.get_playbook_menu_cards() if x.get("name") == name)
    print(
        f"SAVED | {name} ({saved_id}) | steps {len(d['steps'])}->{len(v['steps'])} "
        f"| rels {len(d['stepsRelations'])}->{len(v['stepsRelations'])} "
        f"| trigger_intact={trig_ok} | ti_ref={has_ti} | copies={copies}"
    )


if __name__ == "__main__":
    main()
