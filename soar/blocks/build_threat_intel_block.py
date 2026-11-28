#!/usr/bin/env python3
"""Clone legacy 'GTI Enrichment' into 'Cymbal Block Threat Intelligence'
scoped to the 4 Cymbal environments with autoSkipOnFailure=True on all actions.

Leaves legacy 'GTI Enrichment' completely untouched.
"""
import copy
import json
import time
import uuid
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

SRC_NAME = "GTI Enrichment"
DST_NAME = "Cymbal Block Threat Intelligence"


def main():
    a = GoogleSecOpsAdapter()
    cards = a.get_playbook_menu_cards()
    src_cards = [x for x in cards if x.get("name") == SRC_NAME]
    assert len(src_cards) == 1, f"expected 1 {SRC_NAME!r}, found {len(src_cards)}"
    existing = [x for x in cards if x.get("name") == DST_NAME]
    if existing:
        print(f"ALREADY EXISTS: {DST_NAME} ({existing[0]['identifier']})")
        return

    src = a.get_playbook_full_info(src_cards[0]["identifier"])
    now = str(int(time.time() * 1000))
    new_wf_id = c.det("playbook", DST_NAME)
    new_trig_id = c.det("trigger", DST_NAME)
    id_map = {s["identifier"]: str(uuid.uuid4()) for s in src.get("steps", [])}
    old_trig_id = (src.get("trigger") or {}).get("identifier")
    if old_trig_id:
        id_map[old_trig_id] = new_trig_id

    doc = copy.deepcopy(src)
    doc.pop("id", None)
    doc.update({
        "name": DST_NAME,
        "description": (
            "Cymbal Demoverse 2026 shared threat-intelligence block cloned from GTI Enrichment. "
            "Enriches IOCs with Google Threat Intelligence, applies severity scoring and tags, "
            "creates Threat Actor entities, and skips gracefully on alerts without external IOCs."
        ),
        "environments": list(c.CYMBAL_ENVS),
        "categoryName": "Cymbal",
        "categoryId": 4,
        "identifier": new_wf_id,
        "originalPlaybookIdentifier": new_wf_id,
        "isEnabled": True,
        "isDebugMode": False,
        "creationTimeUnixTimeInMs": now,
        "modificationTimeUnixTimeInMs": now,
        "debugData": {},
        "version": "0",
    })
    if doc.get("trigger"):
        doc["trigger"].pop("id", None)
        doc["trigger"]["identifier"] = new_trig_id

    # Remap step identifiers and set autoSkipOnFailure=True on all ACTION steps
    new_steps = []
    for st in doc.get("steps", []):
        old_sid = st["identifier"]
        new_sid = id_map[old_sid]
        st["identifier"] = new_sid
        st["originalStepIdentifier"] = new_sid
        st["workflowIdentifier"] = new_wf_id
        st["creationTimeUnixTimeInMs"] = now
        st["modificationTimeUnixTimeInMs"] = now
        if st.get("startLoopStepIdentifier") in id_map:
            st["startLoopStepIdentifier"] = id_map[st["startLoopStepIdentifier"]]
        if st.get("type") == "ACTION":
            st["autoSkipOnFailure"] = True
        # Remap any embedded step ID references in parameter values (e.g. ForEach loop pair IDs)
        for pr in st.get("parameters", []):
            val = pr.get("value")
            if isinstance(val, str):
                for o_id, n_id in id_map.items():
                    if o_id in val:
                        val = val.replace(o_id, n_id)
                pr["value"] = val
        new_steps.append(st)
    doc["steps"] = new_steps

    new_rels = []
    for rel in doc.get("stepsRelations", []):
        r2 = copy.deepcopy(rel)
        if r2.get("fromStep") in id_map:
            r2["fromStep"] = id_map[r2["fromStep"]]
        if r2.get("toStep") in id_map:
            r2["toStep"] = id_map[r2["toStep"]]
        new_rels.append(r2)
    doc["stepsRelations"] = new_rels

    resp = a.save_playbook(doc)
    saved_id = resp.get("identifier") or new_wf_id
    back = a.get_playbook_full_info(saved_id)
    copies = sum(1 for x in a.get_playbook_menu_cards() if x.get("name") == DST_NAME)
    non_skip_actions = [
        s.get("instanceName")
        for s in back.get("steps", [])
        if s.get("type") == "ACTION" and not s.get("autoSkipOnFailure")
    ]
    print(
        f"SAVED | {back.get('name')} ({saved_id}) | type={back.get('playbookType')} "
        f"| steps={len(back.get('steps', []))} | rels={len(back.get('stepsRelations', []))} "
        f"| envs={back.get('environments')} | copies={copies} | non_skip_actions={non_skip_actions}"
    )


if __name__ == "__main__":
    main()
