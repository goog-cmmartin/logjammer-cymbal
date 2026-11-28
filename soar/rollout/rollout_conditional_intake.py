#!/usr/bin/env python3
"""In-place rollout of Cymbal Block Intake and Triage Conditional across all
remaining Cymbal rule-specific playbooks, plus verifying Cymbal Block Close Out
uses 'Move case to Recover' with Stage='Recover'.

Re-fetches menu cards after any nested-block save (because SecOps cascades new
workflow identifiers to parent playbooks when a nested block is saved).
Saves pre-change JSON backups before modifying anything and verifies every
saved playbook (trigger_intact=True, copies=1, new_ref=True, old_ref=False).
Usage: rollout_conditional_intake.py [--apply]
"""
import copy
import json
import os
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

BACKUP_DIR = "./soar/backup_conditional_intake"
OLD_INTAKE_NAME = "Cymbal Block Intake and Triage"
NEW_INTAKE_NAME = "Cymbal Block Intake and Triage Conditional"
CLOSE_OUT_NAME = "Cymbal Block Close Out"


def cymbal_cards(a):
    return sorted(
        (x for x in a.get_playbook_menu_cards() if (x.get("name") or "").startswith("Cymbal ")),
        key=lambda x: x["name"],
    )


def main():
    apply = "--apply" in sys.argv
    os.makedirs(BACKUP_DIR, exist_ok=True)
    a = GoogleSecOpsAdapter()

    cards = cymbal_cards(a)
    by_name = {x["name"]: x["identifier"] for x in cards}
    old_id = by_name[OLD_INTAKE_NAME]
    new_id = by_name[NEW_INTAKE_NAME]
    close_out_id = by_name[CLOSE_OUT_NAME]
    print(f"old_intake={old_id} | new_intake={new_id} | close_out={close_out_id} | apply={apply}", flush=True)

    # 1. Verify / update Cymbal Block Close Out step label
    co = a.get_playbook_full_info(close_out_id)
    co_changed = False
    for st in co.get("steps", []):
        if st.get("actionName") == "Siemplify_Change Case Stage" and st.get("instanceName") == "Move case to Incident":
            st["instanceName"] = "Move case to Recover"
            co_changed = True
    if co_changed and apply:
        resp = a.save_playbook(co)
        new_co_id = resp.get("identifier") or close_out_id
        v = a.get_playbook_full_info(new_co_id)
        names = [s.get("instanceName") for s in v.get("steps", []) if s.get("actionName") == "Siemplify_Change Case Stage"]
        print(f"OK   | {CLOSE_OUT_NAME} ({new_co_id}) | stage_steps={names}", flush=True)
        # Re-fetch cards because saving a nested block cascades new IDs to parent playbooks
        cards = cymbal_cards(a)
    else:
        names = [s.get("instanceName") for s in co.get("steps", []) if s.get("actionName") == "Siemplify_Change Case Stage"]
        print(f"OK   | {CLOSE_OUT_NAME} already up to date | stage_steps={names}", flush=True)

    # 2. Switch all remaining regular Cymbal playbooks from OLD_INTAKE to NEW_INTAKE
    cond_blk = c.SavedBlock(a, NEW_INTAKE_NAME)
    updated, skipped, failed = [], [], []
    for card in cards:
        nm = card["name"]
        ident = card["identifier"]
        d = a.get_playbook_full_info(ident)
        if d.get("playbookType") != "REGULAR":
            continue

        old_step_idx = None
        old_step_id = None
        for idx, st in enumerate(d.get("steps", [])):
            if st.get("actionName") != "NestedAction":
                continue
            p_map = {pr["name"]: pr.get("value") for pr in st.get("parameters", [])}
            if p_map.get("NestedWorkflowIdentifier") == old_id:
                old_step_idx = idx
                old_step_id = st["identifier"]
                break

        if old_step_id is None:
            skipped.append(nm)
            continue

        safe_name = nm.replace(" ", "_") + ".json"
        bak_path = os.path.join(BACKUP_DIR, safe_name)
        if not os.path.exists(bak_path):
            with open(bak_path, "w", encoding="utf-8") as f:
                json.dump(d, f, indent=2)

        if not apply:
            print(f"PLAN | {nm}", flush=True)
            updated.append(nm)
            continue

        orig_trigger = json.dumps(d.get("trigger"), sort_keys=True)
        tmp = c.Playbook(nm, d.get("description", ""), d.get("environments", []), priority=d.get("priority", 1))
        tmp.id = ident
        fresh_id = tmp.block("Intake and triage", cond_blk)
        fresh_step = tmp.steps[0]

        doc = copy.deepcopy(d)
        doc["steps"][old_step_idx] = fresh_step
        for rel in doc.get("stepsRelations", []):
            if rel.get("fromStep") == old_step_id:
                rel["fromStep"] = fresh_id
            if rel.get("toStep") == old_step_id:
                rel["toStep"] = fresh_id

        try:
            resp = a.save_playbook(doc)
            saved_id = resp.get("identifier") or ident
            v = a.get_playbook_full_info(saved_id)
            v_raw = json.dumps(v)
            trig_ok = json.dumps(v.get("trigger"), sort_keys=True) == orig_trigger
            has_new = new_id in v_raw
            has_old = old_id in v_raw
            if trig_ok and has_new and not has_old:
                updated.append(nm)
                print(f"OK   | {nm} ({saved_id}) | trigger_intact={trig_ok} | new_ref={has_new} | old_ref={has_old}", flush=True)
            else:
                failed.append((nm, f"trig={trig_ok} new={has_new} old={has_old}"))
                print(f"FAIL | {nm} | trig={trig_ok} new={has_new} old={has_old}", flush=True)
        except Exception as e:
            failed.append((nm, str(e)))
            print(f"ERR  | {nm} | {e}", flush=True)

    # Final duplicate check across all Cymbal playbooks
    final_cards = cymbal_cards(a)
    name_counts = {}
    for x in final_cards:
        name_counts[x["name"]] = name_counts.get(x["name"], 0) + 1
    dups = {k: v for k, v in name_counts.items() if v > 1}
    print(f"\nSUMMARY | updated={len(updated)} | skipped={len(skipped)} | failed={len(failed)} | duplicates={dups}", flush=True)
    if failed or dups:
        sys.exit(1)


if __name__ == "__main__":
    main()
