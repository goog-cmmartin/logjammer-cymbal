"""Reusable in-place updater: inserts the once-per-case decision gate around a playbook's single MULTI_CHOICE_QUESTION.
Uses cymbal_pb step templates so fallback instances and payload shape match known-good definitions.
Usage: add_once_per_case.py "<Playbook Name>" <case_context_key> [--apply]"""
import copy, json, os, re, sys, time
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

NAME = sys.argv[1]
KEY = sys.argv[2]
APPLY = "--apply" in sys.argv
BY = "Cymbal Demoverse playbook"
HERE = c.HERE
BAK_DIR = f"{HERE}/backup_once_per_case"
os.makedirs(BAK_DIR, exist_ok=True)

a = GoogleSecOpsAdapter()
cards = [x for x in a.get_playbook_menu_cards() if x.get("name") == NAME]
assert len(cards) == 1, f"expected 1 playbook named {NAME!r}, found {len(cards)}"
d = a.get_playbook_full_info(cards[0]["identifier"])
steps = d.get("steps", [])
rels = d.get("stepsRelations", [])

qs = [s for s in steps if s.get("type") == "MULTI_CHOICE_QUESTION"]
assert len(qs) == 1, f"expected 1 question step in {NAME!r}, found {len(qs)}"
if any(s.get("actionName") == "Tools_Get Context Value" for s in steps):
    print(f"SKIP: {NAME!r} already has a Tools_Get Context Value step.")
    sys.exit(0)

q = qs[0]
qid = q["identifier"]
wf_id = d["identifier"]
print(f"Target: {NAME} ({wf_id}) | steps={len(steps)} rels={len(rels)} | question={q['instanceName']!r} | key={KEY}")
if not APPLY:
    print("Dry run only; pass --apply to save in place.")
    sys.exit(0)

bak_file = f"{BAK_DIR}/{re.sub(r'[^A-Za-z0-9]+', '_', NAME)}.json"
json.dump(d, open(bak_file, "w"), indent=1)

# Build the 6 new steps via a throwaway cymbal_pb.Playbook so templates and fallback instances are exact
tmp = c.Playbook(NAME, d.get("description", ""), d.get("environments", []), priority=d.get("priority", 1))
tmp.id = wf_id  # match parent workflowIdentifier
get_id = tmp.action("Check earlier decision", "Tools", "Get Context Value", {"Scope": "Case", "Key": KEY}, skip_on_failure=True)
res = "[Check earlier decision.ScriptResult]"
cnd_id, dflt = tmp.condition(
    "Was containment already raised in this case",
    [("Already raised", [(res, 1, "requested"), (res, 1, "approved"), (res, 1, "declined")], True)],
)
skip_id = tmp.action(
    "Record containment already raised",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "No new approval requested",
        "Message": f"Containment for {NAME} was already raised on an earlier alert in this case, so the analyst is not asked again. Recorded decision: {res}. Check that the targets of this alert match the earlier one.",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
req_id = tmp.action("Record approval requested", "Tools", "Set Context Value", {"Value": "requested", "Key": KEY, "Scope": "Case"}, skip_on_failure=True)
app_id = tmp.action("Record containment approved", "Tools", "Set Context Value", {"Value": "approved", "Key": KEY, "Scope": "Case"}, skip_on_failure=True)
dec_id = tmp.action("Record containment declined", "Tools", "Set Context Value", {"Value": "declined", "Key": KEY, "Scope": "Case"}, skip_on_failure=True)

doc = copy.deepcopy(d)
doc["steps"].extend(tmp.steps)

new_rels = []
for r in doc["stepsRelations"]:
    if r["toStep"] == qid:
        r2 = dict(r)
        r2["toStep"] = get_id
        new_rels.append(r2)
    elif r["fromStep"] == qid and str(r.get("condition")) == "1":
        r2 = dict(r)
        r2["fromStep"] = app_id
        r2.pop("condition", None)
        new_rels.append(r2)
    elif r["fromStep"] == qid and str(r.get("condition")) == "2":
        r2 = dict(r)
        r2["fromStep"] = dec_id
        r2.pop("condition", None)
        new_rels.append(r2)
    else:
        new_rels.append(r)

# Add internal gate relations
def edge(a_id, b_id, cond=None):
    e = {"fromStep": a_id, "toStep": b_id, "destinationActionStatus": "FAULTED"}
    if cond is not None:
        e = {"condition": str(cond), **e}
    return e

new_rels.extend([
    edge(get_id, cnd_id),
    edge(cnd_id, skip_id, 1),
    edge(cnd_id, req_id, dflt),
    edge(req_id, qid),
    edge(qid, app_id, 1),
    edge(qid, dec_id, 2),
])
doc["stepsRelations"] = new_rels

# Verify all relation endpoints exist
all_ids = {s["identifier"] for s in doc["steps"]}
assert all(r["fromStep"] in all_ids and r["toStep"] in all_ids for r in doc["stepsRelations"])

resp = a.save_playbook(doc)
new_id = resp.get("identifier") or wf_id
back = a.get_playbook_full_info(new_id)
dup = [x for x in a.get_playbook_menu_cards() if x.get("name") == NAME]
old_trig = [x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]
new_trig = [x.get("value") for x in (back.get("trigger") or {}).get("conditions", [])]
print(
    f"SAVED IN PLACE: {new_id} | steps {len(steps)}->{len(back.get('steps', []))} | rels {len(rels)}->{len(back.get('stepsRelations', []))}"
    f" | trigger_intact={old_trig == new_trig} | enabled={back.get('isEnabled')} | simulated={back.get('isDebugMode')} | copies={len(dup)}"
)
