#!/usr/bin/env python3
"""Batch rollout of 'Cymbal Block Threat Intelligence' right after 'Intake and triage'
across all remaining rule-specific Cymbal playbooks.

Calls wire_threat_intel_block.py --apply for each eligible playbook and verifies
trigger_intact=True, ti_ref=True, copies=1, and 0 duplicates.
"""
import json
import subprocess
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

PY = "$HOME/.venvs/secops_sdk/bin/python3"
SCRIPT = "./soar/wire_threat_intel_block.py"
TI_BLOCK_NAME = "Cymbal Block Threat Intelligence"


def main():
    a = GoogleSecOpsAdapter()
    ti_blk = c.SavedBlock(a, TI_BLOCK_NAME)
    cards = sorted(
        (x for x in a.get_playbook_menu_cards() if (x.get("name") or "").startswith("Cymbal ")),
        key=lambda x: x["name"],
    )

    updated, skipped, failed = [], [], []
    for card in cards:
        nm = card["name"]
        d = a.get_playbook_full_info(card["identifier"])
        if d.get("playbookType") != "REGULAR":
            continue
        if ti_blk.id in json.dumps(d):
            skipped.append((nm, "already wired"))
            continue
        has_intake = any(
            s.get("actionName") == "NestedAction" and "intake" in (s.get("instanceName") or "").lower()
            for s in d.get("steps", [])
        )
        if not has_intake:
            skipped.append((nm, "no intake block"))
            continue

        res = subprocess.run([PY, SCRIPT, nm, "--apply"], capture_output=True, text=True)
        out = (res.stdout + res.stderr).strip().splitlines()
        last = out[-1] if out else "NO OUTPUT"
        if res.returncode == 0 and "SAVED |" in last and "trigger_intact=True" in last and "ti_ref=True" in last and "copies=1" in last:
            updated.append((nm, last))
            print(f"OK   | {nm} | {last}", flush=True)
        else:
            failed.append((nm, last))
            print(f"FAIL | {nm} | {last}", flush=True)

    # Final duplicate check
    final_cards = [x for x in a.get_playbook_menu_cards() if (x.get("name") or "").startswith("Cymbal ")]
    counts = {}
    for x in final_cards:
        counts[x["name"]] = counts.get(x["name"], 0) + 1
    dups = {k: v for k, v in counts.items() if v > 1}
    print(f"\nSUMMARY | updated={len(updated)} | skipped={len(skipped)} | failed={len(failed)} | duplicates={dups}", flush=True)
    for nm, reason in skipped:
        print(f"  SKIP | {nm}: {reason}", flush=True)
    if failed or dups:
        sys.exit(1)


if __name__ == "__main__":
    main()
