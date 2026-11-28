"""Batch rollout of once-per-case decision gating across all remaining single-question Cymbal Response playbooks.
Calls add_once_per_case.py --apply for each playbook and summarizes results.
Usage: rollout_once_per_case.py"""
import re, subprocess, sys
from adapters.google_secops import GoogleSecOpsAdapter

PY = "$HOME/.venvs/secops_sdk/bin/python"
SCRIPT = "./soar/add_once_per_case.py"
EXPLICIT_KEYS = {
    "Cymbal Identity Account Takeover Response": "cymbal_decision_identity_takeover",
    "Cymbal Ransomware and Endpoint Intrusion Response": "cymbal_decision_ransomware_endpoint",
    "Cymbal Business Email Compromise and Fraud Response": "cymbal_decision_bec_fraud",
    "Cymbal Edge and Perimeter Intrusion Response": "cymbal_decision_edge_perimeter",
    "Cymbal Cloud and Non Human Identity Response": "cymbal_decision_cloud_identity",
    "Cymbal Insider and Data Loss Response": "cymbal_decision_insider",
    "Cymbal Agentic Probing and Password Spray Response": "cymbal_decision_agentic_probing",
}

def key_for(name):
    if name in EXPLICIT_KEYS:
        return EXPLICIT_KEYS[name]
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower().replace("cymbal ", "").replace(" response", "")).strip("_")
    return f"cymbal_decision_{slug[:36]}"

a = GoogleSecOpsAdapter()
updated, skipped, failed = [], [], []
for card in sorted((c for c in a.get_playbook_menu_cards() if (c.get("name") or "").startswith("Cymbal ")), key=lambda c: c["name"]):
    d = a.get_playbook_full_info(card["identifier"])
    if d.get("playbookType") != "REGULAR":
        continue
    name = d["name"]
    qs = [s for s in d.get("steps", []) if s.get("type") == "MULTI_CHOICE_QUESTION"]
    if len(qs) != 1:
        skipped.append((name, f"{len(qs)} questions"))
        continue
    if any(s.get("actionName") == "Tools_Get Context Value" for s in d.get("steps", [])):
        skipped.append((name, "already gated"))
        continue
    key = key_for(name)
    res = subprocess.run([PY, SCRIPT, name, key, "--apply"], capture_output=True, text=True)
    out = (res.stdout + res.stderr).strip().splitlines()
    last = out[-1] if out else "NO OUTPUT"
    if res.returncode == 0 and "SAVED IN PLACE:" in last and "trigger_intact=True" in last and "copies=1" in last:
        updated.append((name, key, last))
        print(f"OK   | {name} -> {key} | {last}", flush=True)
    else:
        failed.append((name, key, "\n".join(out[-5:])))
        print(f"FAIL | {name} -> {key} | {' | '.join(out[-3:])}", flush=True)

print(f"\nSUMMARY: updated={len(updated)} skipped={len(skipped)} failed={len(failed)}")
for n, why in skipped:
    print(f"  SKIP: {n} ({why})")
for n, k, err in failed:
    print(f"  FAIL: {n} ({k}): {err}")
sys.exit(1 if failed else 0)
