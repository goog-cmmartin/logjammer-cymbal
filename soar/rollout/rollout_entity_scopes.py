#!/usr/bin/env python3
"""In-place rollout of Entity Scopes (SelectedScopeName) across Cymbal SOAR blocks and playbooks.

Patches NESTED blocks first, then re-fetches and patches REGULAR playbooks so parent
optimistic-concurrency versions stay fresh and all existing rollout wiring (Threat Intel,
Conditional Intake, triggers, creator UUIDs) is preserved intact.

Usage:
  rollout_entity_scopes.py            # dry-run
  rollout_entity_scopes.py --apply    # apply and verify on tenant
"""
import os
import sys
import google.auth
from google.auth.transport.requests import AuthorizedSession

NESTED_PATCHES = {
    "Cymbal Block Network Block": {
        "FortiGate add address to block group": "All IP addresses",
        "Palo Alto add address to block group": "All IP addresses",
    },
    "Cymbal Block Endpoint Containment": {
        "Run full antivirus scan": "All hostnames",
        "Isolate hosts": "All hostnames",
    },
    "Cymbal Block Identity Containment": {
        "Remove malicious inbox rules": "All users",
    },
}

REGULAR_PATCHES = {
    "Cymbal Agentic Probing and Password Spray Response": {
        "Okta check targeted accounts for a successful sign-in": "All users",
        "Approve containment": "All IP addresses",
    },
    "Cymbal Bank Endpoint and Hybrid Identity Response": {
        "Defender list machine logon users": "All hostnames",
        "Approve containment": "All users",
    },
    "Cymbal Business Email Compromise and Fraud Response": {
        "Approve containment and payment hold": "All users",
    },
    "Cymbal Chrome Enterprise DLP and Shadow AI Response": {
        "Approve containment": "All users",
    },
    "Cymbal Edge and Perimeter Intrusion Response": {
        "Approve containment": "All IP addresses",
        "Quarantine appliance instance": "All hostnames",
    },
    "Cymbal Endpoint RMM and Tier0 Intrusion Response": {
        "Defender list machine logon users": "All hostnames",
        "Approve containment": "All hostnames",
    },
    "Cymbal GCE Cryptomining and VMTD Response": {
        "GCE remove external IP addresses": "All hostnames",
        "GCE stop compromised instance": "All hostnames",
        "GCE enrich compute instance": "All hostnames",
        "CrowdStrike Falcon get Windows host info": "All hostnames",
        "CrowdStrike Falcon contain Windows host": "All hostnames",
        "Approve GCE cryptominer containment": "All hostnames",
    },
    "Cymbal GitHub Enterprise and Code Repository Response": {
        "GSuite search developer activity": "All users",
        "Approve GitHub and SSO containment": "All users",
    },
    "Cymbal Google Workspace Admin Takeover and DLP Response": {
        "GSuite list user privileges": "All users",
        "GSuite search admin and Drive activity": "All users",
        "GSuite revoke user session": "All users",
        "Approve Workspace containment": "All users",
    },
    "Cymbal Identity Account Takeover Response": {
        "List mailbox inbox rules": "All users",
        "Approve containment": "All users",
    },
    "Cymbal Insider and Data Loss Response": {
        "Approve containment": "All users",
    },
    "Cymbal Linux Endpoint Privilege Escalation and Persistence Response": {
        "CrowdStrike Falcon get Linux host info": "All hostnames",
        "CrowdStrike Falcon list host vulnerabilities": "All hostnames",
        "CrowdStrike Falcon contain Linux endpoint": "All hostnames",
        "CrowdStrike Falcon upload C2 IOC": "All IP addresses",
        "Approve Linux host containment": "All hostnames",
    },
    "Cymbal Model Armor AI Guardrail Response": {
        "GSuite search caller activity": "All users",
    },
    "Cymbal OT Lateral Movement and ICS Response": {
        "Defender list jump host logon users": "All hostnames",
        "Approve IT/OT boundary containment": "All hostnames",
    },
    "Cymbal Okta Identity Attack Response": {
        "Okta check targeted accounts for a successful sign-in": "All users",
        "Approve account containment": "All users",
        "Approve source block": "All IP addresses",
    },
    "Cymbal PROMPTFLUX AI Polymorphic Malware Response": {
        "CrowdStrike Falcon get Windows host info": "All hostnames",
        "CrowdStrike Falcon contain Windows host": "All hostnames",
        "CrowdStrike Falcon upload PROMPTFLUX IOCs": "All file hashes",
        "Approve PROMPTFLUX containment": "All hostnames",
    },
    "Cymbal Ransomware and Endpoint Intrusion Response": {
        "Defender list machine logon users": "All hostnames",
        "Approve containment": "All hostnames",
    },
}


def _build_base() -> str:
    proj = os.environ["SECOPS_PROJECT_NUMBER"]
    loc = os.environ.get("SECOPS_LOCATION", "us")
    cust = os.environ["SECOPS_CUSTOMER_ID"]
    return f"https://{loc}-chronicle.googleapis.com/v1alpha/projects/{proj}/locations/{loc}/instances/{cust}"


def _list_cards(sess: AuthorizedSession, base: str, kinds: list[str]) -> dict[str, list[dict]]:
    r = sess.post(f"{base}/legacyPlaybooks:legacyGetWorkflowMenuCardsWithEnvFilter", json={"legacyPayload": kinds})
    r.raise_for_status()
    cards = r.json().get("payload", r.json()) if isinstance(r.json(), dict) else r.json()
    by_name: dict[str, list[dict]] = {}
    for c in cards:
        by_name.setdefault(c["name"], []).append(c)
    return by_name


def _apply_group(sess: AuthorizedSession, base: str, kind: str, patches: dict[str, dict[str, str]], apply: bool):
    by_name = _list_cards(sess, base, [kind])
    updated, skipped, failed = 0, 0, []
    for pb_name, step_scopes in patches.items():
        matches = by_name.get(pb_name, [])
        if len(matches) != 1:
            failed.append((pb_name, f"expected 1 card, found {len(matches)}"))
            print(f"FAIL | {pb_name} | expected 1 card, found {len(matches)}", flush=True)
            continue
        ident = matches[0]["identifier"]
        rf = sess.get(f"{base}/legacyPlaybooks:legacyGetWorkflowFullInfoWithEnvFilterByIdentifier", params={"workflowIdentifier": ident})
        rf.raise_for_status()
        doc = rf.json().get("payload", rf.json())
        changes = []
        matched_steps = set()
        for s in doc.get("steps", []):
            inst = s.get("instanceName")
            if inst not in step_scopes:
                continue
            matched_steps.add(inst)
            target = step_scopes[inst]
            found = False
            for p in s.get("parameters", []):
                if p.get("name") == "SelectedScopeName":
                    old = p.get("value")
                    if old != target:
                        p["value"] = target
                        changes.append((inst, old, target))
                    found = True
                    break
            if not found:
                s.setdefault("parameters", []).append({"name": "SelectedScopeName", "value": target, "isMandatory": False})
                changes.append((inst, None, target))
        missing = set(step_scopes) - matched_steps
        if missing:
            failed.append((pb_name, f"missing steps: {sorted(missing)}"))
            print(f"FAIL | {pb_name} | missing steps: {sorted(missing)}", flush=True)
            continue
        if not changes:
            skipped += 1
            print(f"SKIP | {pb_name} | already scoped", flush=True)
            continue
        if not apply:
            updated += 1
            print(f"PLAN | {pb_name} | {len(changes)} steps -> {changes}", flush=True)
            continue
        rs = sess.post(f"{base}/legacyPlaybooks:legacySaveWorkflowDefinitions", json=doc)
        if not rs.ok:
            failed.append((pb_name, f"HTTP {rs.status_code}: {rs.text[:250]}"))
            print(f"FAIL | {pb_name} | HTTP {rs.status_code}: {rs.text[:200]}", flush=True)
            continue
        saved = rs.json()
        new_id = (saved.get("payload") or saved).get("identifier") or ident
        rv = sess.get(f"{base}/legacyPlaybooks:legacyGetWorkflowFullInfoWithEnvFilterByIdentifier", params={"workflowIdentifier": new_id})
        rv.raise_for_status()
        vdoc = rv.json().get("payload", rv.json())
        bad = []
        for s in vdoc.get("steps", []):
            inst = s.get("instanceName")
            if inst in step_scopes:
                got = next((p.get("value") for p in s.get("parameters", []) if p.get("name") == "SelectedScopeName"), None)
                if got != step_scopes[inst]:
                    bad.append((inst, got, step_scopes[inst]))
        if bad:
            failed.append((pb_name, f"verify mismatch: {bad}"))
            print(f"FAIL | {pb_name} | verify mismatch: {bad}", flush=True)
        else:
            updated += 1
            print(f"OK   | {pb_name} | {len(changes)} steps updated | rules={len(vdoc.get('trigger', {}).get('conditions', []))}", flush=True)
    return updated, skipped, failed


def main():
    apply = "--apply" in sys.argv
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    sess = AuthorizedSession(creds)
    base = _build_base()

    print(f"=== Phase 1: NESTED blocks (apply={apply}) ===", flush=True)
    u1, s1, f1 = _apply_group(sess, base, "NESTED", NESTED_PATCHES, apply)

    print(f"\n=== Phase 2: REGULAR playbooks (apply={apply}) ===", flush=True)
    u2, s2, f2 = _apply_group(sess, base, "REGULAR", REGULAR_PATCHES, apply)

    # Final duplicate check across all Cymbal playbooks & blocks
    all_cards = _list_cards(sess, base, ["NESTED", "REGULAR"])
    dups = {k: len(v) for k, v in all_cards.items() if k.startswith("Cymbal") and len(v) > 1}
    print(f"\nSUMMARY | nested(upd={u1}, skip={s1}, fail={len(f1)}) | regular(upd={u2}, skip={s2}, fail={len(f2)}) | duplicates={dups}", flush=True)
    if f1 or f2 or dups:
        sys.exit(1)


if __name__ == "__main__":
    main()
