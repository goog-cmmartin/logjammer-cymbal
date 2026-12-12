#!/usr/bin/env python3
"""Self-contained builder for 'Cymbal NemesIIS Web RCE Response' (use case 32, NEMESIIS_IIS_RCE).

Clones step templates directly from the live tenant's 'Cymbal Agentic Probing and Password Spray Response'
playbook, reuses the live shared blocks ('Cymbal Block Intake and Triage', 'Cymbal Block Network Block',
'Cymbal Block Close Out'), adds entity-scoped host isolation (CrowdStrikeFalcon Contain Endpoint on
All hostnames), and deploys enabled for Cymbal Fintech.

Usage:
  build_nemesiis.py [--disabled]
"""
import copy
import json
import os
import sys
import time
import uuid

from adapters.google_secops import GoogleSecOpsAdapter

PLAYBOOK = "Cymbal NemesIIS Web RCE Response"
TEMPLATE_PB = "Cymbal Agentic Probing and Password Spray Response"
RULES = [
    "cymbal_fin_web_iis_nemesiis_cookieless_rce_exploit",
    "cymbal_fin_endpoint_sysmon_iis_vbc_compiler_and_shell_spawn",
    "cymbal_fin_web_multi_source_nemesiis_rce_and_post_exploit",
]


def set_param(step: dict, name: str, value) -> None:
    for p in step.setdefault("parameters", []):
        if p.get("name") == name:
            if value is None:
                p.pop("value", None)
            else:
                p["value"] = value
            return
    entry = {"name": name, "isMandatory": False}
    if value is not None:
        entry["value"] = value
    step["parameters"].append(entry)


def main():
    enabled = "--disabled" not in sys.argv
    adapter = GoogleSecOpsAdapter(
        customer_id=os.environ.get("SECOPS_CUSTOMER_ID") or os.environ.get("CHRONICLE_CUSTOMER_ID") or os.environ["CUSTOMER_ID"],
        project_id=os.environ.get("GCP_PROJECT_ID") or os.environ.get("SECOPS_PROJECT_ID") or os.environ.get("PROJECT_NUMBER") or os.environ["PROJECT_ID"],
        location=os.environ.get("SECOPS_REGION") or os.environ.get("CHRONICLE_REGION") or os.environ.get("REGION", "us"),
    )

    cards = adapter.get_playbook_menu_cards(playbook_types=["REGULAR"]) or []
    existing = next((c for c in cards if c.get("name") == PLAYBOOK), None)
    tmpl_card = next((c for c in cards if c.get("name") == TEMPLATE_PB), None)
    if not tmpl_card:
        raise RuntimeError(f"Template playbook '{TEMPLATE_PB}' not found on tenant.")

    tmpl_doc = adapter.get_playbook_full_info(tmpl_card["identifier"])
    t_steps = tmpl_doc.get("steps") or []
    t_action = next(s for s in t_steps if s.get("type") == "ACTION")
    t_question = next(s for s in t_steps if s.get("type") == "MULTI_CHOICE_QUESTION")
    t_block_intake = next(s for s in t_steps if s.get("instanceName") == "Intake and triage")
    t_block_net = next(s for s in t_steps if s.get("instanceName") == "Network block")
    t_block_close = next(s for s in t_steps if s.get("instanceName") == "Close out")

    # Resolve shared fallback instances
    inst_res = adapter.list_all_integration_instances() or {}
    fallback = {}
    for inst in (inst_res.get("integrationInstances") or []):
        ig = inst.get("integrationIdentifier")
        iid = inst.get("identifier")
        if not ig or not iid:
            continue
        if ig not in fallback or inst.get("environment") == "*":
            fallback[ig] = iid

    now_ms = str(int(time.time() * 1000))
    if existing:
        ex_full = adapter.get_playbook_full_info(existing["identifier"])
        pb_id = ex_full["identifier"]
        shell = copy.deepcopy(ex_full)
        for k in ("steps", "stepsRelations", "overviewTemplates"):
            shell.pop(k, None)
        orig_id = ex_full.get("originalPlaybookIdentifier") or pb_id
        created_ms = ex_full.get("creationTimeUnixTimeInMs") or now_ms
        version = str(ex_full.get("version") or "0")
    else:
        pb_id = str(uuid.uuid4())
        shell = copy.deepcopy(tmpl_doc)
        for k in ("id", "steps", "stepsRelations", "overviewTemplates"):
            shell.pop(k, None)
        orig_id = pb_id
        created_ms = now_ms
        version = "0"

    shell.update({
        "identifier": pb_id,
        "originalPlaybookIdentifier": orig_id,
        "name": PLAYBOOK,
        "description": (
            "Cymbal Demoverse 2026. Response to Microsoft IIS + ASP.NET CVE-2026-142748 "
            "(NemesIIS) exploitation on Cymbal Fintech IIS web servers (CYM-FIN-WEB01/02). "
            "Runs intake triage, requests analyst approval, blocks attacker IPs at the perimeter, "
            "isolates the compromised IIS host, and records patching and token-revocation follow-up."
        ),
        "environments": ["Cymbal Fintech"],
        "isEnabled": enabled,
        "isDebugMode": False,
        "creationTimeUnixTimeInMs": created_ms,
        "modificationTimeUnixTimeInMs": now_ms,
        "version": version,
        "overviewTemplates": [],
        "trigger": {
            "identifier": str(uuid.uuid4()),
            "type": "RULE_NAME",
            "logicalOperator": "OR",
            "reactionLogicalOperator": "OR",
            "conditions": [{"value": r, "matchType": "EQUAL"} for r in RULES],
        },
    })

    def make_action(title, ig, act, params, scope="All entities", mock=False, mock_json=None, desc=""):
        full = f"{ig}_{act}"
        s = copy.deepcopy(t_action)
        s.update({
            "identifier": str(uuid.uuid4()),
            "originalStepIdentifier": str(uuid.uuid4()),
            "instanceName": title,
            "name": full,
            "actionName": full,
            "integration": ig,
            "description": desc,
            "workflowIdentifier": pb_id,
            "isAutomatic": True,
            "autoSkipOnFailure": True,
            "isDebugMockData": mock,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
        })
        s.pop("debugData", None)
        if mock and mock_json is not None:
            s["debugData"] = {"debugOutput": "Simulated step", "debugResultValue": "true", "debugJsonResult": json.dumps(mock_json)}
        set_param(s, "ScriptName", full)
        set_param(s, "ScriptParametersEntityFields", json.dumps(params))
        set_param(s, "SelectedScopeName", scope)
        set_param(s, "IntegrationInstance", "AutomaticEnvironment")
        set_param(s, "FallbackIntegrationInstance", fallback.get(ig))
        return s

    def clone_block(tmpl_b, title):
        b = copy.deepcopy(tmpl_b)
        b.update({
            "identifier": str(uuid.uuid4()),
            "originalStepIdentifier": str(uuid.uuid4()),
            "instanceName": title,
            "workflowIdentifier": pb_id,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
        })
        return b

    s_tag = make_action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal NemesIIS RCE", "Delimiter": ""}, scope="All entities")
    s_intake = clone_block(t_block_intake, "Intake and triage")

    s_q = copy.deepcopy(t_question)
    s_q.update({
        "identifier": str(uuid.uuid4()),
        "originalStepIdentifier": str(uuid.uuid4()),
        "instanceName": "Approve containment",
        "workflowIdentifier": pb_id,
        "creationTimeUnixTimeInMs": now_ms,
        "modificationTimeUnixTimeInMs": now_ms,
    })
    set_param(
        s_q,
        "Question",
        "Approve containment for suspected CVE-2026-142748 (NemesIIS) RCE? The source IP will be blocked and the affected IIS host (CYM-FIN-WEB01/02) will be isolated. Product containment steps are simulated.",
    )
    set_param(s_q, "SelectedScopeName", "All hostnames")

    s_net = clone_block(t_block_net, "Network block")
    s_iso = make_action(
        "Isolate compromised IIS host",
        "CrowdStrikeFalcon",
        "Contain Endpoint",
        {},
        scope="All hostnames",
        mock=True,
        mock_json=[{"status": "contained", "hostname": "CYM-FIN-WEB01", "reason": "CVE-2026-142748 NemesIIS containment (simulated)"}],
        desc="Simulated step. No call was made to the product.",
    )
    s_follow = make_action(
        "Record NemesIIS patching follow up",
        "Siemplify",
        "Add General Insight",
        {
            "Title": "NemesIIS (CVE-2026-142748) remediation required",
            "Message": (
                "Apply the Dec 2026 Microsoft IIS / .NET Framework security update for CVE-2026-142748, "
                "set httpRuntime targetFramework >= 4.6.2 (disabling Switch.System.IO.UseLegacyPathHandling), "
                "clear Temporary ASP.NET Files, and rotate credentials for sa-fintech-portal@cymbal-fintech-ai.iam.gserviceaccount.com."
            ),
            "Triggered By": "Cymbal Demoverse playbook",
        },
        scope="All entities",
    )
    s_close = clone_block(t_block_close, "Close out")
    s_no = make_action(
        "Record containment declined",
        "Siemplify",
        "Case Comment",
        {"Comment": "Containment was declined by the analyst. No containment step ran."},
        scope="All entities",
    )

    steps = [s_tag, s_intake, s_q, s_net, s_iso, s_follow, s_close, s_no]
    rels = [
        {"fromStep": s_tag["identifier"], "toStep": s_intake["identifier"], "destinationActionStatus": "FAULTED"},
        {"fromStep": s_intake["identifier"], "toStep": s_q["identifier"], "destinationActionStatus": "FAULTED"},
        {"condition": "1", "fromStep": s_q["identifier"], "toStep": s_net["identifier"], "destinationActionStatus": "FAULTED"},
        {"condition": "2", "fromStep": s_q["identifier"], "toStep": s_no["identifier"], "destinationActionStatus": "FAULTED"},
        {"fromStep": s_net["identifier"], "toStep": s_iso["identifier"], "destinationActionStatus": "FAULTED"},
        {"fromStep": s_iso["identifier"], "toStep": s_follow["identifier"], "destinationActionStatus": "FAULTED"},
        {"fromStep": s_follow["identifier"], "toStep": s_close["identifier"], "destinationActionStatus": "FAULTED"},
    ]

    payload = dict(shell, steps=steps, stepsRelations=rels)
    saved = adapter.save_playbook(payload)
    new_id = (saved.get("payload") or saved).get("identifier") or pb_id
    ver = adapter.get_playbook_full_info(new_id)
    print(json.dumps({
        "status": "UPDATED" if existing else "CREATED",
        "name": ver.get("name"),
        "identifier": ver.get("identifier"),
        "isEnabled": ver.get("isEnabled"),
        "environments": ver.get("environments"),
        "steps": len(ver.get("steps") or []),
        "trigger_rules": [c.get("value") for c in (ver.get("trigger") or {}).get("conditions") or []],
    }, indent=2))


if __name__ == "__main__":
    main()
