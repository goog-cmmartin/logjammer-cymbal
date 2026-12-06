#!/usr/bin/env python3
"""Builds and deploys:
  1. 'Cymbal Block AI Response Advisor' (NESTED block) — drop into any playbook.
  2. 'Cymbal AI Response Advisor' (REGULAR playbook, manual-attach) — includes a
     pre-defined full-width HTML Overview Widget ('AI Response Advisor') using
     SecOpsSDKEngine's adaptive dark/light theme scheme.

Usage:
  build_ai_response_advisor.py [--model gemini-4-hydrogen]
"""
import copy
import json
import os
import sys
import time
import uuid
import google.auth
from google.auth.transport.requests import AuthorizedSession

BLOCK_NAME = "Cymbal Block AI Response Advisor"
PLAYBOOK_NAME = "Cymbal AI Response Advisor"
STEP_INSTANCE_NAME = "Generate AI Response Plan_1"
WIDGET_HTML_PATH = os.environ.get(
    "SECOPS_SDK_WIDGET_HTML",
    os.path.expanduser("~/GitHub/secops_soar_adk/integrations/secops_sdk_engine/widgets/ai_response_advisor_view.html"),
)
CYMBAL_ENVS = ["Cymbal Group HQ", "Cymbal Bank", "Cymbal Fintech", "Cymbal Labs", "Default Environment"]


def _build_base() -> str:
    proj = os.environ["SECOPS_PROJECT_NUMBER"]
    loc = os.environ.get("SECOPS_LOCATION", "us")
    cust = os.environ["SECOPS_CUSTOMER_ID"]
    return f"https://{loc}-chronicle.googleapis.com/v1alpha/projects/{proj}/locations/{loc}/instances/{cust}"


def _set_param(step: dict, name: str, value) -> None:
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


def _list_cards(sess: AuthorizedSession, base: str, kinds: list[str]) -> list[dict]:
    r = sess.post(f"{base}/legacyPlaybooks:legacyGetWorkflowMenuCardsWithEnvFilter", json={"legacyPayload": kinds})
    r.raise_for_status()
    return r.json().get("payload", r.json()) if isinstance(r.json(), dict) else r.json()


def _get_full(sess: AuthorizedSession, base: str, ident: str) -> dict:
    r = sess.get(
        f"{base}/legacyPlaybooks:legacyGetWorkflowFullInfoWithEnvFilterByIdentifier",
        params={"workflowIdentifier": ident},
    )
    r.raise_for_status()
    return r.json().get("payload", r.json())


def _get_sdk_engine_instance_id(sess: AuthorizedSession, base: str) -> str:
    r = sess.get(f"{base}/integrations/SecOpsSDKEngine/integrationInstances", params={"pageSize": 20})
    r.raise_for_status()
    insts = r.json().get("integrationInstances") or []
    assert insts, "No SecOpsSDKEngine integration instance found on tenant"
    # Prefer shared '*' instance
    insts.sort(key=lambda x: (0 if x.get("environment") == "*" else 1, x.get("displayName", "")))
    best = insts[0]
    return best.get("identifier") or str(best.get("name", "")).split("/")[-1]


def main():
    model = "gemini-4-hydrogen"
    for i, arg in enumerate(sys.argv[1:]):
        if arg == "--model" and i + 2 < len(sys.argv):
            model = sys.argv[i + 2]

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    sess = AuthorizedSession(creds)
    base = _build_base()

    sdk_inst_id = _get_sdk_engine_instance_id(sess, base)
    print(f"Using SecOpsSDKEngine instance: {sdk_inst_id}")

    # Load adaptive dark/light HTML widget and bind to STEP_INSTANCE_NAME
    widget_html = open(WIDGET_HTML_PATH, encoding="utf-8").read()
    widget_html = widget_html.replace("[{stepInstanceName}.JsonResult]", f"[{STEP_INSTANCE_NAME}.JsonResult]")

    # Fetch live templates from tenant (REGULAR w/ HTML overviewTemplate, and NESTED w/ ACTION + OUTPUT)
    all_cards = _list_cards(sess, base, ["REGULAR", "NESTED"])
    by_name = {c["name"]: c for c in all_cards}

    # Delete existing copies if re-running so updates are clean
    to_delete = [c["identifier"] for c in all_cards if c["name"] in (BLOCK_NAME, PLAYBOOK_NAME)]
    if to_delete:
        rd = sess.post(f"{base}/legacyPlaybooks:legacyDeleteWorkflowDefinitions", json={"workflowIdentifiers": to_delete})
        print(f"Removed existing ({len(to_delete)}): HTTP {rd.status_code}")

    # Template 1: Demoverse Tools for overviewTemplates HTML widget schema
    dt_card = by_name.get("Demoverse Tools")
    assert dt_card, "Demoverse Tools playbook not found for overviewTemplates schema"
    dt_doc = _get_full(sess, base, dt_card["identifier"])
    tmpl_ot = copy.deepcopy(dt_doc["overviewTemplates"][0])
    tmpl_widget = next(w for w in tmpl_ot["widgets"] if (w.get("metadata") or {}).get("type") == "HTML")

    # Template 2: Cymbal Edge playbook for REGULAR shell & ACTION step
    edge_card = by_name.get("Cymbal Edge and Perimeter Intrusion Response")
    assert edge_card, "Cymbal Edge playbook not found"
    edge_doc = _get_full(sess, base, edge_card["identifier"])
    t_action = copy.deepcopy(next(s for s in edge_doc["steps"] if s.get("type") == "ACTION"))

    # Template 3: Cymbal Block Endpoint Containment for NESTED shell & OUTPUT step
    ep_card = by_name.get("Cymbal Block Endpoint Containment")
    assert ep_card, "Cymbal Block Endpoint Containment not found"
    ep_doc = _get_full(sess, base, ep_card["identifier"])
    t_output = copy.deepcopy(next(s for s in ep_doc["steps"] if s.get("type") == "OUTPUT"))

    action_params = {
        "Case ID": "",
        "Model": model,
        "Include Unconfigured Instances": "true",
        "Max Playbooks To Inspect": "5",
        "Create Draft Playbook": "false",
        "Draft Playbook Category": "Cymbal",
        "Post Wall Comment": "true",
    }

    def _make_action_step(wf_id: str, now_ms: str) -> dict:
        s = copy.deepcopy(t_action)
        sid = str(uuid.uuid4())
        osid = str(uuid.uuid4())
        s.update({
            "identifier": sid,
            "originalStepIdentifier": osid,
            "instanceName": STEP_INSTANCE_NAME,
            "name": "SecOpsSDKEngine_Generate AI Response Plan",
            "actionName": "SecOpsSDKEngine_Generate AI Response Plan",
            "integration": "SecOpsSDKEngine",
            "description": "Generates a grounded dynamic containment plan, matches existing playbooks, and identifies coverage gaps.",
            "workflowIdentifier": wf_id,
            "isAutomatic": True,
            "autoSkipOnFailure": False,
            "isDebugMockData": False,
            "isTouchedByAi": False,
            "creationTimeUnixTimeInMs": now_ms,
            "modificationTimeUnixTimeInMs": now_ms,
        })
        s.pop("debugData", None)
        _set_param(s, "ScriptName", "SecOpsSDKEngine_Generate AI Response Plan")
        _set_param(s, "ScriptParametersEntityFields", json.dumps(action_params))
        _set_param(s, "SelectedScopeName", "All entities")
        _set_param(s, "IntegrationInstance", "AutomaticEnvironment")
        _set_param(s, "FallbackIntegrationInstance", sdk_inst_id)
        _set_param(s, "AsyncPollingInterval", None)
        _set_param(s, "AsyncActionTimeout", None)
        return s

    now_ms = str(int(time.time() * 1000))

    # =========================================================================
    # 1. Build & Save NESTED Block: Cymbal Block AI Response Advisor
    # =========================================================================
    blk_id = str(uuid.uuid4())
    blk_shell = copy.deepcopy(ep_doc)
    for k in ("id", "steps", "stepsRelations", "overviewTemplates"):
        blk_shell.pop(k, None)
    blk_shell.update({
        "identifier": blk_id,
        "originalPlaybookIdentifier": blk_id,
        "name": BLOCK_NAME,
        "description": "Reusable SecOpsSDKEngine block: generates a grounded AI dynamic containment plan, matches existing playbooks, and posts a Case Wall summary.",
        "environments": CYMBAL_ENVS,
        "categoryName": edge_doc.get("categoryName", "Cymbal"),
        "categoryId": edge_doc.get("categoryId", 4),
        "isEnabled": True,
        "isDebugMode": False,
        "creationTimeUnixTimeInMs": now_ms,
        "modificationTimeUnixTimeInMs": now_ms,
        "debugData": {},
        "version": "0",
        "trigger": {
            "identifier": str(uuid.uuid4()),
            "type": "GET_INPUTS",
            "logicalOperator": "AND",
            "reactionLogicalOperator": "OR",
        },
    })
    blk_action = _make_action_step(blk_id, now_ms)
    blk_out = copy.deepcopy(t_output)
    blk_out.update({
        "identifier": str(uuid.uuid4()),
        "originalStepIdentifier": str(uuid.uuid4()),
        "instanceName": "Output",
        "workflowIdentifier": blk_id,
        "creationTimeUnixTimeInMs": now_ms,
        "modificationTimeUnixTimeInMs": now_ms,
        "isDebugMockData": False,
    })
    blk_out.pop("debugData", None)
    blk_payload = dict(
        blk_shell,
        steps=[blk_action, blk_out],
        stepsRelations=[{"fromStep": blk_action["identifier"], "toStep": blk_out["identifier"], "destinationActionStatus": "FAULTED"}],
    )
    rb = sess.post(f"{base}/legacyPlaybooks:legacySaveWorkflowDefinitions", json=blk_payload)
    print(f"Save NESTED block '{BLOCK_NAME}': HTTP {rb.status_code}")
    if not rb.ok:
        print("  ERROR:", rb.text[:500])
        sys.exit(1)
    blk_new_id = (rb.json().get("payload") or rb.json()).get("identifier") or blk_id
    blk_v = _get_full(sess, base, blk_new_id)
    print(f"  VERIFIED block id={blk_new_id} | steps={len(blk_v.get('steps', []))} | envs={blk_v.get('environments')}")

    # =========================================================================
    # 2. Build & Save REGULAR Playbook: Cymbal AI Response Advisor (+ HTML Widget)
    # =========================================================================
    pb_id = str(uuid.uuid4())
    pb_shell = copy.deepcopy(edge_doc)
    for k in ("id", "steps", "stepsRelations", "overviewTemplates"):
        pb_shell.pop(k, None)

    pb_action = _make_action_step(pb_id, now_ms)

    ot_id = str(uuid.uuid4())
    w_id = str(uuid.uuid4())
    widget = copy.deepcopy(tmpl_widget)
    widget["metadata"] = {
        "identifier": w_id,
        "title": "AI Response Advisor",
        "width": "FULL_WIDTH",
        "order": 1,
        "type": "HTML",
        "templateIdentifier": ot_id,
        "presentIfEmpty": False,
        "conditionsGroup": {
            "logicalOperator": "AND",
            "conditions": [
                {
                    "fieldName": f"[{STEP_INSTANCE_NAME}.JsonResult]",
                    "matchType": "NOT_CONTAINS",
                    "value": "JsonResult",
                }
            ],
        },
    }
    widget["config"] = {
        "type": 3,
        "widgetDefinitionScope": 2,
        "htmlContent": widget_html,
        "htmlHeight": 640,
        "safeRendering": False,
    }
    ot = copy.deepcopy(tmpl_ot)
    ot.pop("id", None)
    ot.update({
        "identifier": ot_id,
        "name": "AI Response Advisor View",
        "playbookIdentifier": pb_id,
        "creationTimeUnixTimeInMs": now_ms,
        "widgets": [widget],
    })

    pb_shell.update({
        "identifier": pb_id,
        "originalPlaybookIdentifier": pb_id,
        "name": PLAYBOOK_NAME,
        "description": "Manual-attach playbook: runs SecOpsSDKEngine Generate AI Response Plan and displays the interactive dark/light AI Response Advisor HTML widget on the alert/case overview.",
        "environments": CYMBAL_ENVS,
        "categoryName": edge_doc.get("categoryName", "Cymbal"),
        "categoryId": edge_doc.get("categoryId", 4),
        "priority": 1,
        "isEnabled": True,
        "isDebugMode": False,
        "creationTimeUnixTimeInMs": now_ms,
        "modificationTimeUnixTimeInMs": now_ms,
        "debugData": {},
        "version": "0",
        "trigger": {
            "identifier": str(uuid.uuid4()),
            "type": "RULE_NAME",
            "logicalOperator": "OR",
            "reactionLogicalOperator": "OR",
            "conditions": [{"value": "manual_attach_ai_response_advisor", "matchType": "EQUAL"}],
        },
        "overviewTemplates": [ot],
    })

    pb_payload = dict(pb_shell, steps=[pb_action], stepsRelations=[])
    rp = sess.post(f"{base}/legacyPlaybooks:legacySaveWorkflowDefinitions", json=pb_payload)
    print(f"Save REGULAR playbook '{PLAYBOOK_NAME}': HTTP {rp.status_code}")
    if not rp.ok:
        print("  ERROR:", rp.text[:600])
        sys.exit(1)
    pb_new_id = (rp.json().get("payload") or rp.json()).get("identifier") or pb_id
    pb_v = _get_full(sess, base, pb_new_id)
    ots = pb_v.get("overviewTemplates") or []
    w_count = sum(len(t.get("widgets") or []) for t in ots)
    print(f"  VERIFIED playbook id={pb_new_id} | steps={len(pb_v.get('steps', []))} | overviewTemplates={len(ots)} | widgets={w_count}")


if __name__ == "__main__":
    main()
