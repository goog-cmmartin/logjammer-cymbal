"""Builder for Cymbal Demoverse SOAR playbooks and blocks.

Every step is cloned from a step of the same type in a known-good tenant playbook (secops_response.json), because the tenant
rejects or corrupts hand-shaped payloads. External integration steps run on mock data (isDebugMockData) so no credential is used.
Internal Siemplify steps (tags, insights, comments, stage) run for real so the case shows visible results.
"""
import copy, json, time, uuid

HERE = "./soar"
CYMBAL_ENVS = ["Cymbal Group HQ", "Cymbal Bank", "Cymbal Fintech", "Cymbal Labs"]
_SRC = json.load(open(f"{HERE}/secops_response.json"))
_MDE = json.load(open(f"{HERE}/mde_containment_block.json"))
def _tmpl(doc, instance): return copy.deepcopy([s for s in doc["steps"] if s["instanceName"] == instance][0])
T_ACTION = _tmpl(_SRC, "Set Initial Summary"); T_COND = _tmpl(_SRC, "Is simulated alert"); T_QUESTION = _tmpl(_SRC, "Proceed with Remediation")
T_BLOCK = _tmpl(_SRC, "SecOps enrichment"); T_OUTPUT = _tmpl(_MDE, "Output_1")
STEP_TYPE = {"ACTION": 0, "MULTI_CHOICE_QUESTION": 1, "CONDITION": 4}
INTERNAL = {"Siemplify", "Tools"}
# Async actions that run for real: (polling interval seconds, total timeout seconds), from the action definitions on your-gcp-project-id.
ASYNC = {"Siemplify_Create Gemini Case Summary": ("30", "1800"), "GoogleSecOpsAiAgents_Triage and Investigation Agent": ("40", "1200")}
NS = uuid.UUID("6f1d2c1e-0c1a-4b7e-9a55-c7a1b0de2026")
def det(*parts): return str(uuid.uuid5(NS, "|".join(parts)))  # stable ids, so a re-save updates in place
# Real (not mocked) steps need a concrete instance to fall back to. These are the shared instances on your-gcp-project-id.
import os
FALLBACK = json.load(open(f"{HERE}/fallback_instances.json")) if os.path.exists(f"{HERE}/fallback_instances.json") else {}


class Playbook:
    def __init__(self, name, description, environments, kind="REGULAR", priority=1, rule_names=None, category="Cymbal", category_id=4):
        assert all(c.isalnum() or c == " " for c in name), f"playbook names allow letters, digits and spaces only: {name}"
        self.id, self.name, self.kind = det("playbook", name), name, kind
        shell = copy.deepcopy(_SRC if kind == "REGULAR" else _MDE)
        for k in ("id", "steps", "stepsRelations", "overviewTemplates"): shell.pop(k, None)
        now = str(int(time.time() * 1000))
        trig = {"identifier": det("trigger", name), "logicalOperator": "OR" if kind == "REGULAR" else "AND", "reactionLogicalOperator": "OR"}
        if kind == "REGULAR": trig.update({"type": "RULE_NAME", "conditions": [{"value": r, "matchType": "EQUAL"} for r in (rule_names or ["cymbal_playbook_rule_that_does_not_exist"])]})
        else: trig["type"] = "GET_INPUTS"
        shell.update({"identifier": self.id, "originalPlaybookIdentifier": self.id, "name": name, "description": description, "environments": environments, "categoryName": category, "categoryId": category_id,
                      "priority": priority, "isEnabled": True, "isDebugMode": True, "trigger": trig, "creationTimeUnixTimeInMs": now, "modificationTimeUnixTimeInMs": now, "debugData": {}, "version": "0"})
        if kind == "REGULAR": shell["overviewTemplates"] = []
        self.doc, self.steps, self.rel = shell, [], []

    def _base(self, tmpl, title, description=None):
        s = copy.deepcopy(tmpl); now = str(int(time.time() * 1000))
        assert title not in {x["instanceName"] for x in self.steps}, title
        s.update({"identifier": det("step", self.name, title), "originalStepIdentifier": det("ostep", self.name, title), "instanceName": title, "workflowIdentifier": self.id, "creationTimeUnixTimeInMs": now, "modificationTimeUnixTimeInMs": now,
                  "isDebugMockData": False, "isTouchedByAi": False})
        s.pop("debugData", None)
        if description is not None: s["description"] = description
        self.steps.append(s); return s

    @staticmethod
    def _set(step, name, value):
        for p in step["parameters"]:
            if p["name"] == name:
                if value is None: p.pop("value", None)
                else: p["value"] = value
                return
        step["parameters"].append({"name": name, "isMandatory": False, **({} if value is None else {"value": value})})

    def action(self, title, integration, action, params=None, mock=None, mock_json=None, scope="All entities", skip_on_failure=False, description=""):
        """mock=None runs the step for real (internal steps only). mock='True' returns that script result without calling the product."""
        if mock is None: assert integration in INTERNAL or integration in ("GoogleSecOpsAiAgents",), f"{integration} must be mocked"
        s = self._base(T_ACTION, title, description); name = f"{integration}_{action}"
        s.update({"name": name, "actionName": name, "integration": integration, "isAutomatic": True, "autoSkipOnFailure": skip_on_failure})
        self._set(s, "ScriptName", name); self._set(s, "ScriptParametersEntityFields", json.dumps(params or {})); self._set(s, "SelectedScopeName", scope); self._set(s, "FallbackIntegrationInstance", FALLBACK.get(integration) if mock is None else None)
        # The cloned template polls async actions hourly. Use the action's own interval and timeout instead.
        poll, total = ASYNC.get(name, (None, None))
        self._set(s, "AsyncPollingInterval", poll); self._set(s, "AsyncActionTimeout", total)
        if mock is not None:
            s["isDebugMockData"] = True
            s["debugData"] = {"originalWorkflowIdentifier": self.id, "originalStepIdentifier": s["originalStepIdentifier"], "resultValue": str(mock)}
            if mock_json is not None: s["debugData"]["resultJson"] = json.dumps(mock_json)
        return s["identifier"]

    def condition(self, title, branches):
        """branches: list of (name, [(field, operator, value)], any_of). Operator 0 equals, 1 contains. A default branch is appended. Returns (step_id, default_branch_number)."""
        s = self._base(T_COND, title); out = []
        for n, (bname, conds, any_of) in enumerate(branches, 1):
            out.append({"LogicalOperator": 1 if any_of else 0, "Conditions": [{"Operator": op, "FieldName": f, "Type": 2, "Value": v, "CustomOperatorName": None} for f, op, v in conds], "Order": n, "IsDefaultBranch": False, "Name": bname})
        out.append({"LogicalOperator": 0, "Conditions": [], "Order": len(branches) + 1, "IsDefaultBranch": True, "Name": "Otherwise"})
        self._set(s, "Branches", json.dumps(out)); return s["identifier"], str(len(branches) + 1)

    def question(self, title, question, answers=("Yes", "No"), scope=None):
        s = self._base(T_QUESTION, title); self._set(s, "Question", question); self._set(s, "Answers", json.dumps({str(i): a for i, a in enumerate(answers, 1)}))
        if scope is not None: self._set(s, "SelectedScopeName", scope)
        return s["identifier"]

    def block(self, title, blk):
        s = self._base(T_BLOCK, title, blk.doc.get("description")); s["name"] = blk.name
        self._set(s, "NestedWorkflowIdentifier", blk.id); self._set(s, "NestedWorkflowInputs", "[]")
        self._set(s, "NestedWorkflowSteps", json.dumps([{"identifier": x["identifier"], "integration": x["integration"], "actionName": x["actionName"], "instanceName": x["instanceName"], "stepType": STEP_TYPE[x["type"]]}
                                                         for x in blk.steps if x["type"] in STEP_TYPE]))
        return s["identifier"]

    def output(self, title="Output"):
        assert self.kind == "NESTED"; s = self._base(T_OUTPUT, title); return s["identifier"]

    def then(self, a, b, branch=None):
        r = {"fromStep": a, "toStep": b, "destinationActionStatus": "FAULTED"}
        if branch is not None: r = {"condition": str(branch), **r}
        self.rel.append(r); return b

    def chain(self, *ids):
        for a, b in zip(ids, ids[1:]): self.then(a, b)
        return ids[-1]

    def payload(self):
        ids = {s["identifier"] for s in self.steps}
        assert all(r["fromStep"] in ids and r["toStep"] in ids for r in self.rel)
        return dict(self.doc, steps=self.steps, stepsRelations=self.rel)


def save(adapter, pb):
    """Creates pb. The tenant assigns new identifiers on create, so pb adopts the saved identifiers; build parents only after
    their blocks are saved. An unreadable playbook counts as a failed save."""
    r = adapter.save_playbook(pb.payload()); ident = r.get("identifier") or pb.id
    d = adapter.get_playbook_full_info(ident)
    pb.id, pb.steps, pb.rel = ident, d.get("steps", []), d.get("stepsRelations", [])
    return {"name": pb.name, "id": d.get("id"), "identifier": ident, "steps": len(pb.steps), "relations": len(pb.rel), "environments": d.get("environments"), "debug": d.get("isDebugMode")}


def remove_existing(adapter, names):
    """Deletes playbooks with these names so they can be rebuilt. One that has run is archived by the tenant instead."""
    cards = [c for c in adapter.get_playbook_menu_cards() if c.get("name") in names]
    return [(c["name"], x.get("status")) for c in cards for x in adapter.delete_playbooks([c["identifier"]]).get("results", [])]


class SavedBlock:
    """A block that already exists on the tenant, loaded by name so a new parent can reference it without rebuilding it."""
    def __init__(self, adapter, name):
        card = [x for x in adapter.get_playbook_menu_cards() if x.get("name") == name]
        assert len(card) == 1, f"expected exactly one saved block named {name}, found {len(card)}"
        d = adapter.get_playbook_full_info(card[0]["identifier"])
        self.id, self.name, self.kind, self.doc, self.steps = d["identifier"], name, "NESTED", d, d.get("steps", [])
