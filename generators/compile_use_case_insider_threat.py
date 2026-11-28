#!/usr/bin/env python3
"""Compiles Use Case 29 (INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT) in Cymbal Fintech.

An engineer resigns, and during the notice period downloads design documents
from Drive, shares files to a personal Gmail address, clones private
repositories, and uploads an archive to personal cloud storage. Workday worker
records give the HR context: the insider's record carries a termination date.
2026 Risk 9.

Log shapes follow the LogJammer guides for WORKDAY, WORKDAY_USER_ACTIVITY,
WORKDAY_AUDIT, WORKSPACE_ACTIVITY, GITHUB and CHROME_MANAGEMENT. The Workday
mappings were confirmed by ingesting labelled test lines into your-gcp-project-id
(scratch/insider_uc/ingest_test.py). Benign look-alikes include a colleague
with the same download volume and no termination date.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import random

import compile_use_case_oauth_supply_chain as ctx

PROTO_DIR = "."
USE_CASE = "INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT"
INSIDER = {1: "ariel.e", 2: "bola.f"}
GOOD_LEAVER = "cruz.h"          # retiring, termination date set, moves no data out
BUSY_COLLEAGUE = "charlie.g"    # bulk Drive downloads for an offsite, no termination date
NEW_LAPTOP = "dana.j"           # clones several repositories on a new laptop
PERSONAL_GMAIL = {1: "jeffersonloveshiking@gmail.com", 2: "cloudysanfrancisco@gmail.com"}
WD_BASE = "https://services1.myworkday.com/ccx/api/api/v1/cymbalgroup"
UA_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
REPOS = ["payment-tokenizer-core", "dispute-agent-orchestrator", "fraud-feature-store", "llm-gateway-policies", "mobile-banking-ios", "mobile-banking-android", "ledger-reconciliation", "kyc-document-pipeline",
         "model-eval-harness", "prompt-library-internal", "risk-scoring-service", "card-issuing-adapter", "open-banking-connectors", "infra-terraform-live", "ci-shared-workflows", "secrets-rotation-jobs",
         "vector-index-builder", "agent-tooling-sdk", "customer-insights-notebooks", "merchant-onboarding-api", "settlement-batch-runner", "push-notification-hub", "feature-flag-service", "data-contracts",
         "genai-guardrails", "chat-summariser", "voice-banking-poc", "fx-rates-ingest", "statement-renderer", "partner-webhooks", "audit-trail-exporter", "pii-tokenisation-lib", "sandbox-environments",
         "load-test-scenarios", "design-system-web", "payments-simulator", "credit-decision-engine", "collections-workflow", "treasury-dashboard", "incident-runbooks"]
DOC_STEMS = ["Dispute_Agent_Architecture_RFC", "LLM_Gateway_Threat_Model", "Fraud_Feature_Store_Design", "Model_Eval_Results_Q4", "Agent_Tooling_Roadmap_2027", "Prompt_Library_Guidelines", "Vector_Index_Capacity_Plan", "Guardrails_Policy_Matrix",
             "Payment_Tokenizer_Protocol_Spec", "Customer_Insights_Dataset_Schema", "Partner_Pricing_Model", "GenAI_Vendor_Evaluation"]
WD_TASKS = [("View Payslip", "READ"), ("Request Time Off", "WRITE"), ("View Worker Directory", "READ"), ("View My Benefits", "READ"), ("Enter Time", "WRITE")]


def det_hex(seed, n): return hashlib.sha256(seed.encode()).hexdigest()[:n]
def iso_ms(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
def worker_id(uid): return det_hex("workday_worker:" + uid, 32)
def emp_id(uid): return "E" + str(40000 + int(det_hex("workday_emp:" + uid, 4), 16) % 50000)


class Cycle:
    def __init__(self, reg, idx, t0):
        self.reg, self.idx, self.t0 = reg, idx, t0
        self.name = f"cycle_{idx:02d}"
        self.salt = hashlib.sha256(f"{USE_CASE}:{self.name}".encode()).hexdigest()[:6].upper()
        self.rng = random.Random(f"{USE_CASE}:{self.name}")
        self.users, self.ws = reg["users"], reg["workstations"]
        self.team = [u for u in self.users.values() if u["business_unit"] == "cymbal-fintech"]
        self.insider = self.users[INSIDER[idx]]
        self.manager = self.users[self.insider["manager"]]
        self.ev = {k: [] for k in ("WORKDAY_USER_ACTIVITY", "WORKDAY_AUDIT", "WORKSPACE_ACTIVITY", "GITHUB", "CHROME_MANAGEMENT")}
        self.n = 0
        self.term_date = (t0 + timedelta(days=14)).strftime("%Y-%m-%d")
        self.gmail = PERSONAL_GMAIL[idx]

    def at(self, minutes, seconds=0): return self.t0 + timedelta(minutes=minutes, seconds=seconds, milliseconds=self.rng.randrange(0, 999))
    def seq(self):
        self.n += 1
        return self.n
    def ip(self, u): return self.ws[u["primary_workstation"]]["ip"]
    def add(self, lt, dt, line): self.ev[lt].append((dt, line if isinstance(line, str) else json.dumps(line, separators=(",", ":"))))

    # ------------------------------------------------------------------ Workday
    def worker_record(self, u, term=None):
        mgr = self.users.get(u.get("manager") or "", None)
        o = {"businessTitle": u["title"], "descriptor": u["display_name"], "href": f"{WD_BASE}/workers/{worker_id(u['uid'])}", "id": worker_id(u["uid"]), "isManager": u["title"].startswith(("VP", "Director")), "Employee_ID": emp_id(u["uid"]),
             "Hire_Date": f"{2017 + int(det_hex('hire:' + u['uid'], 2), 16) % 8}-0{1 + int(det_hex('hm:' + u['uid'], 1), 16) % 9}-15",
             "primarySupervisoryOrganization": {"descriptor": u["department"], "href": f"{WD_BASE}/supervisoryOrganizations/{det_hex('org:' + u['department'], 32)}", "id": det_hex("org:" + u["department"], 32)},
             "primaryWorkEmail": u["email"], "yearsOfService": str(2026 - (2017 + int(det_hex('hire:' + u['uid'], 2), 16) % 8)), "gopher-history": None, "gopher-time-off": None,
             "location": {"descriptor": u["office"], "id": det_hex("loc:" + u["office"], 32)}}
        if mgr and mgr["business_unit"] == "cymbal-fintech":
            o["gopher-supervisor"] = {"descriptor": mgr["display_name"], "href": f"{WD_BASE}/workers/{worker_id(mgr['uid'])}", "id": worker_id(mgr["uid"]), "isManager": True, "primaryWorkEmail": mgr["email"]}
        if term: o["Termination_Date"] = term
        return o

    def wd_task(self, dt, u, task, action, target_u=None, target_desc=None):
        o = {"taskDisplayName": task, "deviceType": "Desktop", "activityAction": action, "taskId": det_hex("wd_task:" + task, 32), "requestTime": iso_ms(dt), "ipAddress": self.ip(u), "sessionId": det_hex(f"wds:{u['uid']}:{dt.date()}", 6), "systemAccount": u["email"], "userAgent": UA_MAC}
        if target_u: o["target"] = {"descriptor": f"Worker: {target_u['display_name']} ({emp_id(target_u['uid'])})", "id": worker_id(target_u["uid"])}
        elif target_desc: o["target"] = {"descriptor": target_desc, "id": det_hex("wd_target:" + target_desc, 32)}
        self.add("WORKDAY_USER_ACTIVITY", dt, o)

    def wd_signon(self, dt, u):
        f1 = dt.strftime("%Y %m %d %H %M %S ") + f"{dt.microsecond // 1000:03d} +0000"
        who = f"{u['email']} / {u['display_name'].upper()}"
        cols = ["PROD", f"{who}: {f1}", "1", dt.strftime("%Y-%m-%dT%H:%M:%S+00:00"), who, u["display_name"].upper(), u["department"], "", "Desktop", "N", "N", "N", "", "SAML", det_hex(f"wds:{u['uid']}:{dt.date()}", 6), self.ip(u), "TLSv1.3", "UI"]
        self.add("WORKDAY_AUDIT", dt, ",".join(f'"{c}"' for c in cols))

    # ------------------------------------------------------------------ Workspace Drive
    def drive(self, dt, u, name, title, doc_type="document", extra=None, etype="access"):
        params = [{"name": "primary_event", "boolValue": True}, {"name": "billable", "boolValue": True}, {"name": "owner_is_shared_drive", "boolValue": True}, {"name": "owner", "value": "Applied AI Platform"},
                  {"name": "doc_id", "value": det_hex("doc:" + title, 36)}, {"name": "doc_type", "value": doc_type}, {"name": "is_encrypted", "boolValue": False}, {"name": "doc_title", "value": title},
                  {"name": "visibility", "value": "shared_internally"}, {"name": "actor_is_collaborator_account", "boolValue": False}, {"name": "owner_is_team_drive", "boolValue": True}]
        if extra:
            params = [p for p in params if p["name"] not in {e["name"] for e in extra}] + extra
        self.add("WORKSPACE_ACTIVITY", dt, {"kind": "admin#reports#activity", "id": {"time": iso_ms(dt), "uniqueQualifier": str(int(det_hex(f"uq:{self.salt}:{self.seq()}", 15), 16)), "applicationName": "drive", "customerId": "C0cymbal01"},
                                            "etag": f"\"{det_hex('etag' + str(self.n), 28)}/{det_hex('etag2' + str(self.n), 24)}\"", "actor": {"callerType": "USER", "email": u["email"], "profileId": ctx.det_workspace_numeric_id(u["uid"])},
                                            "ipAddress": self.ip(u), "events": [{"type": etype, "name": name, "parameters": params}]})

    def drive_share_external(self, dt, u, title, to_email):
        self.drive(dt, u, "change_document_visibility", title, etype="acl_change", extra=[
            {"name": "visibility_change", "value": "external"}, {"name": "target_user", "value": to_email}, {"name": "old_value", "multiValue": ["private"]}, {"name": "new_value", "multiValue": ["shared_externally"]},
            {"name": "old_visibility", "value": "shared_internally"}, {"name": "visibility", "value": "shared_externally"}])

    # ------------------------------------------------------------------ GitHub
    def gh(self, dt, u, action, repo=None, pat="Fine-grained personal access token", extra=None):
        o = {"action": action, "_document_id": ctx.det_doc_id(f"{self.salt}:{self.seq()}"), "actor_location": {"country_code": "US"}, "user_agent": "git/2.46.0" if action.startswith("git.") else UA_MAC, "actor_ip": self.ip(u),
             "actor": u["github_handle"], "actor_id": ctx.det_github_actor_id(u["github_handle"]), "org": "cymbal-dev", "org_id": 166444767, "business": "cymbal-fintech", "business_id": 144168,
             "external_identity_username": u["email"], "external_identity_nameid": u["email"], "external_id": u["okta_id"], "actor_is_bot": False, "@timestamp": int(dt.timestamp() * 1000), "created_at": int(dt.timestamp() * 1000)}
        if repo:
            o.update({"repository": f"cymbal-dev/{repo}", "repo": f"cymbal-dev/{repo}", "repository_public": False, "public_repo": False, "visibility": "private"})
        if action.startswith(("git.", "repo.download")):
            o.update({"transport_protocol": 1, "transport_protocol_name": "http", "hashed_token": det_hex(f"pat:{u['uid']}:{pat}", 43) + "=", "token_id": 3081000 + int(det_hex(u["uid"], 3), 16), "programmatic_access_type": pat})
        if extra: o.update(extra)
        self.add("GITHUB", dt, o)

    # ------------------------------------------------------------------ Chrome
    def chrome(self, dt, u, event, fields):
        w = self.ws[u["primary_workstation"]]
        o = {"time": round(dt.timestamp(), 3), "device_name": w["hostname"], "device_fqdn": w["fqdn"], "local_ips": [w["ip"]], "device_user": u["uid"], "profile_user": u["email"],
             "profile_identifier": f"/Users/{u['uid']}/Library/Application Support/Google/Chrome/Default", "device_id": w["asset_uuid"], "directory_device_id": det_hex("dirdev:" + w["hostname"], 32),
             "os_platform": "Mac", "os_version": "15.1.0", "browser_version": "142.0.7420.85", "user_agent": UA_MAC, "client_type": "CHROME_BROWSER", "event": event}
        o.update(fields)
        self.add("CHROME_MANAGEMENT", dt, o)

    # ------------------------------------------------------------------ story
    def baseline(self):
        r = self.rng
        for u in self.team:
            start = r.randrange(-90, -30)
            self.wd_signon(self.at(start), u)
            for _ in range(2):
                task, action = r.choice(WD_TASKS)
                self.wd_task(self.at(start + 1 + r.randrange(0, 20), r.randrange(0, 60)), u, task, action)
            for _ in range(3):
                stem = r.choice(DOC_STEMS)
                self.drive(self.at(r.randrange(-90, 70), r.randrange(0, 60)), u, r.choice(["view", "view", "edit", "download"]), f"{stem}_v{r.randrange(1, 9)}.docx")
            if u["department"] != "Mobile Banking Product":
                for _ in range(2):
                    self.gh(self.at(r.randrange(-90, 70), r.randrange(0, 60)), u, "git.fetch", r.choice(REPOS[:12]))
            self.chrome(self.at(r.randrange(-90, 70), r.randrange(0, 60)), u, "contentTransferEvent", {"result": "EVENT_RESULT_ALLOWED", "trigger_type": "FILE_DOWNLOAD", "url": "https://drive.google.com/uc?export=download", "tab_url": "https://drive.google.com/drive/u/0/shared-drives",
                        "content_name": f"/Users/{u['uid']}/Downloads/{r.choice(DOC_STEMS)}.pdf", "content_size": r.randrange(40000, 900000), "content_type": "application/pdf", "content_hash": det_hex(f"ch:{u['uid']}:{self.seq()}", 64)})

    def lookalikes(self):
        r, U = self.rng, self.users
        # 1. A colleague with no termination date downloads the same volume of Drive files for an offsite.
        c = U[BUSY_COLLEAGUE]
        for k in range(110):
            self.drive(self.at(-25, k * 9), c, "download", f"{DOC_STEMS[k % len(DOC_STEMS)]}_offsite_{k:03d}.pdf", doc_type="pdf")
        # 2. A second leaver, retiring on good terms: termination date set, ordinary handover work only.
        g = U[GOOD_LEAVER]
        self.wd_task(self.at(-60), g, "View My Benefits", "READ")
        for k in range(6):
            self.drive(self.at(-50 + k * 15), g, "edit", f"Handover_Notes_{g['uid'].replace('.', '_')}_{k + 1}.docx")
        self.gh(self.at(-20), g, "git.push", "incident-runbooks")
        # 3. An engineer clones several repositories on a new laptop.
        d = U[NEW_LAPTOP]
        for k, repo in enumerate(REPOS[:8]):
            self.gh(self.at(10, k * 25), d, "git.clone", repo)
        # 4. The manager reviews compensation data for the team during the review cycle.
        m = self.manager
        for k, u in enumerate([x for x in self.team if x.get("manager") == m["uid"]][:8]):
            self.wd_task(self.at(-15, k * 40), m, "View Compensation", "READ", target_u=u)

    def attack(self):
        r, U = self.rng, self.users
        i, m = self.insider, self.manager
        # Stage 1: resignation and approval. The worker record gains a termination date (see ENTITIES/WORKDAY.log).
        self.wd_signon(self.at(0), i)
        self.wd_task(self.at(1), i, "Submit Resignation", "WRITE", target_u=i)
        self.wd_signon(self.at(3), m)
        self.wd_task(self.at(4), m, "Review Resignation", "READ", target_u=i)
        self.wd_task(self.at(5), m, "Terminate Employee", "WRITE", target_u=i)
        # Stage 2: the insider looks at HR data they rarely open.
        for k, (task, tgt) in enumerate([("View Compensation", i), ("View Stock Grants", i), ("View Bonus and One-Time Payment History", i), ("View Organization Chart", None), ("Find Workers by Supervisory Organization", None),
                                         ("View Compensation", U["tristan.k"]), ("View Compensation", U["yuri.l"]), ("Export Worker Directory to Excel", None)]):
            self.wd_task(self.at(8, k * 50), i, task, "READ", target_u=tgt, target_desc=None if tgt else "Applied AI & Agent Platform")
        # Stage 3: Drive collection and sharing to a personal Gmail address.
        docs = [f"{stem}_v{v}.{ext}" for stem in DOC_STEMS for v, ext in [(1, "docx"), (2, "docx"), (3, "pdf"), (4, "pdf"), (5, "xlsx"), (6, "pptx"), (7, "docx"), (8, "pdf"), (9, "docx"), (10, "pdf")]]
        self.downloads = len(docs)
        for k, title in enumerate(docs):
            self.drive(self.at(14, k * 6), i, "download", title, doc_type="pdf" if title.endswith("pdf") else "document")
        self.shared = 30
        for k, title in enumerate(docs[:30]):
            self.drive_share_external(self.at(27, k * 8), i, title, self.gmail)
        # Stage 4: source code. A classic personal access token, bulk clones, and archive downloads.
        self.gh(self.at(32), i, "personal_access_token.access_granted", extra={"user_programmatic_access_name": f"laptop-migration-{self.salt.lower()}", "repository_selection": "all", "operation_type": "create"})
        self.clones = len(REPOS)
        for k, repo in enumerate(REPOS):
            self.gh(self.at(33, k * 8), i, "git.clone", repo, pat="Personal access token (classic)")
        for k, repo in enumerate(REPOS[:6]):
            self.gh(self.at(39, k * 10), i, "repo.download_zip", repo, pat="Personal access token (classic)", extra={"operation_type": "access"})
        # Stage 5: archive uploaded to personal cloud storage through the browser.
        for k, name in enumerate([f"cymbal_ai_platform_{self.salt.lower()}_part{n}.zip" for n in (1, 2, 3)]):
            self.chrome(self.at(41, k * 30), i, "sensitiveDataEvent", {"triggered_rules": "[CEP-DLP-FIN-04] Audit Source Code Archive Upload to Personal Cloud Storage", "result": "EVENT_RESULT_DETECTED", "trigger_type": "FILE_UPLOAD", "transfer_method": "FILE_PICKER",
                        "tab_url": "https://www.dropbox.com/home", "url": "https://content.dropboxapi.com/2/files/upload_session/append_v2", "remote_ip": "162.125.1.14", "content_name": f"/Users/{i['uid']}/Documents/{name}",
                        "content_size": r.randrange(180_000_000, 420_000_000), "content_type": "application/zip", "content_hash": det_hex("zip:" + name, 64), "server_scan_status": "SCAN_STATUS_COMPLETE"})

    # ------------------------------------------------------------------ output
    def write(self):
        out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", USE_CASE, self.name)
        ev_dir, ent_dir, rules_dir = (os.path.join(out_dir, d) for d in ("EVENTS", "ENTITIES", "rules"))
        for d in (ev_dir, ent_dir, rules_dir): os.makedirs(d, exist_ok=True)
        counts = {}
        for lt, items in self.ev.items():
            items.sort(key=lambda x: x[0])
            with open(os.path.join(ev_dir, f"{lt}.log"), "w", encoding="utf-8") as f:
                f.write("\n".join(line for _, line in items) + "\n")
            counts[lt] = len(items)
        leavers = {self.insider["uid"]: self.term_date, GOOD_LEAVER: (self.t0 + timedelta(days=30)).strftime("%Y-%m-%d")}
        wd_lines = [json.dumps(self.worker_record(u, leavers.get(u["uid"])), separators=(",", ":")) for u in self.team]
        with open(os.path.join(ent_dir, "WORKDAY.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(wd_lines) + "\n")
        counts["WORKDAY"] = len(wd_lines)
        rules = build_yaral_rules()
        for rname, rtext in rules.items():
            with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
                f.write(rtext)
        i = self.insider
        manifest = {"use_case": USE_CASE, "cycle": self.name, "salt": self.salt, "business_unit": "cymbal-fintech", "soar_environment": "Cymbal Fintech", "siem_namespace": "cymbal-fintech", "scenario_start_utc": self.t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "insider": {"uid": i["uid"], "email": i["email"], "title": i["title"], "github_handle": i["github_handle"], "workstation": i["primary_workstation"], "workday_employee_id": emp_id(i["uid"]), "termination_date": self.term_date},
                    "manager": self.manager["uid"], "personal_gmail": self.gmail, "drive_files_downloaded": self.downloads, "drive_files_shared_externally": self.shared, "repositories_cloned": self.clones,
                    "benign_lookalikes": {"same_volume_no_termination_date": BUSY_COLLEAGUE, "good_leaver_with_termination_date": GOOD_LEAVER, "new_laptop_repo_clones": NEW_LAPTOP, "manager_compensation_review": self.manager["uid"]},
                    "counts": dict(counts, rules=len(rules))}
        with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest


def build_yaral_rules() -> dict[str, str]:
    path = os.path.join(PROTO_DIR, "insider_threat_rules.py")
    if not os.path.exists(path):
        return {}
    ns = {}
    exec(open(path, encoding="utf-8").read(), ns)
    return ns["RULES"]


def compile_cycle(reg, idx, t0):
    c = Cycle(reg, idx, t0)
    c.baseline()
    c.lookalikes()
    c.attack()
    return c.write()


def main() -> None:
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    m1 = compile_cycle(reg, 1, datetime(2026, 11, 13, 17, 0, 0, tzinfo=timezone.utc))
    m2 = compile_cycle(reg, 2, datetime(2026, 11, 15, 17, 0, 0, tzinfo=timezone.utc))
    print(json.dumps({"cycle_01": m1["counts"], "cycle_02": m2["counts"]}))


if __name__ == "__main__":
    main()
