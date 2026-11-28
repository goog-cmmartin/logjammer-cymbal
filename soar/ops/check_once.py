"""Read-only: for Okta identity alerts in Cymbal Group HQ created since <ISO start>, show the playbook run and the status of the
once-per-case steps, plus the case-scope decision the run read. Usage: check_once.py <ISO start>"""
import datetime, json, sys

from adapters.google_secops import GoogleSecOpsAdapter

a = GoogleSecOpsAdapter()
base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
t0 = datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).timestamp() * 1000
t = lambda ms: datetime.datetime.fromtimestamp(int(ms) / 1000, datetime.timezone.utc).strftime("%H:%M:%S")
KEEP = ("Is this a password spray", "Wait for earlier", "Check earlier", "already raised", "approval requested", "Approve ", "containment approved", "containment declined",
        "Network block", "Okta clear", "Okta reset", "Record spray containment", "Record account containment", "Close out")
for c in a._request("GET", base + "/cases", params={"pageSize": 200}).get("cases", []):
    if c.get("environment") != "Cymbal Group HQ" or max(int(c.get("createTime", 0)), int(c.get("updateTime", 0) or 0)) < t0:
        continue
    cid = c["name"].split("/")[-1]
    alerts = [y for y in a._request("GET", base + f"/cases/{cid}/caseAlerts", params={"pageSize": 100}).get("caseAlerts", [])
              if "IDENTITY_OKTA" in (y.get("displayName") or "").upper() and int(y.get("createTime", 0)) >= t0]
    for y in sorted(alerts, key=lambda y: int(y["createTime"])):
        print(f"\nCASE {cid} ({c.get('stage')}) ALERT {y['displayName']} created {t(y['createTime'])} id ...{y['identifier'][-40:]}")
        for k in a.get_workflow_instances_cards(cid, y["alertGroupIdentifier"]):
            print(f"  PLAYBOOK {k.get('name')} | {k.get('status')}")
            if not (k.get("name") or "").startswith("Cymbal Okta"):
                continue
            inst = a.get_workflow_instance(cid, y["alertGroupIdentifier"], k.get("definitionIdentifier") or k.get("identifier"), collapse_blocks=True)
            for s in inst.get("steps", []):
                n = s.get("instanceName") or ""
                if s.get("status") in (None, "NO_STATUS") or not any(x in n for x in KEEP):
                    continue
                extra = ""
                if s.get("actionName") in ("Tools_Lock Playbook", "Tools_Get Context Value"):
                    r = s.get("resultJsonObject") or ""
                    extra = " | " + json.dumps({k2: s.get(k2) for k2 in ("resultValue", "message", "outputMessage") if s.get(k2)})[:260] + (" | " + r[:160].replace("\n", " ") if r and r != "{}" else "")
                print(f"    {str(s.get('status')):20} {n}{extra}")
