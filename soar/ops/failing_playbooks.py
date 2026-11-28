"""Read-only: find all playbook runs with status FAILED on your-gcp-project-id in the last N hours,
group by playbook name and failing step/error, and save raw details for root-cause analysis.
Usage: failing_playbooks.py <hours>"""
import collections, datetime, json, sys

from adapters.google_secops import GoogleSecOpsAdapter

a = GoogleSecOpsAdapter()
base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
hours = int(sys.argv[1]) if len(sys.argv) > 1 else 48
now = datetime.datetime.now(datetime.timezone.utc)
cutoff_dt = now - datetime.timedelta(hours=hours)
cutoff_ms = int(cutoff_dt.timestamp() * 1000)
print(f"Window: {cutoff_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} to {now.strftime('%Y-%m-%dT%H:%M:%SZ')} ({hours}h)")

# Check case ordering on page 1 and stop paging once cases are older than cutoff if ordered descending.
cases, token, pages = [], None, 0
recent_cases = []
min_seen_ms = None
max_seen_ms = None
while pages < 20:
    params = {"pageSize": 200}
    if token:
        params["pageToken"] = token
    r = a._request("GET", base + "/cases", params=params)
    pages += 1
    batch = r.get("cases", [])
    if not batch:
        break
    batch_times = [max(int(c.get("createTime", 0)), int(c.get("updateTime", 0) or 0)) for c in batch]
    bmin, bmax = min(batch_times), max(batch_times)
    if pages == 1:
        print(f"Page 1: {len(batch)} cases, first={batch[0]['name'].split('/')[-1]} ({batch[0].get('createTime')}), last={batch[-1]['name'].split('/')[-1]} ({batch[-1].get('createTime')})")
    for c, ct in zip(batch, batch_times):
        if ct >= cutoff_ms:
            recent_cases.append(c)
    # If cases are returned newest-first by createTime/id, stop once an entire page is older than cutoff
    # (check both createTime and updateTime; give 2 pages of margin in case updateTime isn't monotonic).
    if bmax < cutoff_ms and pages >= 3:
        print(f"Stopped paging at page {pages}: entire page older than cutoff.")
        break
    token = r.get("nextPageToken")
    if not token:
        break

print(f"Pages fetched: {pages}, more_pages={bool(token)}, recent cases={len(recent_cases)}", flush=True)

failed_runs = []
all_pb_status = collections.Counter()
errors = []

for idx, c in enumerate(recent_cases, 1):
    if idx % 25 == 0:
        print(f"  scanned {idx}/{len(recent_cases)} cases, failed_runs={len(failed_runs)}...", flush=True)
    cid = c["name"].split("/")[-1]
    env = c.get("environment")
    try:
        alerts = a._request("GET", base + f"/cases/{cid}/caseAlerts", params={"pageSize": 200}).get("caseAlerts", [])
    except Exception as e:
        errors.append(f"case {cid} alerts: {str(e)[:150]}")
        continue
    for y in alerts:
        # Check alerts created in window OR updated in window
        atime = max(int(y.get("createTime", 0)), int(y.get("updateTime", 0) or 0))
        if atime < cutoff_ms:
            continue
        pb_name = y.get("attachedPlaybookName")
        pb_status = y.get("playbookStatus")
        all_pb_status[(pb_name or "NONE", pb_status or "NONE")] += 1
        # Always check cards if status is FAILED, or if playbookRunCount > 1 (could have a failed secondary playbook)
        if pb_status == "FAILED" or (y.get("playbookRunCount") or 0) > 1:
            try:
                cards = a.get_workflow_instances_cards(cid, y["alertGroupIdentifier"])
            except Exception as e:
                errors.append(f"case {cid} cards: {str(e)[:150]}")
                continue
            for k in cards:
                if k.get("status") != "FAILED":
                    continue
                failed_runs.append({
                    "case_id": cid,
                    "environment": env,
                    "alert_name": y.get("displayName"),
                    "rule": y.get("ruleGenerator"),
                    "alert_group_id": y.get("alertGroupIdentifier"),
                    "alert_create_time": int(y.get("createTime", 0)),
                    "playbook_name": k.get("name"),
                    "definition_id": k.get("definitionIdentifier") or k.get("identifier"),
                    "instance_id": k.get("identifier"),
                    "status": k.get("status"),
                })

print(f"Total failed playbook runs found: {len(failed_runs)}")
by_pb = collections.Counter(r["playbook_name"] for r in failed_runs)
print("Failed runs by playbook:")
for pb, cnt in by_pb.most_common():
    envs = collections.Counter(r["environment"] for r in failed_runs if r["playbook_name"] == pb)
    rules = collections.Counter(r["rule"] for r in failed_runs if r["playbook_name"] == pb)
    print(f"  {pb}: {cnt} | envs={dict(envs)} | top_rules={rules.most_common(5)}")

# Inspect up to 4 instances per failing playbook (covering distinct rules/environments) to get failing steps & errors
detailed = {}
for pb, cnt in by_pb.most_common():
    runs = [r for r in failed_runs if r["playbook_name"] == pb]
    # Pick representative runs: up to 5 covering distinct (env, rule) pairs
    picked = []
    seen_keys = set()
    for r in runs:
        key = (r["environment"], r["rule"])
        if key not in seen_keys:
            seen_keys.add(key)
            picked.append(r)
        if len(picked) >= 6:
            break
    pb_details = []
    for r in picked:
        try:
            inst = a.get_workflow_instance(r["case_id"], r["alert_group_id"], r["definition_id"], collapse_blocks=False)
        except Exception as e:
            errors.append(f"instance {r['case_id']} {pb}: {str(e)[:150]}")
            continue
        failed_steps = []
        for s in inst.get("steps", []):
            st = s.get("status")
            if st in ("FAILED", "FAULTED", "ERROR", "TIMEOUT", "SKIPPED_ON_FAILURE") or (st and "FAIL" in str(st).upper()):
                failed_steps.append({
                    "instanceName": s.get("instanceName"),
                    "actionName": s.get("actionName"),
                    "integration": s.get("integration"),
                    "type": s.get("type"),
                    "status": st,
                    "isDebugMockData": s.get("isDebugMockData"),
                    "resultJsonObject": (s.get("resultJsonObject") or "")[:1000],
                    "parameters": [{p.get("name"): (p.get("value") or "")[:300]} for p in s.get("parameters", []) if p.get("name") in ("FallbackIntegrationInstance", "SelectedScopeName", "ScriptParametersEntityFields", "Branches", "ScriptName")],
                })
        # Also fetch workflow definition / step debug or output messages if resultJsonObject is empty
        pb_details.append({
            "case_id": r["case_id"],
            "environment": r["environment"],
            "rule": r["rule"],
            "alert_name": r["alert_name"],
            "definition_id": r["definition_id"],
            "instance_status": inst.get("status"),
            "isDebugMode": inst.get("isDebugMode"),
            "playbook_envs": inst.get("environments"),
            "failed_steps": failed_steps,
            "all_step_statuses": dict(collections.Counter(s.get("status") for s in inst.get("steps", []))),
        })
    detailed[pb] = pb_details

out = {
    "window_start": cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "window_end": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "recent_cases_count": len(recent_cases),
    "failed_runs_count": len(failed_runs),
    "by_playbook": dict(by_pb),
    "failed_runs": failed_runs,
    "detailed": detailed,
    "errors": errors,
}
open("/tmp/failing_playbooks_48h.json", "w").write(json.dumps(out, indent=1))
print(f"\nSaved /tmp/failing_playbooks_48h.json | errors={len(errors)}")
for e in errors[:10]:
    print("  ERR:", e)
