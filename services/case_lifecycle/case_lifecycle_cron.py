"""Cymbal Demoverse Case Lifecycle Manager (local cron / 1-to-1 SOAR Job prototype).

Hybrid deterministic + AI Closure workflow for your-gcp-project-id:
  - FP bucket       (--fp-stages "Review" or --fp-tag "Suspected FP", >= 4h):
      Adds tag 'Ready For Closure Review' (triggers 'Cymbal AI Case Closure and Classification'
      using GoogleDecisions / gemini-decision-1), unless --direct-close is set.
  - Incident bucket (--incident-stages "Contain,Eradicate,Recover,Close", >= 12h):
      Adds tag 'Ready For Closure Review' (triggers AI Closure playbook), unless --direct-close is set.
  - Stale bucket    (--stale-stages "Triage,Analysis", >= 36h):
      Moves Case Stage to 'Close' and closes directly as MAINTENANCE / Lab test ahead of next replay.
  - Safety valves:
      * --pin-tag "Do Not Auto Close": never touched by any bucket.
      * --hold-tag "Needs Analyst Review": skipped by AI Closure tagging so held cases do not loop.

Runs in dry-run mode by default. Pass --apply to execute on your-gcp-project-id.
"""
import argparse
from collections import Counter
import datetime
import json
import sys
from typing import Any, Dict, List, Set

from adapters.google_secops import GoogleSecOpsAdapter

BATCH_SIZE = 50
DEFAULT_ENVIRONMENTS = "Cymbal,Cymbal Fintech,Cymbal Bank,Cymbal Group HQ,Cymbal Labs"


def parse_csv(raw: str) -> Set[str]:
    return {item.strip() for item in (raw or "").split(",") if item.strip()}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Cymbal Demoverse Case Lifecycle Manager")
    p.add_argument("--apply", action="store_true", help="Apply changes (default is dry-run)")
    p.add_argument("--direct-close", action="store_true", help="Bypass AI Closure tag and close fp/incident buckets directly")
    p.add_argument("--environments", default=DEFAULT_ENVIRONMENTS, help="CSV of environments to process ('*' = all)")
    p.add_argument("--lookback-days", type=float, default=14.0, help="Only evaluate open cases created within N days (0 = all)")
    p.add_argument("--max-cases-per-run", type=int, default=200, help="Max total cases to process per run (0 = unlimited)")
    p.add_argument("--fp-stages", default="Review", help="CSV of stages treated as FP review (requires PRIORITY_LOW or --fp-tag)")
    p.add_argument("--fp-hours", type=float, default=4.0, help="Hours before reviewing/closing FP cases")
    p.add_argument("--fp-tag", default="Suspected FP", help="Tag marking a case as a suspected false positive")
    p.add_argument("--incident-stages", default="Contain,Eradicate,Recover,Close", help="CSV of contained/recovered stages")
    p.add_argument("--incident-hours", type=float, default=12.0, help="Hours before reviewing/closing contained/recovered cases")
    p.add_argument("--stale-stages", default="Triage,Analysis", help="CSV of open triage/analysis stages for pre-replay sweep")
    p.add_argument("--stale-hours", type=float, default=36.0, help="Hours before closing stale cases ahead of next replay")
    p.add_argument("--ai-closure-tag", default="Ready For Closure Review", help="Reaction-trigger tag for AI Closure playbook")
    p.add_argument("--hold-tag", default="Needs Analyst Review", help="Tag on AI-held cases (skipped by AI Closure re-tagging)")
    p.add_argument("--pin-tag", default="Do Not Auto Close", help="Skip cases carrying this tag")
    p.add_argument("--bucket", choices=["all", "fp", "incident", "stale"], default="all", help="Bucket to process")
    return p.parse_args()


def validate_configured_stages(
    a: GoogleSecOpsAdapter,
    fp_stages: Set[str],
    incident_stages: Set[str],
    stale_stages: Set[str],
) -> Dict[str, str]:
    """Fetch live tenant stages and warn if any configured stage does not exist."""
    live = a.list_case_stage_definitions().get("caseStageDefinitions", [])
    live_lower = {s["displayName"].lower(): s["displayName"] for s in live if s.get("displayName")}
    configured = fp_stages | incident_stages | stale_stages | {"Close"}
    missing = sorted(s for s in configured if s.lower() not in live_lower)
    if missing:
        print(
            f"WARNING: configured stages not found on tenant: {missing} "
            f"(live stages: {sorted(live_lower.values())})",
            file=sys.stderr,
        )
    return live_lower


def fetch_open_cases(a: GoogleSecOpsAdapter) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    token = None
    while True:
        resp = a.list_cases(filter='status="OPENED"', page_size=1000, page_token=token)
        batch = resp.get("cases", [])
        cases.extend(batch)
        token = resp.get("nextPageToken")
        if not token or not batch:
            break
    return cases


def fetch_tagged_case_ids(a: GoogleSecOpsAdapter, tag: str) -> Set[str]:
    if not tag:
        return set()
    ids: Set[str] = set()
    try:
        res = a.search_cases(tags=[tag], page_size=200)
        items = res.get("cases", []) if isinstance(res, dict) else res
        for c in items:
            cid = str(c.get("id") or (c.get("name", "").split("/")[-1]))
            if cid:
                ids.add(cid)
    except Exception as exc:
        print(f"WARNING: failed to query tag {tag!r}: {exc}", file=sys.stderr)
    return ids


def case_age_hours(case: Dict[str, Any], now_ms: float) -> float:
    ct = case.get("createTime")
    if ct is None:
        return 0.0
    if isinstance(ct, (int, float)):
        return max(0.0, (now_ms - float(ct)) / 3_600_000.0)
    s = str(ct).strip()
    if s.isdigit():
        val = float(s)
        if val < 1e11:
            val *= 1000.0
        return max(0.0, (now_ms - val) / 3_600_000.0)
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return max(0.0, (now_ms / 1000.0 - dt.timestamp()) / 3600.0)
    except Exception:
        return 0.0


def bulk_add_tag(a: GoogleSecOpsAdapter, case_ids: List[str], tag: str) -> Dict[str, Any]:
    base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
    tagged = 0
    errors: List[str] = []
    for i in range(0, len(case_ids), BATCH_SIZE):
        chunk = [int(cid) if cid.isdigit() else cid for cid in case_ids[i : i + BATCH_SIZE]]
        try:
            a._request("POST", base + "/cases:executeBulkAddTag", body={"casesIds": chunk, "tags": [tag]})
            tagged += len(chunk)
        except Exception as exc:
            errors.append(f"chunk {i}: {exc}")
    return {"tagged": tagged, "tag": tag, "errors": errors}


def bulk_close_cases(
    a: GoogleSecOpsAdapter,
    case_ids: List[str],
    close_reason: str,
    root_cause: str,
    comment: str,
    set_stage_close: bool = True,
) -> Dict[str, Any]:
    base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"
    staged = 0
    stage_errors: List[str] = []
    if set_stage_close:
        for cid in case_ids:
            try:
                a.update_case(cid, {"stage": "Close"}, update_mask="stage")
                staged += 1
            except Exception as exc:
                stage_errors.append(f"stage #{cid}: {exc}")
    closed_total = 0
    errors: List[str] = []
    for i in range(0, len(case_ids), BATCH_SIZE):
        chunk = [int(cid) if cid.isdigit() else cid for cid in case_ids[i : i + BATCH_SIZE]]
        payload = {
            "casesIds": chunk,
            "closeReason": close_reason,
            "rootCause": root_cause,
            "closeComment": comment,
        }
        try:
            a._request("POST", base + "/cases:executeBulkClose", body=payload)
            closed_total += len(chunk)
        except Exception as exc:
            errors.append(f"chunk {i}: {exc}")
    return {"staged_close": staged, "closed": closed_total, "errors": stage_errors + errors}


def main() -> None:
    args = parse_args()
    a = GoogleSecOpsAdapter()
    now_ms = datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000.0
    max_lookback_hours = args.lookback_days * 24.0 if args.lookback_days > 0 else None

    envs = parse_csv(args.environments)
    fp_stages = {s.lower() for s in parse_csv(args.fp_stages)}
    incident_stages = {s.lower() for s in parse_csv(args.incident_stages)}
    stale_stages = {s.lower() for s in parse_csv(args.stale_stages)}

    live_stages = validate_configured_stages(
        a, parse_csv(args.fp_stages), parse_csv(args.incident_stages), parse_csv(args.stale_stages)
    )

    all_open = fetch_open_cases(a)
    pinned = fetch_tagged_case_ids(a, args.pin_tag)
    fp_tagged = fetch_tagged_case_ids(a, args.fp_tag)
    held_tagged = fetch_tagged_case_ids(a, args.hold_tag)
    ai_pending = fetch_tagged_case_ids(a, args.ai_closure_tag)

    scoped: List[Dict[str, Any]] = []
    outside_lookback = 0
    for c in all_open:
        env = c.get("environment") or ""
        if "*" not in envs and env not in envs:
            continue
        age = case_age_hours(c, now_ms)
        if max_lookback_hours is not None and age > max_lookback_hours:
            outside_lookback += 1
            continue
        c["_id"] = str(c["name"].split("/")[-1])
        c["_age_h"] = round(age, 1)
        scoped.append(c)

    stage_counts = Counter(c.get("stage", "?") for c in scoped)
    env_counts = Counter(c.get("environment", "?") for c in scoped)
    mode = "DIRECT-CLOSE" if args.direct_close else f"HYBRID-AI ({args.ai_closure_tag})"

    print(f"=== YOUR-SECOPS-TENANT CASE LIFECYCLE ({'APPLY' if args.apply else 'DRY-RUN'} | {mode}) ===")
    print(f"Live tenant stages: {list(live_stages.values())}")
    print(
        f"Total open: {len(all_open)} | In-scope ({args.lookback_days:g}d lookback): {len(scoped)} "
        f"| Outside lookback: {outside_lookback} | Pinned: {len(pinned)} | Held: {len(held_tagged)} | FP-tagged: {len(fp_tagged)}"
    )
    print(f"By stage: {dict(stage_counts.most_common())}")
    print(f"By env:   {dict(env_counts.most_common())}")

    buckets: Dict[str, List[Dict[str, Any]]] = {"fp": [], "incident": [], "stale": []}
    kept = 0

    for c in scoped:
        cid = c["_id"]
        if cid in pinned:
            kept += 1
            continue
        stage_l = (c.get("stage") or "").lower()
        prio = c.get("priority", "")
        age = c["_age_h"]

        is_fp = (cid in fp_tagged) or (stage_l in fp_stages and prio in ("PRIORITY_LOW", "PRIORITY_INFORMATIVE", ""))
        already_reviewed = (cid in held_tagged) or (cid in ai_pending)

        if is_fp and age >= args.fp_hours and (args.direct_close or not already_reviewed):
            buckets["fp"].append(c)
        elif stage_l in incident_stages and age >= args.incident_hours and (args.direct_close or not already_reviewed):
            buckets["incident"].append(c)
        elif (stage_l in stale_stages or stage_l in fp_stages or stage_l not in live_stages) and age >= args.stale_hours:
            buckets["stale"].append(c)
        else:
            kept += 1

    bucket_specs = {
        "fp": (
            "NOT_MALICIOUS",
            "Normal behavior",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {args.fp_hours:g}h FP review window.",
        ),
        "incident": (
            "MALICIOUS",
            "Other",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {args.incident_hours:g}h containment/recovery window.",
        ),
        "stale": (
            "MAINTENANCE",
            "Lab test",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {args.stale_hours:g}h ahead of next Demoverse replay cycle.",
        ),
    }

    remaining_cap = args.max_cases_per_run if args.max_cases_per_run > 0 else None
    selected_buckets = ["fp", "incident", "stale"] if args.bucket == "all" else [args.bucket]
    print(f"\n=== LIFECYCLE PLAN (keeping {kept} active/pinned/held cases open; cap={args.max_cases_per_run or 'unlimited'}) ===")

    for bname in selected_buckets:
        items = buckets[bname]
        if remaining_cap is not None:
            items = items[:remaining_cap]
            remaining_cap = max(0, remaining_cap - len(items))
        use_ai_tag = (bname in ("fp", "incident")) and (not args.direct_close) and bool(args.ai_closure_tag)
        reason, rc, comment = bucket_specs[bname]
        action_desc = f"TAG '{args.ai_closure_tag}' -> AI Closure Playbook" if use_ai_tag else f"STAGE 'Close' + CLOSE ({reason} / {rc})"
        print(f"  [{bname:8s}] {len(items):4d} cases -> {action_desc}")
        for sample in items[:5]:
            print(
                f"      #{sample['_id']} | {sample['_age_h']:5.1f}h | {sample.get('stage'):12s} | "
                f"{sample.get('environment'):16s} | {sample.get('displayName', '')[:58]}"
            )
        if len(items) > 5:
            print(f"      ... and {len(items) - 5} more")
        if args.apply and items:
            cids = [x["_id"] for x in items]
            if use_ai_tag:
                res = bulk_add_tag(a, cids, args.ai_closure_tag)
            else:
                res = bulk_close_cases(a, cids, reason, rc, comment, set_stage_close=True)
            print(f"      APPLIED: {json.dumps(res)}")


if __name__ == "__main__":
    main()
