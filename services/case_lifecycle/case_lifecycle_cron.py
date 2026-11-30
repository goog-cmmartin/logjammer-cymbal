#!/usr/bin/env python3
"""Cymbal Demoverse Case Lifecycle Manager (Cloud Run endpoint + standalone CLI).

Rolling 24-hour staggered ADK + deterministic closure workflow (zero 'Lab test' closures):
  - Tier 1 (fp,            >=  3h): Review (low/informative) or Suspected FP ->
      tags 'Ready For Closure Review' (triggers 'Cymbal AI Case Closure and Classification').
  - Tier 2 (incident,      >=  4h): SE-worked cases in Contain/Eradicate/Recover/Close ->
      tags 'Ready For Closure Review' (AI Closure closes as MALICIOUS with executive summary).
  - Tier 3 (pre_replay_ai, >= 20h): Unworked Triage/Analysis cases aged 20h+ (4h before next wave) ->
      tags 'Ready For Closure Review' (AI Closure closes genuine attacks as MALICIOUS, reinforcing
      positive historical verdict signal for TINA / Gemini).
  - Tier 4 (safety_net,    >= 23h): Any unpinned case still open at 23h+ (including AI-held cases) ->
      moves stage to 'Close' and closes directly as MALICIOUS / Other (never MAINTENANCE / Lab test),
      preventing overlap with the 24-hour rolling wave replay.
  - Safety valves:
      * --pin-tag "Do Not Auto Close": never touched by any tier.
      * --hold-tag "Needs Analyst Review": skipped by AI Closure re-tagging (only swept at >= 23h).

Uses pure Chronicle / SecOps REST APIs with google.auth.default() (Cloud Run metadata server)
and gcloud ADC fallback for local CLI runs.
"""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set
import urllib.error
import urllib.parse
import urllib.request

BATCH_SIZE = 50
DEFAULT_ENVIRONMENTS = "Cymbal,Cymbal Fintech,Cymbal Bank,Cymbal Group HQ,Cymbal Labs"


class ChronicleSoarClient:
    """Minimal Chronicle / SecOps SOAR REST client using ADC or Cloud Run metadata auth."""

    def __init__(
        self,
        project_id: Optional[str] = None,
        project_number: Optional[str] = None,
        customer_id: Optional[str] = None,
        location: Optional[str] = None,
    ) -> None:
        self.project_id = project_id or os.environ.get("CYMBAL_PROJECT_ID") or os.environ.get("SECOPS_PROJECT_ID", "")
        self.project_number = (
            project_number
            or os.environ.get("CYMBAL_PROJECT_NUMBER")
            or os.environ.get("SECOPS_PROJECT_NUMBER")
            or self.project_id
        )
        self.customer_id = customer_id or os.environ.get("CYMBAL_CUSTOMER_ID") or os.environ.get("SECOPS_CUSTOMER_ID", "")
        self.location = location or os.environ.get("CYMBAL_REGION") or os.environ.get("SECOPS_LOCATION", "us")
        if not self.project_id or not self.customer_id:
            raise ValueError("Set CYMBAL_PROJECT_ID and CYMBAL_CUSTOMER_ID environment variables.")
        self.host = f"https://{self.location}-chronicle.googleapis.com"

    def _get_headers(self) -> Dict[str, str]:
        try:
            import google.auth
            from google.auth.transport.requests import Request as GoogleAuthRequest

            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            if not creds.valid or not creds.token:
                creds.refresh(GoogleAuthRequest())
            if creds.token:
                return {
                    "Authorization": f"Bearer {creds.token}",
                    "Content-Type": "application/json",
                    "x-goog-user-project": self.project_id,
                }
        except Exception:
            pass

        token = (
            subprocess.check_output(
                ["gcloud", "auth", "application-default", "print-access-token"],
                stderr=subprocess.DEVNULL,
            )
            .decode("utf-8")
            .strip()
        )
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "x-goog-user-project": self.project_id,
        }

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
        timeout: int = 60,
    ) -> Dict[str, Any]:
        url = self.host + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self._get_headers(), method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {err_body[:500]}") from exc

    def list_case_stage_definitions(self, page_size: int = 1000) -> Dict[str, Any]:
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/caseStageDefinitions"
        return self._request("GET", path, params={"pageSize": page_size, "orderBy": "order"})

    def list_cases(
        self,
        filter_expr: str = "",
        page_size: int = 1000,
        page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases"
        params: Dict[str, Any] = {"pageSize": int(page_size)}
        if filter_expr:
            params["filter"] = filter_expr
        if page_token:
            params["pageToken"] = page_token
        for attempt in range(3):
            try:
                return self._request("GET", path, params=params)
            except RuntimeError as exc:
                if "HTTP 500" not in str(exc) or attempt == 2:
                    raise
                time.sleep(1.0 * (attempt + 1))
        return {}

    def search_cases_by_tag(self, tag: str, page_size: int = 200) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=30)
        payload: Dict[str, Any] = {
            "startTime": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "endTime": now.strftime("%Y-%m-%dT%H:%M:%S.999Z"),
            "title": "",
            "tags": [tag],
            "ruleGenerator": [],
            "caseSource": [],
            "stage": [],
            "environments": [],
            "assignedUsers": [],
            "products": [],
            "ports": [],
            "categoryOutcomes": [],
            "importance": [],
            "priorities": [],
            "incident": [],
            "timeRangeFilter": "CUSTOM",
            "paging": {"pageSize": page_size, "requestedPage": 0},
            "pageSize": page_size,
            "requestedPage": 0,
        }
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/legacySearches:legacyCaseSearchEverything"
        return self._request("POST", path, body=payload)

    def update_case_stage(self, case_id: str, stage: str) -> Dict[str, Any]:
        raw_id = case_id.split("/")[-1]
        cid_clean = urllib.parse.quote(raw_id, safe="")
        path = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{cid_clean}"
        body = {
            "name": f"projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}/cases/{raw_id}",
            "stage": stage,
        }
        return self._request("PATCH", path, params={"updateMask": "stage"}, body=body)

    def bulk_add_tag(self, case_ids: List[str], tag: str) -> Dict[str, Any]:
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/cases:executeBulkAddTag"
        tagged = 0
        errors: List[str] = []
        for i in range(0, len(case_ids), BATCH_SIZE):
            chunk = [int(cid) if cid.isdigit() else cid for cid in case_ids[i : i + BATCH_SIZE]]
            try:
                self._request("POST", path, body={"casesIds": chunk, "tags": [tag]})
                tagged += len(chunk)
            except Exception as exc:
                errors.append(f"chunk {i}: {exc}")
        return {"tagged": tagged, "tag": tag, "errors": errors}

    def bulk_close_cases(
        self,
        case_ids: List[str],
        close_reason: str,
        root_cause: str,
        comment: str,
        set_stage_close: bool = True,
    ) -> Dict[str, Any]:
        staged = 0
        stage_errors: List[str] = []
        if set_stage_close:
            for cid in case_ids:
                try:
                    self.update_case_stage(cid, "Close")
                    staged += 1
                except Exception as exc:
                    stage_errors.append(f"stage #{cid}: {exc}")
        path = f"/v1alpha/projects/{self.project_number}/locations/{self.location}/instances/{self.customer_id}/cases:executeBulkClose"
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
                self._request("POST", path, body=payload)
                closed_total += len(chunk)
            except Exception as exc:
                errors.append(f"chunk {i}: {exc}")
        return {"staged_close": staged, "closed": closed_total, "errors": stage_errors + errors}


def parse_csv(raw: str) -> Set[str]:
    return {item.strip() for item in (raw or "").split(",") if item.strip()}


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
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return max(0.0, (now_ms / 1000.0 - dt.timestamp()) / 3600.0)
    except Exception:
        return 0.0


def fetch_open_cases(client: ChronicleSoarClient) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    token = None
    while True:
        resp = client.list_cases(filter_expr='status="OPENED"', page_size=1000, page_token=token)
        batch = resp.get("cases", [])
        cases.extend(batch)
        token = resp.get("nextPageToken")
        if not token or not batch:
            break
    return cases


def fetch_tagged_case_ids(client: ChronicleSoarClient, tag: str) -> Set[str]:
    if not tag:
        return set()
    ids: Set[str] = set()
    try:
        res = client.search_cases_by_tag(tag=tag, page_size=200)
        items = res.get("cases", []) if isinstance(res, dict) else res
        for c in items:
            cid = str(c.get("id") or (c.get("name", "").split("/")[-1]))
            if cid:
                ids.add(cid)
    except Exception as exc:
        print(f"WARNING: failed to query tag {tag!r}: {exc}", file=sys.stderr)
    return ids


def run_case_lifecycle(
    apply: bool = False,
    direct_close: bool = False,
    environments: str = DEFAULT_ENVIRONMENTS,
    lookback_days: float = 14.0,
    max_cases_per_run: int = 10,
    fp_stages: str = "Review",
    fp_hours: float = 3.0,
    fp_tag: str = "Suspected FP",
    incident_stages: str = "Contain,Eradicate,Recover,Close",
    incident_hours: float = 4.0,
    pre_replay_ai_hours: float = 20.0,
    safety_net_hours: float = 23.0,
    ai_closure_tag: str = "Ready For Closure Review",
    hold_tag: str = "Needs Analyst Review",
    pin_tag: str = "Do Not Auto Close",
    bucket: str = "all",
    verbose: bool = True,
) -> Dict[str, Any]:
    client = ChronicleSoarClient()
    now_ms = datetime.now(timezone.utc).timestamp() * 1000.0
    max_lookback_hours = lookback_days * 24.0 if lookback_days > 0 else None

    envs = parse_csv(environments)
    fp_stage_set = {s.lower() for s in parse_csv(fp_stages)}
    inc_stage_set = {s.lower() for s in parse_csv(incident_stages)}

    all_open = fetch_open_cases(client)
    pinned = fetch_tagged_case_ids(client, pin_tag)
    fp_tagged = fetch_tagged_case_ids(client, fp_tag)
    held_tagged = fetch_tagged_case_ids(client, hold_tag)
    ai_pending = fetch_tagged_case_ids(client, ai_closure_tag)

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

    # Process oldest cases first so staggered hourly runs drain FIFO
    scoped.sort(key=lambda x: x["_age_h"], reverse=True)

    stage_counts = Counter(c.get("stage", "?") for c in scoped)
    env_counts = Counter(c.get("environment", "?") for c in scoped)

    buckets: Dict[str, List[Dict[str, Any]]] = {
        "fp": [],
        "incident": [],
        "pre_replay_ai": [],
        "safety_net": [],
    }
    kept = 0
    for c in scoped:
        cid = c["_id"]
        if cid in pinned:
            kept += 1
            continue
        stage_l = (c.get("stage") or "").lower()
        prio = c.get("priority", "")
        age = c["_age_h"]

        is_fp = (cid in fp_tagged) or (stage_l in fp_stage_set and prio in ("PRIORITY_LOW", "PRIORITY_INFORMATIVE", ""))
        already_reviewed = (cid in held_tagged) or (cid in ai_pending)

        if age >= safety_net_hours:
            buckets["safety_net"].append(c)
        elif is_fp and age >= fp_hours and (direct_close or not already_reviewed):
            buckets["fp"].append(c)
        elif stage_l in inc_stage_set and age >= incident_hours and (direct_close or not already_reviewed):
            buckets["incident"].append(c)
        elif age >= pre_replay_ai_hours and (direct_close or not already_reviewed):
            buckets["pre_replay_ai"].append(c)
        else:
            kept += 1

    # Zero MAINTENANCE / Lab test anywhere: preserve TRUE POSITIVE verdict signal for TINA / Gemini.
    bucket_specs = {
        "fp": (
            "NOT_MALICIOUS",
            "Normal behavior",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {fp_hours:g}h FP review window.",
        ),
        "incident": (
            "MALICIOUS",
            "Other",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {incident_hours:g}h containment/recovery window.",
        ),
        "pre_replay_ai": (
            "MALICIOUS",
            "Other",
            f"Auto-closed by Cymbal Case Lifecycle Manager after {pre_replay_ai_hours:g}h pre-replay window.",
        ),
        "safety_net": (
            "MALICIOUS",
            "Other",
            f"Auto-closed by Cymbal Case Lifecycle Manager at {safety_net_hours:g}h ahead of next 24h wave replay.",
        ),
    }

    remaining_cap = max_cases_per_run if max_cases_per_run > 0 else None
    all_bucket_names = ["fp", "incident", "pre_replay_ai", "safety_net"]
    selected_buckets = all_bucket_names if bucket == "all" else [bucket]

    results: Dict[str, Any] = {}
    for bname in selected_buckets:
        items = buckets[bname]
        if remaining_cap is not None:
            items = items[:remaining_cap]
            remaining_cap = max(0, remaining_cap - len(items))
        use_ai_tag = (bname in ("fp", "incident", "pre_replay_ai")) and (not direct_close) and bool(ai_closure_tag)
        reason, rc, comment = bucket_specs[bname]
        action_desc = f"TAG '{ai_closure_tag}' -> AI Closure Playbook" if use_ai_tag else f"STAGE 'Close' + CLOSE ({reason} / {rc})"
        entry: Dict[str, Any] = {
            "eligible": len(buckets[bname]),
            "selected": len(items),
            "action": action_desc,
            "sample_case_ids": [x["_id"] for x in items[:10]],
        }
        if apply and items:
            cids = [x["_id"] for x in items]
            if use_ai_tag:
                entry["applied"] = client.bulk_add_tag(cids, ai_closure_tag)
            else:
                entry["applied"] = client.bulk_close_cases(cids, reason, rc, comment, set_stage_close=True)
        results[bname] = entry

    summary = {
        "status": "APPLIED" if apply else "DRY_RUN",
        "mode": "DIRECT-CLOSE" if direct_close else f"ROLLING-24H-ADK ({ai_closure_tag})",
        "max_cases_per_run": max_cases_per_run,
        "total_open": len(all_open),
        "in_scope": len(scoped),
        "outside_lookback": outside_lookback,
        "kept_open": kept,
        "pinned": len(pinned),
        "held": len(held_tagged),
        "fp_tagged": len(fp_tagged),
        "by_stage": dict(stage_counts.most_common()),
        "by_env": dict(env_counts.most_common()),
        "buckets": results,
    }
    if verbose:
        print(json.dumps(summary, indent=2), flush=True)
    return summary


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Cymbal Demoverse Case Lifecycle Manager (Rolling 24h ADK)")
    p.add_argument("--apply", action="store_true", help="Apply changes (default is dry-run)")
    p.add_argument("--direct-close", action="store_true", help="Bypass AI Closure tag and close directly")
    p.add_argument("--environments", default=DEFAULT_ENVIRONMENTS, help="CSV of environments to process ('*' = all)")
    p.add_argument("--lookback-days", type=float, default=14.0, help="Only evaluate open cases created within N days (0 = all)")
    p.add_argument("--max-cases-per-run", type=int, default=10, help="Max total cases to process per hourly tick (0 = unlimited)")
    p.add_argument("--fp-stages", default="Review", help="CSV of stages treated as FP review")
    p.add_argument("--fp-hours", type=float, default=3.0, help="Hours before AI Closure review of FP cases")
    p.add_argument("--fp-tag", default="Suspected FP", help="Tag marking a case as a suspected false positive")
    p.add_argument("--incident-stages", default="Contain,Eradicate,Recover,Close", help="CSV of SE-worked stages")
    p.add_argument("--incident-hours", type=float, default=4.0, help="Hours before AI Closure review of worked cases")
    p.add_argument("--pre-replay-ai-hours", type=float, default=20.0, help="Hours before AI Closure review of unworked cases")
    p.add_argument("--safety-net-hours", type=float, default=23.0, help="Hours before deterministic MALICIOUS safety-net close")
    p.add_argument("--ai-closure-tag", default="Ready For Closure Review", help="Reaction-trigger tag for AI Closure playbook")
    p.add_argument("--hold-tag", default="Needs Analyst Review", help="Tag on AI-held cases (skipped by AI Closure re-tagging)")
    p.add_argument("--pin-tag", default="Do Not Auto Close", help="Skip cases carrying this tag")
    p.add_argument("--bucket", choices=["all", "fp", "incident", "pre_replay_ai", "safety_net"], default="all")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    run_case_lifecycle(
        apply=args.apply,
        direct_close=args.direct_close,
        environments=args.environments,
        lookback_days=args.lookback_days,
        max_cases_per_run=args.max_cases_per_run,
        fp_stages=args.fp_stages,
        fp_hours=args.fp_hours,
        fp_tag=args.fp_tag,
        incident_stages=args.incident_stages,
        incident_hours=args.incident_hours,
        pre_replay_ai_hours=args.pre_replay_ai_hours,
        safety_net_hours=args.safety_net_hours,
        ai_closure_tag=args.ai_closure_tag,
        hold_tag=args.hold_tag,
        pin_tag=args.pin_tag,
        bucket=args.bucket,
        verbose=True,
    )


if __name__ == "__main__":
    main()
