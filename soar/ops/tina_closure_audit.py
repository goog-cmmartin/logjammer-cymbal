#!/usr/bin/env python3
"""TINA-to-SOAR Case Closure Coverage and Verdict Agreement Audit.

Evaluates closed Google SecOps SOAR cases over a configurable lookback window:
  1. Coverage: for each alert in each closed case, determines whether Gemini TINA
     ran (STATUS_COMPLETED_SUCCESS / FAILED / PENDING / NONE) and rolls up both
     alert-level and case-level coverage.
  2. Verdict Agreement: compares the case-level TINA conclusion (rolled up from
     alert-level TINA verdicts) against the final CASE_CLOSED reason (Malicious vs.
     Not Malicious), reporting Maintenance/Lab test closures separately so they do
     not distort accuracy metrics.

Uses pure Chronicle / SecOps v1alpha REST APIs with google.auth.default() and
gcloud ADC fallback. Requires CYMBAL_PROJECT_ID and CYMBAL_CUSTOMER_ID (or
SECOPS_PROJECT_ID and SECOPS_CUSTOMER_ID).
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ENVIRONMENTS = "Cymbal,Cymbal Fintech,Cymbal Bank,Cymbal Group HQ,Cymbal Labs"
ROOT_CAUSE_RE = re.compile(r"Case closed root cause:\s*(.+)", re.I)
REASON_RE = re.compile(r"Reason:\s*(.+)", re.I)


class SecOpsAuditClient:
    """Minimal Chronicle / SecOps v1alpha REST client."""

    def __init__(self) -> None:
        self.project_id = os.environ.get("CYMBAL_PROJECT_ID") or os.environ.get("SECOPS_PROJECT_ID", "")
        self.customer_id = os.environ.get("CYMBAL_CUSTOMER_ID") or os.environ.get("SECOPS_CUSTOMER_ID", "")
        self.location = os.environ.get("CYMBAL_REGION") or os.environ.get("SECOPS_LOCATION", "us")
        if not self.project_id or not self.customer_id:
            raise ValueError("Set CYMBAL_PROJECT_ID and CYMBAL_CUSTOMER_ID environment variables.")
        self.host = f"https://{self.location}-chronicle.googleapis.com"
        self.base = f"/v1alpha/projects/{self.project_id}/locations/{self.location}/instances/{self.customer_id}"
        self._token: Optional[str] = None
        self._token_exp: float = 0.0

    def _get_headers(self) -> Dict[str, str]:
        now = time.time()
        if self._token and now < self._token_exp:
            return {
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "x-goog-user-project": self.project_id,
            }
        try:
            import google.auth
            from google.auth.transport.requests import Request as GoogleAuthRequest

            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            if not creds.valid or not creds.token:
                creds.refresh(GoogleAuthRequest())
            if creds.token:
                self._token = creds.token
                self._token_exp = now + 1800
                return {
                    "Authorization": f"Bearer {self._token}",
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
        self._token = token
        self._token_exp = now + 1800
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "x-goog-user-project": self.project_id,
        }

    def get(self, path: str, params: Optional[Dict[str, Any]] = None, timeout: int = 60) -> Dict[str, Any]:
        url = self.host + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        for attempt in range(5):
            req = urllib.request.Request(url, headers=self._get_headers(), method="GET")
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="replace")
                if exc.code == 429 and attempt < 4:
                    time.sleep(4.0 * (2 ** attempt))
                    continue
                if exc.code in (500, 502, 503) and attempt < 4:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise RuntimeError(f"HTTP {exc.code} on GET {path}: {err_body[:400]}") from exc
        return {}


def parse_ms(raw: Any) -> Optional[float]:
    if raw is None:
        return None
    s = str(raw).strip()
    if s.isdigit():
        val = float(s)
        return val * 1000.0 if val < 1e11 else val
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.timestamp() * 1000.0
    except Exception:
        return None


def normalize_close_reason(raw_reason: str) -> str:
    r = (raw_reason or "").strip().lower()
    if not r:
        return "UNKNOWN"
    if "not malicious" in r or "not_malicious" in r or "false positive" in r or "benign" in r:
        return "NOT_MALICIOUS"
    if "malicious" in r:
        return "MALICIOUS"
    if "maintenance" in r:
        return "MAINTENANCE"
    return raw_reason.strip().upper()


def normalize_tina_verdict(raw_verdict: str) -> str:
    v = (raw_verdict or "").strip().upper()
    if not v:
        return "NONE"
    if "TRUE_POSITIVE" in v or "MALICIOUS" in v:
        return "MALICIOUS"
    if "FALSE_POSITIVE" in v or "BENIGN" in v or "NOT_MALICIOUS" in v:
        return "NOT_MALICIOUS"
    return "INCONCLUSIVE"


def classify_closer(comment: str, creator: str) -> str:
    c_low = (comment or "").lower()
    if "cymbal ai case closure" in c_low or "gemini decision" in c_low:
        return "AI Case Closure"
    if "cymbal case lifecycle manager" in c_low:
        return "Case Lifecycle Script"
    if (creator or "").lower() in ("siemplify automation", "system"):
        return "SOAR Automation"
    return f"Analyst ({creator or 'unknown'})"


def fetch_closed_cases(
    client: SecOpsAuditClient,
    cutoff_ms: float,
    envs: Set[str],
    max_cases: int,
) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    token: Optional[str] = None
    while len(cases) < max_cases:
        resp = client.get(
            client.base + "/cases",
            params={"filter": 'status="CLOSED"', "pageSize": 200, "pageToken": token},
        )
        batch = resp.get("cases", [])
        if not batch:
            break
        all_older = True
        for c in batch:
            upd_ms = parse_ms(c.get("updateTime")) or parse_ms(c.get("createTime")) or 0.0
            if upd_ms >= cutoff_ms:
                all_older = False
            else:
                continue
            if (c.get("displayName") or "").strip().lower() == "moved alert":
                continue
            env = c.get("environment") or ""
            if "*" not in envs and env not in envs:
                continue
            cases.append(c)
            if len(cases) >= max_cases:
                break
        token = resp.get("nextPageToken")
        if not token or all_older:
            break
    return cases


def build_investigation_index(
    client: SecOpsAuditClient,
    cutoff_ms: float,
    max_pages: int = 15,
) -> Dict[str, Dict[str, Any]]:
    """Bulk-fetches recent TINA investigations and indexes latest per Chronicle alert ID."""
    idx: Dict[str, Dict[str, Any]] = {}
    token: Optional[str] = None
    # Keep a 48h buffer earlier than case close cutoff since investigations run at alert creation time
    inv_cutoff_ms = cutoff_ms - (48.0 * 3_600_000.0)
    for _ in range(max_pages):
        resp = client.get(
            client.base + "/investigations",
            params={"pageSize": 200, "pageToken": token},
        )
        invs = resp.get("investigations", [])
        if not invs:
            break
        oldest_ms: Optional[float] = None
        for inv in invs:
            ts = parse_ms(inv.get("updateTime")) or parse_ms((inv.get("timeRange") or {}).get("startTime"))
            if ts is not None and (oldest_ms is None or ts < oldest_ms):
                oldest_ms = ts
            aids = (inv.get("alerts") or {}).get("ids") or []
            for aid in aids:
                if aid not in idx:
                    idx[aid] = inv
        token = resp.get("nextPageToken")
        if not token or (oldest_ms is not None and oldest_ms < inv_cutoff_ms):
            break
    return idx


def lookup_alert_investigation(
    client: SecOpsAuditClient,
    alert_id: str,
    inv_index: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    if not alert_id:
        return None
    if alert_id in inv_index:
        return inv_index[alert_id]
    try:
        safe_id = alert_id.replace('"', '\\"')
        resp = client.get(
            client.base + "/investigations",
            params={"pageSize": 1, "filter": f'alert_id = "{safe_id}"', "orderBy": "start_time desc"},
        )
        invs = resp.get("investigations", [])
        if invs:
            return invs[0]
    except Exception:
        pass
    return None


def inspect_closed_case(
    client: SecOpsAuditClient,
    case: Dict[str, Any],
    inv_index: Dict[str, Dict[str, Any]],
    fallback_lookup: bool = True,
) -> Dict[str, Any]:
    cid = str(case["name"].split("/")[-1])

    # 1. Fetch CASE_CLOSED wall record
    close_reason_raw = ""
    root_cause = ""
    close_comment = ""
    closed_by = ""
    closed_time_ms: Optional[float] = None

    wall = client.get(client.base + f"/cases/{cid}/caseWallRecords", params={"pageSize": 200})
    for rec in wall.get("caseWallRecords", []):
        if rec.get("activityKind") == "CASE_CLOSED":
            closed_by = rec.get("creatorUserId") or ""
            closed_time_ms = parse_ms(rec.get("createTime"))
            try:
                data = json.loads(rec.get("activityDataJson") or "{}")
            except Exception:
                data = {}
            close_comment = data.get("comment") or ""
            desc = data.get("activityDescription") or ""
            m_rc = ROOT_CAUSE_RE.search(desc)
            m_rs = REASON_RE.search(desc)
            if m_rc:
                root_cause = m_rc.group(1).strip()
            if m_rs:
                close_reason_raw = m_rs.group(1).strip()
            break

    close_reason = normalize_close_reason(close_reason_raw)
    closer_type = classify_closer(close_comment, closed_by)

    # 2. Fetch alerts & join TINA investigations via ticketId (de_...)
    alerts_resp = client.get(client.base + f"/cases/{cid}/caseAlerts", params={"pageSize": 100})
    raw_alerts = alerts_resp.get("caseAlerts", [])

    alert_rows: List[Dict[str, Any]] = []
    tina_verdicts_completed: List[str] = []
    tina_confidences: List[str] = []
    completed_count = 0

    for al in raw_alerts:
        ticket_id = al.get("ticketId") or ""
        inv = inv_index.get(ticket_id)
        if inv is None and fallback_lookup and ticket_id.startswith("de_"):
            inv = lookup_alert_investigation(client, ticket_id, inv_index)
        status = inv.get("status", "NO_INVESTIGATION") if inv else "NO_INVESTIGATION"
        raw_verdict = (inv.get("verdict") or "") if inv else ""
        norm_verdict = normalize_tina_verdict(raw_verdict)
        conf = (inv.get("confidence") or "") if inv else ""
        if status == "STATUS_COMPLETED_SUCCESS":
            completed_count += 1
            if norm_verdict != "NONE":
                tina_verdicts_completed.append(norm_verdict)
            if conf:
                tina_confidences.append(conf)
        alert_rows.append({
            "case_id": cid,
            "alert_id": str(al.get("name", "").split("/")[-1]),
            "ticket_id": ticket_id,
            "rule": al.get("ruleGenerator") or al.get("displayName") or "",
            "tina_status": status,
            "tina_verdict_raw": raw_verdict,
            "tina_verdict": norm_verdict,
            "tina_confidence": conf,
            "tina_trigger": (inv.get("triggerType") or "") if inv else "",
        })

    # 3. Roll up case-level TINA coverage & verdict
    n_alerts = len(alert_rows)
    if n_alerts == 0 or completed_count == 0:
        coverage_bucket = "NONE"
    elif completed_count == n_alerts:
        coverage_bucket = "FULL"
    else:
        coverage_bucket = "PARTIAL"

    if "MALICIOUS" in tina_verdicts_completed:
        case_tina_verdict = "MALICIOUS"
    elif tina_verdicts_completed and all(v == "NOT_MALICIOUS" for v in tina_verdicts_completed):
        case_tina_verdict = "NOT_MALICIOUS"
    elif tina_verdicts_completed:
        case_tina_verdict = "INCONCLUSIVE"
    else:
        case_tina_verdict = "NONE"

    # 4. Compare case-level TINA verdict vs CASE_CLOSED reason
    if close_reason in ("MAINTENANCE", "UNKNOWN"):
        agreement = f"EXCLUDED_{close_reason}"
    elif case_tina_verdict in ("NONE", "INCONCLUSIVE"):
        agreement = f"NO_TINA_VERDICT ({case_tina_verdict})"
    elif case_tina_verdict == close_reason:
        agreement = f"MATCH_{close_reason}"
    else:
        agreement = f"MISMATCH_TINA_{case_tina_verdict}_VS_CLOSED_{close_reason}"

    return {
        "case_id": cid,
        "display_name": case.get("displayName") or "",
        "environment": case.get("environment") or "",
        "stage": case.get("stage") or "",
        "alert_count": n_alerts,
        "tina_completed_alerts": completed_count,
        "tina_coverage": coverage_bucket,
        "case_tina_verdict": case_tina_verdict,
        "tina_confidences": sorted(set(tina_confidences)),
        "close_reason_raw": close_reason_raw,
        "close_reason": close_reason,
        "root_cause": root_cause,
        "closer_type": closer_type,
        "agreement": agreement,
        "closed_time_utc": (
            datetime.fromtimestamp(closed_time_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if closed_time_ms
            else ""
        ),
        "alerts": alert_rows,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="TINA-to-SOAR Case Closure coverage and agreement audit")
    p.add_argument("--hours", type=float, default=72.0, help="Lookback window in hours (default: 72)")
    p.add_argument("--environments", default=DEFAULT_ENVIRONMENTS, help="CSV of SOAR environments ('*' = all)")
    p.add_argument("--max-cases", type=int, default=200, help="Max closed cases to inspect (default: 200)")
    p.add_argument("--max-inv-pages", type=int, default=15, help="Max 200-item pages for bulk investigation index")
    p.add_argument("--fallback-lookup", action="store_true", help="Query TINA per-alert when missing from bulk index (slower)")
    p.add_argument("--workers", type=int, default=3, help="Concurrent worker threads (default: 3 to stay under API QPM quota)")
    p.add_argument("--json-out", default="", help="Optional path to save full JSON report")
    p.add_argument("--csv-out", default="", help="Optional path to save per-case CSV report")
    args = p.parse_args()

    client = SecOpsAuditClient()
    envs = {e.strip() for e in args.environments.split(",") if e.strip()}
    now_utc = datetime.now(timezone.utc)
    cutoff_ms = (now_utc - timedelta(hours=args.hours)).timestamp() * 1000.0

    print(f"Fetching closed cases (last {args.hours:g}h, envs={sorted(envs)})...", flush=True)
    closed_cases = fetch_closed_cases(client, cutoff_ms, envs, args.max_cases)
    print(f"Found {len(closed_cases)} closed non-merge cases. Indexing recent TINA investigations...", flush=True)
    inv_index = build_investigation_index(client, cutoff_ms=cutoff_ms, max_pages=args.max_inv_pages)
    print(f"Indexed {len(inv_index)} unique alert IDs from TINA. Inspecting cases...", flush=True)

    rows: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = [pool.submit(inspect_closed_case, client, c, inv_index, args.fallback_lookup) for c in closed_cases]
        for fut in as_completed(futs):
            rows.append(fut.result())
    rows.sort(key=lambda r: int(r["case_id"]) if r["case_id"].isdigit() else 0, reverse=True)

    # Aggregate metrics
    total_cases = len(rows)
    all_alerts = [al for r in rows for al in r["alerts"]]
    total_alerts = len(all_alerts)
    alert_status_counts = Counter(al["tina_status"] for al in all_alerts)
    case_cov_counts = Counter(r["tina_coverage"] for r in rows)
    close_reason_counts = Counter(r["close_reason"] for r in rows)
    closer_counts = Counter(r["closer_type"] for r in rows)
    agreement_counts = Counter(r["agreement"] for r in rows)

    completed_alerts = alert_status_counts.get("STATUS_COMPLETED_SUCCESS", 0)
    alert_cov_pct = (100.0 * completed_alerts / total_alerts) if total_alerts else 0.0
    cases_with_tina = case_cov_counts.get("FULL", 0) + case_cov_counts.get("PARTIAL", 0)
    case_cov_pct = (100.0 * cases_with_tina / total_cases) if total_cases else 0.0

    # Evaluable agreement cases: closed as MALICIOUS or NOT_MALICIOUS AND TINA gave MALICIOUS or NOT_MALICIOUS
    evaluable = [
        r for r in rows
        if r["close_reason"] in ("MALICIOUS", "NOT_MALICIOUS")
        and r["case_tina_verdict"] in ("MALICIOUS", "NOT_MALICIOUS")
    ]
    matches = [r for r in evaluable if r["case_tina_verdict"] == r["close_reason"]]
    mismatches = [r for r in evaluable if r["case_tina_verdict"] != r["close_reason"]]
    agree_pct = (100.0 * len(matches) / len(evaluable)) if evaluable else 0.0

    print("\n================ TINA-TO-CASE-CLOSURE AUDIT ================")
    print(f"Window:          last {args.hours:g}h (as of {now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')})")
    print(f"Closed cases:    {total_cases} (excluding Moved Alert merge shells)")
    print(f"Total alerts:    {total_alerts}")

    print("\n--- 1. TINA Coverage ---")
    print(f"Alert-level completed: {completed_alerts}/{total_alerts} ({alert_cov_pct:.1f}%) | by status: {dict(alert_status_counts)}")
    print(f"Case-level (>=1 TINA): {cases_with_tina}/{total_cases} ({case_cov_pct:.1f}%) | FULL={case_cov_counts['FULL']}, PARTIAL={case_cov_counts['PARTIAL']}, NONE={case_cov_counts['NONE']}")

    print("\n--- 2. Case Closure Breakdown ---")
    print(f"By close reason: {dict(close_reason_counts)}")
    print(f"By closer type:  {dict(closer_counts)}")

    print("\n--- 3. TINA vs. Case Closure Agreement ---")
    print(f"Evaluable cases (Malicious/Not Malicious + TINA verdict): {len(evaluable)}")
    print(f"Agreement rate:  {len(matches)}/{len(evaluable)} ({agree_pct:.1f}%)")
    for k, v in agreement_counts.most_common():
        print(f"  {k:45s}: {v}")

    # Per-environment breakdown
    print("\n--- 4. By Environment ---")
    by_env: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_env[r["environment"]].append(r)
    for env, erows in sorted(by_env.items()):
        e_cov = sum(1 for r in erows if r["tina_coverage"] != "NONE")
        e_eval = [r for r in erows if r["close_reason"] in ("MALICIOUS", "NOT_MALICIOUS") and r["case_tina_verdict"] in ("MALICIOUS", "NOT_MALICIOUS")]
        e_match = sum(1 for r in e_eval if r["case_tina_verdict"] == r["close_reason"])
        e_maint = sum(1 for r in erows if r["close_reason"] == "MAINTENANCE")
        print(
            f"  {env:18s}: cases={len(erows):3d} | tina_cov={e_cov:3d}/{len(erows):<3d} "
            f"| agree={e_match:2d}/{len(e_eval):<2d} | maint_excl={e_maint:2d}"
        )

    if mismatches:
        print(f"\n--- 5. Disagreements ({len(mismatches)}) ---")
        for r in mismatches[:15]:
            print(
                f"  #{r['case_id']} | {r['environment']:16s} | TINA={r['case_tina_verdict']} ({','.join(r['tina_confidences'])}) "
                f"vs CLOSED={r['close_reason']} ({r['root_cause']}, {r['closer_type']}) | {r['display_name'][:60]}"
            )

    if args.json_out:
        summary = {
            "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "hours": args.hours,
            "total_cases": total_cases,
            "total_alerts": total_alerts,
            "alert_coverage_pct": round(alert_cov_pct, 2),
            "case_coverage_pct": round(case_cov_pct, 2),
            "evaluable_cases": len(evaluable),
            "agreement_pct": round(agree_pct, 2),
            "alert_status_counts": dict(alert_status_counts),
            "case_coverage_counts": dict(case_cov_counts),
            "close_reason_counts": dict(close_reason_counts),
            "closer_counts": dict(closer_counts),
            "agreement_counts": dict(agreement_counts),
            "cases": rows,
        }
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        print(f"\nSaved JSON report to {args.json_out}")

    if args.csv_out:
        fields = [
            "case_id", "closed_time_utc", "environment", "stage", "alert_count",
            "tina_completed_alerts", "tina_coverage", "case_tina_verdict",
            "close_reason", "root_cause", "closer_type", "agreement", "display_name",
        ]
        with open(args.csv_out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"Saved CSV report to {args.csv_out}")


if __name__ == "__main__":
    main()
