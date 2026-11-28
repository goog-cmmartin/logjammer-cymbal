#!/usr/bin/env python3
"""Post-Replay Verification & Retrohunt Suite for 2026 Cyber Risk Use Cases on your-gcp-project-id."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request

PROJECT_ID = "your-gcp-project-id"
CUSTOMER_ID = "00000000-0000-0000-0000-000000000000"
REGION = "us"

BASE_V1ALPHA = f"https://{REGION}-chronicle.googleapis.com/v1alpha/projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}"
DIST_DIR = "./catalog"

CURATED_RULES_TO_CHECK = {
    "ur_89e59190-a4b9-458b-974a-71f06ce82627": "Okta User MFA All Factors Reset (OKTA / Risk 2)",
    "ur_23226d18-4b95-48a2-a1f4-24e37753e13f": "Okta Mfa Factor Reset All (OKTA / Risk 2)",
    "ur_140210eb-3f3c-493d-8aab-0852cc7609ce": "Okta Mfa Factor Activate (OKTA / Risk 2)",
    "ur_4d5ca45e-0e3e-4954-a95c-9ace8c78ba7c": "Okta MFA Fatigue Attack (OKTA)",
    "ur_0622077d-bbc8-4505-af10-3cbcde14ad97": "Okta Suspicious Activity Reported By User (OKTA)",
    "ur_fb30846c-287e-470a-a088-63927fff96bc": "Okta New API Token Created (OKTA)",
    "ur_fb46cb50-45fb-45d1-b103-41d6e148123a": "Okta Suspicious Use Of A Session Cookie (OKTA)",
    "ur_4a78fc08-21c9-4c31-8f7e-da0a81d261d8": "Ammyy Admin Launching Process With Command Line (RAT / Risk 3)",
    "ur_dc4e5921-2ad5-4bb9-b7d8-f83dd94ef9a8": "Rubeus Indicators (RAT)",
    "ur_5722d447-2ae8-4159-9898-87e9ca49ca1c": "Linux Web Server Process Echo Base64 Encoded String (EDGE / Risk 1)",
    "ur_5994d0f6-03dd-49d6-9976-9bfb30ce9c35": "SCC: Initial Access: Dormant Service Account Key Created (EDGE / Risk 4)",
    "ur_be436366-a529-42f3-bf31-566754fe0768": "SCC: Initial Access: Leaked Service Account Key Used (EDGE / Risk 4)",
    "ur_c7a2bde1-aae2-4b92-b446-e5a021376721": "ESXCLI Enumeration Commands (RANSOMWARE / Risk 8)",
    "ur_2c3965ee-3c2b-458b-8cd8-e4f1c4fada62": "Vssadmin Delete All Volume Shadow Copies (RANSOMWARE / Risk 8)",
    "ur_bf73176e-7b39-436d-b64a-681cd8df38b4": "Wmic Delete Volume Shadow Copy (RANSOMWARE / Risk 8)",
    "ur_e924e16a-69fc-4888-bee4-7b1b119dae4b": "SCC: Inhibit System Recovery: Deleted Google Cloud Backup and DR Vault (RANSOMWARE / Risk 8)",
    "ur_8b810bc1-295b-4edf-a9c8-810b43934986": "Okta Phishing Detection With Fastpass Origin Check (OKTA / Risk 2)",
    "ur_c58a91e4-2f07-4b63-91d8-7e64f2c908b1": "Google Workspace OAuth Broad Mail Scope Granted to Unapproved Client (SUPPLY_CHAIN / Risk 6)",
    "ur_4fb49f1e-0196-4666-a2ab-d67a214cf274": "GitHub Secret Scanning Disabled Or Bypassed (SUPPLY_CHAIN / Risk 6)",
    "ur_9f3cd494-901b-4562-855a-5f74cd993b26": "Github Org Invite to Potential External User (SUPPLY_CHAIN / Risk 6)",
    "ur_b6bb23d3-8962-4e45-bd5a-b7d20e34db55": "Github Actions with Suspicious UserAgent (SUPPLY_CHAIN / Risk 6)",
    "ur_a1dcc3d4-a5d6-7890-1234-51239cdadef0": "GitHub Token Created (SUPPLY_CHAIN / Risk 6)",
    "ur_d5b97ab5-5f48-4ac0-a8b9-37b5c60dba09": "Gcp Secretsmanager Getsecret (SUPPLY_CHAIN & BEC / Risks 6 & 10)",
    "ur_16740aab-a908-44d8-9ca8-1ef79ab77cf2": "GCP Secrets Collection by Service Account (SUPPLY_CHAIN / Risk 6)",
    "ur_8520d10f-5c71-4dfa-bfb8-453ad8711512": "Workspace ToogleBox Recall OAuth Application Authorized (BEC / Risk 10)",
    "ur_36b55b20-1500-4ea5-9ca4-c724076170ec": "Google Workspace Email Settings Created (BEC / Risk 10)",
    "ur_ab5b18d5-fcef-401a-ac74-547f0ef090f2": "Google Workspace Email Settings Modification (BEC / Risk 10)",
    "ur_9b2e47c1-3a6d-48f0-b512-6d8c19e04a73": "Google Workspace Directory User List Download (BEC / Risk 10)",
    "ur_7c4b9e12-5d8a-4f31-9b64-2e18a0c5d943": "Google Workspace Alert Center Alert Deletion (BEC / Risk 10)",
    "ur_7ebc601c-7684-43ec-858c-8e688c371d0d": "Gcp Emailforwardingoutofdomain (BEC / Risk 10)",
}


def get_headers() -> dict:
    token = (
        subprocess.check_output(
            ["gcloud", "auth", "application-default", "print-access-token"]
        )
        .decode("utf-8")
        .strip()
    )
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "x-goog-user-project": PROJECT_ID,
    }


def api_get(url: str, headers: dict, params: dict | None = None, timeout: int = 25) -> dict:
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        return {"_error": f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:300]}"}
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}


def api_post(url: str, headers: dict, payload: dict, timeout: int = 30) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        return {"_error": f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:300]}"}
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}


def udm_search_count(headers: dict, query: str, start_str: str, end_str: str, limit: int = 50) -> dict:
    data = api_get(
        f"{BASE_V1ALPHA}:udmSearch",
        headers,
        {
            "query": query,
            "timeRange.startTime": start_str,
            "timeRange.endTime": end_str,
            "limit": limit,
        },
    )
    if "_error" in data:
        return {"error": data["_error"], "count": 0}
    events = data.get("events", [])
    sample_ns = None
    sample_ts = None
    if events:
        udm = events[0].get("udm", {})
        meta = udm.get("metadata", {})
        sample_ts = meta.get("eventTimestamp")
        sample_ns = meta.get("baseLabels", {}).get("namespaces", [])
    return {
        "count": len(events),
        "more_data_available": data.get("moreDataAvailable", False),
        "sample_timestamp": sample_ts,
        "sample_namespaces": sample_ns,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trigger-retrohunts", action="store_true")
    parser.add_argument("--retrohunt-filter", type=str, default="")
    parser.add_argument("--skip-udm", action="store_true")
    args = parser.parse_args()

    headers = get_headers()
    now_utc = datetime.now(timezone.utc)
    start_str = "2026-11-06T07:00:00Z"
    end_str = (now_utc + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    rules_path = os.path.join(DIST_DIR, "deployed_2026_gap_rules.json")
    with open(rules_path, "r", encoding="utf-8") as f:
        deployed_rules = json.load(f)

    report = {
        "verified_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "udm_log_types": {},
        "custom_rules": {},
        "curated_rules": {},
        "recent_soar_cases": [],
    }

    if not args.skip_udm:
        print("=== 1. UDM Search Verification Across 11 Event Log Types ===")
        for lt in [
            "OKTA",
            "GCP_FIREWALL",
            "WINDOWS_DEFENDER_AV",
            "WINDOWS_SYSMON",
            "WINEVTLOG",
            "AUDITD",
            "GCP_CLOUDAUDIT",
            "GCP_SECURITYCENTER_THREAT",
            "GITHUB",
            "WORKSPACE_ACTIVITY",
            "GMAIL_LOGS",
        ]:
            q = f'metadata.log_type = "{lt}"'
            res = udm_search_count(headers, q, start_str, end_str, limit=10)
            report["udm_log_types"][lt] = res
            status = "PASS" if res["count"] > 0 else "WAIT"
            print(
                f"  [{status}] {lt}: {res['count']}+ events indexed | sample_ts={res.get('sample_timestamp')} | ns={res.get('sample_namespaces')}",
                flush=True,
            )

    if args.trigger_retrohunts:
        print("\n=== 2. Triggering Retrohunts (Up to 3 Concurrent Slots) ===")
        rh_start = "2026-11-06T07:30:00Z"
        rh_end = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        for rname, rid in sorted(deployed_rules.items()):
            if args.retrohunt_filter and args.retrohunt_filter not in rname:
                continue
            rh_resp = api_post(
                f"{BASE_V1ALPHA}/rules/{rid}/retrohunts",
                headers,
                {"processInterval": {"startTime": rh_start, "endTime": rh_end}},
            )
            if "_error" in rh_resp:
                print(f"  [RETROHUNT SLOT FULL] {rname} ({rid})")
            else:
                print(f"  [RETROHUNT STARTED] {rname} ({rid}) -> {rh_resp.get('name', 'started')}", flush=True)

    print("\n=== 3. Checking 20 Deployed Custom Rules (Errors & Detections) ===")
    for rname, rid in sorted(deployed_rules.items()):
        err_data = api_get(
            f"{BASE_V1ALPHA}/ruleExecutionErrors",
            headers,
            {
                "filter": f'rule = "projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}/rules/{rid}"'
            },
        )
        errs = err_data.get("ruleExecutionErrors", [])

        det_data = api_get(
            f"{BASE_V1ALPHA}/legacy:legacySearchDetections",
            headers,
            {
                "rule_id": f"{rid}@-",
                "start_time": start_str,
                "end_time": end_str,
                "list_basis": "DETECTION_TIME",
                "page_size": 50,
            },
        )
        dets = det_data.get("detections", [])
        latest_id = dets[0].get("id") if dets else None
        latest_ts = dets[0].get("detectionTime") if dets else None
        report["custom_rules"][rname] = {
            "rule_id": rid,
            "execution_errors": len(errs),
            "detections_count": len(dets),
            "latest_detection_id": latest_id,
            "latest_detection_time": latest_ts,
        }
        print(
            f"  [CUSTOM] {rname} ({rid}): errors={len(errs)}, detections={len(dets)} | latest={latest_id} ({latest_ts})",
            flush=True,
        )

    print("\n=== 4. Checking Mapped Out-of-the-Box Curated Detections ===")
    for ur_id, desc in CURATED_RULES_TO_CHECK.items():
        det_data = api_get(
            f"{BASE_V1ALPHA}/legacy:legacySearchCuratedDetections",
            headers,
            {
                "rule_id": ur_id,
                "start_time": start_str,
                "end_time": end_str,
                "list_basis": "DETECTION_TIME",
                "page_size": 50,
            },
        )
        dets = det_data.get("curatedDetections", [])
        latest_id = dets[0].get("id") if dets else None
        latest_ts = dets[0].get("detectionTime") if dets else None
        report["curated_rules"][ur_id] = {
            "description": desc,
            "detections_count": len(dets),
            "latest_detection_id": latest_id,
            "latest_detection_time": latest_ts,
        }
        print(
            f"  [CURATED] {ur_id} ({desc}): detections={len(dets)} | latest={latest_id} ({latest_ts})",
            flush=True,
        )

    print("\n=== 5. Checking Recent SOAR Cases on your-gcp-project-id ===")
    cases_data = api_get(f"{BASE_V1ALPHA}/cases", headers, {"pageSize": 30})
    for c in cases_data.get("cases", [])[:15]:
        env = c.get("environment", "")
        dname = c.get("displayName", "")
        cid = c.get("name", "").split("/")[-1]
        prio = c.get("priority", "")
        stage = c.get("stage", "")
        item = {
            "caseId": cid,
            "displayName": dname,
            "environment": env,
            "priority": prio,
            "stage": stage,
            "createTime": c.get("createTime"),
        }
        report["recent_soar_cases"].append(item)
        print(f"  [CASE {cid}] {dname} | env={env} | priority={prio} | stage={stage}")

    out_path = os.path.join(DIST_DIR, "live_2026_gaps_verification_report.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Saved verification report to {out_path}")


if __name__ == "__main__":
    main()
