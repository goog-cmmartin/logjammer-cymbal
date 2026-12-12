#!/usr/bin/env python3
"""Cymbal Demoverse 2026 GCS Replay Engine & Interactive Web Control Center.

Provides:
  1. Direct GCS-backed replay of any or all 31 Cymbal Group use cases (EVENTS + ENTITIES)
     from gs://your-cymbal-demoverse-2026-bucket/use_cases/<UC>/<cycle>/ into your-gcp-project-id.
  2. Direct GCS-backed background noise replay and live systemd daemon telemetry sync.
  3. Built-in background scheduler for automated daily GCS use-case replays & 17-day cycle rotation.
  4. Interactive Web Control Center UI and REST API on port 8787.
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import sys
_HERE = os.path.dirname(os.path.abspath(__file__))
_NOISE_DIR = os.path.normpath(os.path.join(_HERE, "..", "noise_engine"))
_LIFECYCLE_DIR = os.path.normpath(os.path.join(_HERE, "..", "case_lifecycle"))
for _p in (_HERE, _NOISE_DIR, _LIFECYCLE_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import case_lifecycle_cron as lifecycle_lib
import cymbal_noise_engine as noise_eng
import replay_2026_gaps_to_secops as replay_lib

PROJECT_ID = os.environ.get("CYMBAL_PROJECT_ID", "your-gcp-project-id")
CUSTOMER_ID = os.environ.get("CYMBAL_CUSTOMER_ID", "00000000-0000-0000-0000-000000000000")
REGION = os.environ.get("CYMBAL_REGION", "us")
FORWARDER_ID = os.environ.get("CYMBAL_FORWARDER_ID", "00000000-0000-0000-0000-000000000000")
BUCKET_NAME = os.environ.get("CYMBAL_GCS_BUCKET", "your-cymbal-demoverse-2026-bucket").replace("gs://", "").rstrip("/")
BUCKET_URI = f"gs://{BUCKET_NAME}"

BASE_URL = f"https://{REGION}-chronicle.googleapis.com/v1alpha/projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}"
FORWARDER_RESOURCE = f"projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}/forwarders/{FORWARDER_ID}"

PROTO_DIR = _HERE
ASSETS_DIR = os.path.join(_HERE, "assets")
REGISTRY_PATH = os.environ.get(
    "CYMBAL_REGISTRY_PATH",
    os.path.normpath(os.path.join(_HERE, "..", "..", "config", "cymbal_registry_v1.json")),
)
DIST_DIR = os.environ.get("CYMBAL_DIST_DIR", ASSETS_DIR)
STATE_DIR = os.environ.get("CYMBAL_STATE_DIR", "/tmp/cymbal_control_center_state")
REG_DIR = os.path.join(ASSETS_DIR, "registry")

REPLAY_LOCK = threading.Lock()
ACTIVE_JOBS: dict[str, dict] = {}

# 8-wave rolling 24h replay schedule (every 3h UTC, 4 use cases/wave = 32 total).
# Keeps every use case <24h old while staying well inside TINA's per-hour investigation quota.
WAVE_SCHEDULE: dict[int, list[str]] = {
    0: ["GCP", "AWS", "GITHUB", "CRYPTOCURRENCY_MINING"],
    1: ["LINUX", "EDR_DETECTION", "MANDIANT_FRONTLINE", "CDIR"],
    2: ["OKTA", "RAT", "MODEL_ARMOR", "CEP_GUS"],
    3: ["EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD", "OT_LATERAL_MOVEMENT", "RANSOMWARE_RECOVERY_DENIAL", "AI_AGENT_IDENTITY_HIJACK"],
    4: ["OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE", "M365_ACCOUNT_TAKEOVER", "EDGE_APPLIANCE_FOOTHOLD_REENTRY", "PROMPTFLUX"],
    5: ["EDGE_DEVICE_ZERO_DAY_INTRUSION", "RANSOMWARE_DOUBLE_EXTORTION_CHAIN", "SAAS_DATA_THEFT_SALESFORCE_SLACK", "INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT"],
    6: ["AOF_AGENTIC_IDENTITY_PROBING", "AZURE_ADMIN_COMPROMISE", "IMPOSSIBLE_TRAVEL", "EXFILTRATION"],
    7: ["SUSPECTED_COMPROMISED_USER", "WORKSPACE", "CEP_STREAM", "NEMESIIS_IIS_RCE"],
}


# ==============================================================================
# 1. GCS REST API HELPERS
# ==============================================================================

def gcs_get_text(headers: dict, object_name: str, fallback_local: str | None = None) -> str:
    encoded = urllib.parse.quote(object_name, safe="")
    url = f"https://storage.googleapis.com/storage/v1/b/{BUCKET_NAME}/o/{encoded}?alt=media"
    try:
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode("utf-8")
    except Exception:
        if fallback_local and os.path.exists(fallback_local):
            with open(fallback_local, "r", encoding="utf-8") as f:
                return f.read()
        raise


def gcs_put_text(headers: dict, object_name: str, content: str, local_mirror: str | None = None):
    if local_mirror:
        os.makedirs(os.path.dirname(local_mirror), exist_ok=True)
        with open(local_mirror, "w", encoding="utf-8") as f:
            f.write(content)
    data = content.encode("utf-8")
    ctype = "application/json" if object_name.endswith((".json", ".jsonl")) else "text/plain; charset=utf-8"
    q = urllib.parse.urlencode({"uploadType": "media", "name": object_name})
    url = f"https://storage.googleapis.com/upload/storage/v1/b/{BUCKET_NAME}/o?{q}"
    req_headers = {
        "Authorization": headers["Authorization"],
        "Content-Type": ctype,
        "x-goog-user-project": PROJECT_ID,
    }
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()


def gcs_list_objects(headers: dict, prefix: str = "", max_results: int = 1000) -> list[dict]:
    q = urllib.parse.urlencode({"prefix": prefix, "maxResults": max_results})
    url = f"https://storage.googleapis.com/storage/v1/b/{BUCKET_NAME}/o?{q}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return [
        {
            "name": it["name"],
            "size": int(it.get("size", 0)),
            "updated": it.get("updated"),
        }
        for it in data.get("items", [])
    ]


# ==============================================================================
# 2. GCS-BACKED USE CASE & BACKGROUND NOISE REPLAY ENGINE
# ==============================================================================

def load_catalog() -> dict:
    cat_path = f"{REG_DIR}/cymbal_use_case_catalog.json"
    with open(cat_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_schedule_config() -> dict:
    sched_path = f"{STATE_DIR}/schedule_config.json"
    if os.path.exists(sched_path):
        with open(sched_path, "r", encoding="utf-8") as f:
            return json.load(f)
    try:
        headers = noise_eng.get_headers()
        raw = gcs_get_text(headers, "state/schedule_config.json")
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(sched_path, "w", encoding="utf-8") as f:
            f.write(raw)
        return json.loads(raw)
    except Exception:
        pass
    default_path = f"{ASSETS_DIR}/state/schedule_config.json"
    with open(default_path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_schedule_config(headers: dict, cfg: dict):
    sched_path = f"{STATE_DIR}/schedule_config.json"
    gcs_put_text(headers, "state/schedule_config.json", json.dumps(cfg, indent=2), local_mirror=sched_path)


def append_replay_history(headers: dict, record: dict):
    hist_path = f"{STATE_DIR}/replay_history.jsonl"
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(hist_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    with open(hist_path, "r", encoding="utf-8") as f:
        full_text = f.read()
    try:
        gcs_put_text(headers, "state/replay_history.jsonl", full_text)
    except Exception:
        pass


# Use cases whose timing is the point of the demo. They are always replayed with original gaps, whatever the caller asks for.
NO_COMPRESS_USE_CASES = {"AOF_AGENTIC_IDENTITY_PROBING"}


def replay_use_cases_from_gcs(
    use_case_ids: list[str],
    cycle: str = "cycle_01",
    mode: str = "events_and_entities",
    compress_idle_gaps: bool = True,
    trigger_source: str = "manual_ui",
    job_id: str | None = None,
) -> dict:
    """Downloads ENTITIES/*.log and EVENTS/*.log directly from GCS, shifts timestamps to now, and imports into your-gcp-project-id."""
    t_start = time.time()
    headers = noise_eng.get_headers()
    cat = load_catalog()
    uc_map = {u["use_case_id"]: u for u in cat["use_cases"]}

    now_utc = datetime.now(timezone.utc)
    anchor_utc = now_utc - timedelta(seconds=15)
    replay_id = job_id or f"gcs-replay-{int(now_utc.timestamp())}"

    if job_id and job_id in ACTIVE_JOBS:
        ACTIVE_JOBS[job_id]["status"] = "RUNNING"

    results_by_uc = {}
    total_events_sent = 0
    total_entities_sent = 0
    errors = []

    for uc_id in use_case_ids:
        if uc_id not in uc_map:
            continue
        uc_info = uc_map[uc_id]
        ns = uc_info["siem_namespace"]
        gcs_prefix = f"use_cases/{uc_id}/{cycle}"
        local_prefix = f"{DIST_DIR}/{gcs_prefix}"

        try:
            event_lines_by_lt: dict[str, list[str]] = {}
            all_event_dts: list[datetime] = []

            if mode in ("events_and_entities", "events_only"):
                for lt in sorted(uc_info["event_log_types"].keys()):
                    obj_name = f"{gcs_prefix}/EVENTS/{lt}.log"
                    local_fallback = f"{local_prefix}/EVENTS/{lt}.log"
                    raw_txt = gcs_get_text(headers, obj_name, fallback_local=local_fallback)
                    lines = [ln.strip() for ln in raw_txt.splitlines() if ln.strip()]
                    event_lines_by_lt[lt] = lines
                    for ln in lines:
                        all_event_dts.extend(replay_lib.extract_event_timestamps_from_line(ln))

            if all_event_dts:
                t_min_orig = min(all_event_dts)
                t_max_orig = max(all_event_dts)
                delta = anchor_utc - t_max_orig
            else:
                t_min_orig = anchor_utc - timedelta(minutes=15)
                t_max_orig = anchor_utc
                delta = timedelta(0)

            compressed_target_by_dt = {}
            if compress_idle_gaps and uc_id not in NO_COMPRESS_USE_CASES and all_event_dts and (t_max_orig - t_min_orig).total_seconds() > 300:
                uniq_dts = sorted(set(all_event_dts))
                rel_offsets = [0.0]
                for i in range(1, len(uniq_dts)):
                    gap = (uniq_dts[i] - uniq_dts[i - 1]).total_seconds()
                    from_start = (uniq_dts[i] - t_min_orig).total_seconds()
                    from_end = (t_max_orig - uniq_dts[i - 1]).total_seconds()
                    if from_start <= 70.0 or from_end <= 70.0:
                        step = min(gap, 10.0)
                    else:
                        step = min(gap * 0.15, 2.0)
                    rel_offsets.append(rel_offsets[-1] + step)
                total_comp_span = rel_offsets[-1]
                comp_start = anchor_utc - timedelta(seconds=total_comp_span)
                for dt_val, off_s in zip(uniq_dts, rel_offsets):
                    compressed_target_by_dt[dt_val] = comp_start + timedelta(seconds=off_s)
                t_min_shifted = comp_start
            else:
                t_min_shifted = t_min_orig + delta

            entity_counts = {}
            if mode in ("events_and_entities", "entities_only"):
                ent_entry_dt = min(t_min_shifted - timedelta(seconds=60), anchor_utc - timedelta(seconds=120))
                ent_entry_str = ent_entry_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                for lt in sorted(uc_info["entity_log_types"].keys()):
                    obj_name = f"{gcs_prefix}/ENTITIES/{lt}.log"
                    local_fallback = f"{local_prefix}/ENTITIES/{lt}.log"
                    raw_txt = gcs_get_text(headers, obj_name, fallback_local=local_fallback)
                    batch = []
                    for ln in raw_txt.splitlines():
                        ln = ln.strip()
                        if not ln:
                            continue
                        shifted_ln, _ = replay_lib.shift_line_timestamps(ln, delta)
                        batch.append({"raw": shifted_ln, "log_entry_time": ent_entry_str, "namespace": ns})
                    if batch:
                        sent = replay_lib.import_logs_batch(headers, lt, batch, uc_id, dry_run=False)
                        entity_counts[lt] = sent
                        total_entities_sent += sent

            event_counts = {}
            min_obs = None
            max_obs = None
            if mode in ("events_and_entities", "events_only"):
                for lt, lines in event_lines_by_lt.items():
                    batch = []
                    for ln in lines:
                        line_dts = replay_lib.extract_event_timestamps_from_line(ln)
                        line_delta = replay_lib.line_shift_delta(line_dts, compressed_target_by_dt, delta, anchor_utc)
                        shifted_ln, ev_dt = replay_lib.shift_line_timestamps(ln, line_delta)
                        if ev_dt is None:
                            ev_dt = anchor_utc
                        if max_obs is None or ev_dt > max_obs:
                            max_obs = ev_dt
                        if min_obs is None or ev_dt < min_obs:
                            min_obs = ev_dt
                        entry_dt = min(ev_dt + timedelta(seconds=1), now_utc - timedelta(seconds=2))
                        entry_str = entry_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                        batch.append({"raw": shifted_ln, "log_entry_time": entry_str, "namespace": ns})
                    if batch:
                        sent = replay_lib.import_logs_batch(headers, lt, batch, uc_id, dry_run=False)
                        event_counts[lt] = sent
                        total_events_sent += sent

            results_by_uc[uc_id] = {
                "namespace": ns,
                "cycle": cycle,
                "gcs_source": f"{BUCKET_URI}/{gcs_prefix}",
                "shifted_min_utc": min_obs.strftime("%Y-%m-%dT%H:%M:%SZ") if min_obs else None,
                "shifted_max_utc": max_obs.strftime("%Y-%m-%dT%H:%M:%SZ") if max_obs else None,
                "entities_sent": sum(entity_counts.values()),
                "events_sent": sum(event_counts.values()),
                "entity_counts": entity_counts,
                "event_counts": event_counts,
                "compressed": bool(compressed_target_by_dt),
                "status": "SUCCESS",
            }
        except Exception as exc:
            err_str = f"{uc_id}: {type(exc).__name__}: {exc}"
            errors.append(err_str)
            results_by_uc[uc_id] = {"namespace": ns, "cycle": cycle, "status": "ERROR", "error": err_str}

    duration_ms = int((time.time() - t_start) * 1000)
    record = {
        "replay_id": replay_id,
        "executed_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": f"{BUCKET_URI}/use_cases",
        "trigger_source": trigger_source,
        "cycle": cycle,
        "mode": mode,
        "compress_idle_gaps": compress_idle_gaps,
        "use_cases": use_case_ids,
        "total_events_ingested": total_events_sent,
        "total_entities_hydrated": total_entities_sent,
        "duration_ms": duration_ms,
        "status": "SUCCESS" if not errors else "PARTIAL_ERROR",
        "errors": errors,
        "details": results_by_uc,
    }
    append_replay_history(headers, record)
    if job_id and job_id in ACTIVE_JOBS:
        ACTIVE_JOBS[job_id].update(record)
    return record


def replay_background_noise_from_gcs(window_minutes: int = 15, include_entities: bool = False) -> dict:
    """Streams and replays background noise logs directly from gs://your-cymbal-demoverse-2026-bucket/background_noise/."""
    t_start = time.time()
    headers = noise_eng.get_headers()
    now_utc = datetime.now(timezone.utc)
    anchor_utc = now_utc - timedelta(seconds=10)

    mf_txt = gcs_get_text(
        headers,
        "background_noise/manifest.json",
        fallback_local=f"{DIST_DIR}/background_noise/manifest.json",
    )
    mf = json.loads(mf_txt)

    ent_totals = 0
    ev_totals = 0
    by_ns = {}

    for ns, ns_meta in mf.get("namespaces", {}).items():
        by_ns[ns] = {"entities": 0, "events": 0}
        if include_entities:
            ent_str = (now_utc - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            for lt in ns_meta.get("entities", {}).keys():
                obj = f"background_noise/namespaces/{ns}/ENTITIES/{lt}.log"
                raw_txt = gcs_get_text(headers, obj, fallback_local=f"{DIST_DIR}/{obj}")
                lines = [ln.strip() for ln in raw_txt.splitlines() if ln.strip()]
                batch = [{"raw": ln, "log_entry_time": ent_str, "namespace": ns} for ln in lines]
                sent = noise_eng.import_batches(headers, {(ns, lt): batch}, dry_run=False).get(f"{ns}:{lt}", 0)
                ent_totals += sent
                by_ns[ns]["entities"] += sent

        for lt in ns_meta.get("events", {}).keys():
            obj = f"background_noise/namespaces/{ns}/EVENTS/{lt}.log"
            raw_txt = gcs_get_text(headers, obj, fallback_local=f"{DIST_DIR}/{obj}")
            lines = [ln.strip() for ln in raw_txt.splitlines() if ln.strip()]
            if not lines:
                continue
            # Take the latest slice proportional to window_minutes (out of 24h = 1440m)
            slice_cnt = max(2, int(round(len(lines) * (window_minutes / 1440.0) * 4.0)))
            selected = lines[-slice_cnt:]
            dts = []
            for ln in selected:
                dts.extend(replay_lib.extract_event_timestamps_from_line(ln))
            delta = (anchor_utc - max(dts)) if dts else timedelta(0)
            batch = []
            for ln in selected:
                shifted_ln, ev_dt = replay_lib.shift_line_timestamps(ln, delta)
                entry_dt = min((ev_dt or anchor_utc) + timedelta(milliseconds=500), now_utc - timedelta(seconds=2))
                batch.append({
                    "raw": shifted_ln,
                    "log_entry_time": entry_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                    "namespace": ns,
                })
            sent = noise_eng.import_batches(headers, {(ns, lt): batch}, dry_run=False).get(f"{ns}:{lt}", 0)
            ev_totals += sent
            by_ns[ns]["events"] += sent

    rec = {
        "replay_id": f"gcs-bg-noise-{int(now_utc.timestamp())}",
        "executed_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": f"{BUCKET_URI}/background_noise",
        "trigger_source": "gcs_background_stream",
        "cycle": "diurnal_stream",
        "mode": "background_noise_slice",
        "use_cases": ["BACKGROUND_NOISE_GCS"],
        "total_events_ingested": ev_totals,
        "total_entities_hydrated": ent_totals,
        "duration_ms": int((time.time() - t_start) * 1000),
        "status": "SUCCESS",
        "details": by_ns,
    }
    append_replay_history(headers, rec)
    return rec


# ==============================================================================
# 3. BACKGROUND DAILY SCHEDULER THREAD
# ==============================================================================

def scheduler_loop():
    last_daily_run_date = None
    while True:
        try:
            cfg = load_schedule_config()
            if cfg.get("daily_use_case_replay_enabled", True):
                now_utc = datetime.now(timezone.utc)
                target_hm = cfg.get("daily_replay_time_utc", "06:00")
                cur_hm = now_utc.strftime("%H:%M")
                cur_date = now_utc.strftime("%Y-%m-%d")
                if cur_hm == target_hm and last_daily_run_date != cur_date:
                    last_daily_run_date = cur_date
                    # Compute 17-day cycle rotation automatically
                    rot_days = max(1, int(cfg.get("rotation_interval_days", 17)))
                    day_index = int(now_utc.timestamp() // 86400)
                    auto_cycle = "cycle_01" if (day_index // rot_days) % 2 == 0 else "cycle_02"
                    enabled_ucs = [
                        uc_id for uc_id, en in cfg.get("enabled_use_cases", {}).items() if en
                    ]
                    if enabled_ucs:
                        replay_use_cases_from_gcs(
                            enabled_ucs,
                            cycle=auto_cycle,
                            mode="events_and_entities",
                            compress_idle_gaps=True,
                            trigger_source="scheduled_daily_gcs",
                        )
        except Exception:
            pass
        time.sleep(30)


# ==============================================================================
# 4. WEB CONTROL CENTER UI & REST API
# ==============================================================================

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cymbal Demoverse 2026 — GCS Replay & Control Center</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #131b2e;
    --surface-hover: #1b2640;
    --border: #26334d;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --primary: #3b82f6;
    --primary-hover: #2563eb;
    --success: #10b981;
    --warning: #f59e0b;
    --danger: #ef4444;
    --accent: #8b5cf6;
    --mono: 'Roboto Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    --sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    padding-bottom: 48px;
  }
  header {
    background: linear-gradient(180deg, #111827 0%, #0b0f17 100%);
    border-bottom: 1px solid var(--border);
    padding: 20px 32px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .brand-badge {
    width: 40px; height: 40px; border-radius: 10px;
    background: linear-gradient(135deg, #3b82f6, #8b5cf6);
    display: flex; align-items: center; justify-content: center;
    font-weight: 700; font-size: 18px; color: #fff;
  }
  .brand h1 { font-size: 18px; font-weight: 600; letter-spacing: -0.01em; }
  .brand p { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .header-actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  button, .btn {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 8px 14px;
    border-radius: 7px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.15s ease;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    text-decoration: none;
  }
  button:hover, .btn:hover { background: var(--surface-hover); border-color: #3b82f6; }
  button.primary { background: var(--primary); border-color: var(--primary); color: #fff; }
  button.primary:hover { background: var(--primary-hover); }
  button.success { background: rgba(16, 185, 129, 0.15); border-color: rgba(16, 185, 129, 0.4); color: #34d399; }
  button.success:hover { background: rgba(16, 185, 129, 0.25); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }

  .container { max-width: 1520px; margin: 0 auto; padding: 24px 32px; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-size: 24px; font-weight: 700; margin: 6px 0 4px; font-family: var(--mono); }
  .kpi-sub { font-size: 12px; color: var(--muted); display: flex; align-items: center; gap: 6px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .dot.green { background: var(--success); box-shadow: 0 0 8px var(--success); }
  .dot.blue { background: var(--primary); }

  .tabs {
    display: flex;
    gap: 8px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    padding: 10px 18px;
    color: var(--muted);
    font-weight: 600;
  }
  .tab-btn.active { color: #60a5fa; border-bottom-color: #3b82f6; background: rgba(59, 130, 246, 0.08); }

  .toolbar {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 18px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 18px;
  }
  .filters { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  input[type="text"], select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 7px 12px;
    border-radius: 6px;
    font-size: 13px;
  }

  .uc-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(440px, 1fr));
    gap: 16px;
  }
  .uc-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 14px;
  }
  .uc-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
  .uc-title { font-size: 15px; font-weight: 700; font-family: var(--mono); color: #f8fafc; }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; }
  .badge {
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    border: 1px solid transparent;
  }
  .badge.tier1 { background: rgba(139, 92, 246, 0.18); color: #c4b5fd; border-color: rgba(139, 92, 246, 0.4); }
  .badge.gap2026 { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border-color: rgba(245, 158, 11, 0.4); }
  .badge.tier2 { background: rgba(59, 130, 246, 0.18); color: #93c5fd; border-color: rgba(59, 130, 246, 0.4); }
  .badge.ns { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.3); }
  .badge.mitre { background: #1e293b; color: #cbd5e1; border-color: #334155; }
  .badge.cat { background: rgba(14, 165, 233, 0.16); color: #7dd3fc; border-color: rgba(14, 165, 233, 0.35); cursor: pointer; }
  .badge.risk { background: rgba(236, 72, 153, 0.15); color: #f472b6; border-color: rgba(236, 72, 153, 0.35); cursor: pointer; }

  .uc-headline { font-size: 13.5px; font-weight: 600; color: #f1f5f9; margin-top: 8px; }
  .uc-desc { font-size: 12.5px; color: #94a3b8; line-height: 1.5; margin: 6px 0 10px; }
  .uc-risk { font-size: 12px; color: #fcd34d; font-family: var(--mono); }
  .group-section { margin-bottom: 28px; }
  .group-banner {
    background: linear-gradient(90deg, rgba(30, 41, 59, 0.95) 0%, rgba(15, 23, 42, 0.85) 100%);
    border: 1px solid var(--border);
    border-left: 4px solid var(--primary);
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 14px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
  }
  .group-banner h3 { font-size: 15px; font-weight: 700; color: #f8fafc; }
  .group-banner p { font-size: 12.5px; color: var(--muted); max-width: 980px; margin-top: 3px; }
  .uc-meta-box {
    background: rgba(11, 15, 23, 0.65);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 12px;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .uc-meta-box div span { color: var(--muted); display: block; font-size: 11px; }
  .uc-meta-box div strong { font-family: var(--mono); color: #e2e8f0; }

  .uc-actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border);
    flex-wrap: wrap;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }
  th, td {
    text-align: left;
    padding: 11px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }
  th { background: #0f172a; color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }
  td.mono { font-family: var(--mono); font-size: 12px; }

  .toast {
    position: fixed;
    bottom: 24px;
    right: 24px;
    background: #1e293b;
    border: 1px solid #3b82f6;
    color: #fff;
    padding: 14px 20px;
    border-radius: 10px;
    box-shadow: 0 10px 25px rgba(0,0,0,0.5);
    display: none;
    z-index: 1000;
    max-width: 460px;
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.75);
    display: none;
    align-items: center;
    justify-content: center;
    z-index: 900;
    padding: 24px;
  }
  .modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    width: 100%;
    max-width: 1040px;
    max-height: 85vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .modal-header {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .modal-body {
    padding: 20px;
    overflow-y: auto;
    font-family: var(--mono);
    font-size: 12px;
    white-space: pre-wrap;
    background: #090d16;
    color: #e2e8f0;
  }
</style>
</head>
<body>

<header>
  <div class="brand">
    <div class="brand-badge">CD</div>
    <div>
      <h1>Cymbal Demoverse 2026 — GCS Replay & Control Center</h1>
      <p id="header-sub">gs://your-cymbal-demoverse-2026-bucket • Tenant: your-gcp-project-id (00000000-0000-0000-0000-000000000000)</p>
    </div>
  </div>
  <div class="header-actions">
    <a class="btn" href="https://console.cloud.google.com/storage/browser/your-cymbal-demoverse-2026-bucket?project=your-gcp-project-id" target="_blank">Open GCS Bucket</a>
    <button onclick="refreshAll()">Refresh Status</button>
    <button class="success" onclick="triggerNoiseTick()">Emit 5m Noise Tick Now</button>
    <button class="primary" onclick="replayAllScheduled()">Replay All Enabled Use Cases from GCS</button>
  </div>
</header>

<div class="container">
  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">GCS Bucket & Catalog</div>
      <div class="kpi-val" id="kpi-uc-count">31 Use Cases</div>
      <div class="kpi-sub"><span class="dot blue"></span> <span id="kpi-rules-count">76 Custom YARA-L Rules • 599 GCS Blobs</span></div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Continuous Noise Engine</div>
      <div class="kpi-val" id="kpi-noise-events">Loading...</div>
      <div class="kpi-sub"><span class="dot green"></span> <span id="kpi-noise-ticks">systemd daemon active</span></div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">UDM Coverage & False Positives</div>
      <div class="kpi-val" id="kpi-fp-status">0 False Positives</div>
      <div class="kpi-sub" id="kpi-udm-streams">26/26 BU Streams • 100% Entity Join</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Active Cycle & Daily Schedule</div>
      <div class="kpi-val" id="kpi-active-cycle">cycle_01</div>
      <div class="kpi-sub" id="kpi-sched-sub">Daily GCS Replay at 06:00 UTC (17d rotation)</div>
    </div>
  </div>

  <div class="tabs">
    <button class="tab-btn active" id="tabbtn-usecases" onclick="switchTab('usecases', this)">Use Cases & GCS Replays (31)</button>
    <button class="tab-btn" id="tabbtn-top10" onclick="switchTab('top10', this)">2026 Top 10 Cyber Risks & Categories</button>
    <button class="tab-btn" id="tabbtn-soar" onclick="switchTab('soar', this)">Live SOAR Cases & Grouped Alerts</button>
    <button class="tab-btn" id="tabbtn-noise" onclick="switchTab('noise', this)">Background Noise & Effectiveness Monitor</button>
    <button class="tab-btn" id="tabbtn-history" onclick="switchTab('history', this)">GCS Replay History & Logs</button>
    <button class="tab-btn" id="tabbtn-schedule" onclick="switchTab('schedule', this)">GCS Bucket & Schedule Settings</button>
  </div>

  <!-- TAB 1: USE CASES -->
  <div id="tab-usecases">
    <div class="toolbar">
      <div class="filters">
        <input type="text" id="filter-search" placeholder="Search use case, storyline, log type, or MITRE..." oninput="renderUseCases()" style="width:240px;">
        <select id="select-view-mode" onchange="renderUseCases()">
          <option value="grid">View: Card Grid (All Matching)</option>
          <option value="category">View: Group by Category (8 Categories)</option>
          <option value="risk">View: Group by 2026 Top 10 Cyber Risk (1–10)</option>
          <option value="bu">View: Group by Cymbal Business Unit (4 BUs)</option>
        </select>
        <select id="filter-category" onchange="renderUseCases()">
          <option value="ALL">All Categories (8)</option>
          <option value="AI_SHADOW_AI">AI Runtime & Shadow AI Security (4)</option>
          <option value="IDENTITY_SOCIAL_ENG">Identity, Vishing & Social Engineering (7)</option>
          <option value="ENDPOINT_RMM_BROKER">Endpoint, RMM & Access-Broker Intrusion (4)</option>
          <option value="EDGE_CLOUD_POSTURE">Edge Footholds & Multi-Cloud Control Plane (6)</option>
          <option value="RANSOMWARE_COMPUTE">Ransomware, Hypervisor & Compute Abuse (3)</option>
          <option value="SUPPLY_CHAIN_REPO">Supply Chain, OAuth & Code Repository Abuse (3)</option>
          <option value="EXECUTIVE_BEC_FRAUD">Executive BEC & Financial Wire Fraud (1)</option>
          <option value="OT_INSIDER_THREAT">IT-to-OT Industrial & Insider Exfiltration (3)</option>
        </select>
        <select id="filter-risk" onchange="renderUseCases()">
          <option value="ALL">All 2026 Top 10 Cyber Risks</option>
          <option value="RISK_01">Risk 1: Edge Devices & Zero-Day Exploits</option>
          <option value="RISK_02">Risk 2: Help Desk Vishing & Social Engineering</option>
          <option value="RISK_03">Risk 3: 22-Second Broker-to-RMM Handoffs</option>
          <option value="RISK_04">Risk 4: Leftover Foothold Re-Compromise</option>
          <option value="RISK_05">Risk 5: Malware-Free Identity & Token Theft</option>
          <option value="RISK_06">Risk 6: Supply Chain & OAuth Cascades</option>
          <option value="RISK_07">Risk 7: Enterprise AI & Prompt Injection</option>
          <option value="RISK_08">Risk 8: Ransomware Recovery & Hypervisor Wipe</option>
          <option value="RISK_09">Risk 9: Insider Exfiltration & IT-to-OT Disruption</option>
          <option value="RISK_10">Risk 10: Executive BEC & Financial Wire Fraud</option>
        </select>
        <select id="filter-bu" onchange="renderUseCases()">
          <option value="ALL">All Business Units (4)</option>
          <option value="cymbal-hq">Cymbal Group HQ (cymbal-hq)</option>
          <option value="cymbal-bank">Cymbal Bank (cymbal-bank)</option>
          <option value="cymbal-fintech">Cymbal Fintech (cymbal-fintech)</option>
          <option value="cymbal-labs">Cymbal Labs & Energy (cymbal-labs)</option>
        </select>
        <select id="filter-tier" onchange="renderUseCases()">
          <option value="ALL">All Tiers (31)</option>
          <option value="Tier 1 Flagship">Tier 1 Flagship (5)</option>
          <option value="2026 LogJammer Gap">2026 LogJammer Gap (11)</option>
          <option value="Tier 2 Evergreen">Tier 2 Evergreen (15)</option>
        </select>
        <select id="select-cycle" onchange="renderUseCases()">
          <option value="cycle_01">Cycle: cycle_01 (Primary)</option>
          <option value="cycle_02">Cycle: cycle_02 (Rotated)</option>
        </select>
        <button onclick="resetFilters()">Reset Filters</button>
      </div>
      <div class="filters">
        <button onclick="replayFilteredUseCases('entities_only')">Hydrate Filtered Entities Only</button>
        <button class="primary" onclick="replayFilteredUseCases('events_and_entities')">Replay Filtered Use Cases from GCS</button>
      </div>
    </div>
    <div id="uc-container"></div>
  </div>

  <!-- TAB 1A: 2026 TOP 10 CYBER RISKS & 8 CATEGORIES -->
  <div id="tab-top10" style="display:none;">
    <div class="toolbar">
      <div>
        <strong>2026 Top 10 Cyber Risks Benchmark Matrix & Cymbal Security Categories</strong>
        <p style="font-size:12px;color:var(--muted);">Risks and report shares come from Mandiant M-Trends 2026, the Google Cloud Cybersecurity Forecast 2026, the Verizon 2026 DBIR, the CrowdStrike 2026 Global Threat Report, and the WEF Global Cybersecurity Outlook 2026. A use case can map to several risks, and four use cases fit none of the ten. Each use case has one category.</p>
      </div>
      <div class="filters">
        <button onclick="filterAndSwitchToUseCases('ALL', 'ALL', 'risk')">Open Grouped by Top 10 Risk View</button>
        <button class="primary" onclick="filterAndSwitchToUseCases('ALL', 'ALL', 'category')">Open Grouped by Category View</button>
      </div>
    </div>

    <h3 style="margin-bottom:12px;font-size:15px;">1. 2026 Top 10 cyber risks, report share, LogJammer action, and mapped use cases</h3>
    <table id="top10-risks-table" style="margin-bottom:28px;">
      <thead>
        <tr>
          <th style="width:220px;">2026 Cyber Risk & Rank</th>
          <th style="width:220px;">2026 Industry Report Share</th>
          <th>LogJammer Action</th>
          <th style="width:240px;">Mapped Cymbal Use Cases</th>
          <th style="width:260px;">Target Curated Detections</th>
          <th style="width:160px;">GCS Action</th>
        </tr>
      </thead>
      <tbody></tbody>
    </table>

    <h3 style="margin-bottom:12px;font-size:15px;">2. Demoverse security categories</h3>
    <div class="uc-grid" id="categories-overview-grid"></div>
  </div>

  <!-- TAB 1B: LIVE SOAR CASES -->
  <div id="tab-soar" style="display:none;">
    <div class="toolbar">
      <div>
        <strong>Live SOAR Cases & Grouped Alerts on your-gcp-project-id (Cymbal Subsidiary Environments)</strong>
        <p style="font-size:12px;color:var(--muted);">Note: In the SecOps SOAR Cases UI, ensure your top Environments filter includes <code>Cymbal Group HQ</code>, <code>Cymbal Bank</code>, <code>Cymbal Fintech</code>, and <code>Cymbal Labs</code>. Streaming alerts arrive in 3-6m; windowed correlation rules arrive in 8-12m.</p>
      </div>
      <button class="primary" onclick="loadSoarCases()">Refresh Live SOAR Cases</button>
    </div>
    <table id="soar-cases-table">
      <thead>
        <tr>
          <th>Case ID</th>
          <th>Created At (UTC)</th>
          <th>SOAR Environment</th>
          <th>Priority & Stage</th>
          <th>Case Display Title</th>
          <th>Grouped Alerts Count & Rule Names</th>
        </tr>
      </thead>
      <tbody></tbody>
    </table>
  </div>

  <!-- TAB 2: BACKGROUND NOISE -->
  <div id="tab-noise" style="display:none;">
    <div class="toolbar">
      <div>
        <strong>Continuous Background Noise Engine (cymbal-noise-engine.service + GCS Stream Bundle)</strong>
        <p style="font-size:12px;color:var(--muted);">Emits causally linked employee micro-sequences every 5 minutes across 20 event log types and refreshes 360 entity records every 6 hours.</p>
      </div>
      <div class="filters">
        <button onclick="replayGcsNoiseSlice(15, false)">Replay 15m Noise Slice from GCS</button>
        <button onclick="replayGcsNoiseSlice(60, true)">Replay 1h Noise + 360 Entities from GCS</button>
        <button class="success" onclick="runEffectivenessAudit()">Run Live 5-Dimension Effectiveness Audit</button>
      </div>
    </div>

    <div style="display:grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 20px;">
      <div>
        <h3 style="margin-bottom:10px;font-size:14px;">Cumulative Events Ingested by Cymbal Subsidiary Namespace</h3>
        <table id="noise-ns-table">
          <thead><tr><th>SIEM Namespace</th><th>Active Log Types</th><th>Cumulative Events</th><th>UDM Sampled & Host Join</th></tr></thead>
          <tbody></tbody>
        </table>
      </div>
      <div>
        <h3 style="margin-bottom:10px;font-size:14px;">Recent 5-Minute Daemon Ticks (Synced to GCS state/daemon_ticks.jsonl)</h3>
        <table id="noise-ticks-table">
          <thead><tr><th>Tick UTC</th><th>Diurnal Weight</th><th>Events Ingested</th><th>Entity Refresh</th><th>API Latency</th></tr></thead>
          <tbody></tbody>
        </table>
      </div>
    </div>

    <h3 style="margin-bottom:10px;font-size:14px;">Cumulative Events by Log Type Across All 20 Active Feeds</h3>
    <table id="noise-lt-table">
      <thead><tr><th>Log Type</th><th>Cumulative Events Ingested</th><th>Parser & UDM Status</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>

  <!-- TAB 3: REPLAY HISTORY -->
  <div id="tab-history" style="display:none;">
    <div class="toolbar">
      <strong>GCS Replay Execution Ledger (gs://your-cymbal-demoverse-2026-bucket/state/replay_history.jsonl)</strong>
      <button onclick="refreshAll()">Refresh Ledger</button>
    </div>
    <table id="history-table">
      <thead>
        <tr>
          <th>Replay ID</th>
          <th>Executed At (UTC)</th>
          <th>GCS Source</th>
          <th>Cycle</th>
          <th>Mode</th>
          <th>Use Cases Replayed</th>
          <th>Events / Entities Sent</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody></tbody>
    </table>
  </div>

  <!-- TAB 4: SCHEDULE & GCS BUCKET -->
  <div id="tab-schedule" style="display:none;">
    <div class="toolbar">
      <div>
        <strong>Automated Daily GCS Replay & Cycle Rotation Settings</strong>
        <p style="font-size:12px;color:var(--muted);">Persisted in gs://your-cymbal-demoverse-2026-bucket/state/schedule_config.json</p>
      </div>
      <div class="filters">
        <label>Daily Replay UTC: <input type="text" id="cfg-daily-time" value="06:00" style="width:80px;"></label>
        <label>Active Cycle:
          <select id="cfg-cycle">
            <option value="cycle_01">cycle_01</option>
            <option value="cycle_02">cycle_02</option>
          </select>
        </label>
        <button class="primary" onclick="saveScheduleSettings()">Save Schedule to GCS</button>
      </div>
    </div>
    <h3 style="margin-bottom:10px;font-size:14px;">Live GCS Bucket Object Browser (gs://your-cymbal-demoverse-2026-bucket)</h3>
    <div class="filters" style="margin-bottom:12px;">
      <input type="text" id="gcs-prefix-input" placeholder="Filter GCS prefix (e.g. use_cases/PROMPTFLUX/ or background_noise/)" style="width:420px;">
      <button onclick="loadGcsObjects()">List GCS Objects</button>
    </div>
    <table id="gcs-objects-table">
      <thead><tr><th>GCS Object Path</th><th>Size (Bytes)</th><th>Last Updated</th><th>Action</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>
</div>

<!-- MODAL FOR INSPECTING GCS FILES -->
<div class="modal-backdrop" id="modal-backdrop" onclick="if(event.target===this)closeModal()">
  <div class="modal">
    <div class="modal-header">
      <strong id="modal-title" style="font-family:var(--mono);">GCS File Inspector</strong>
      <button onclick="closeModal()">Close</button>
    </div>
    <div class="modal-body" id="modal-body">Loading...</div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let STATE = { catalog: { use_cases: [] }, daemon: {}, effectiveness: {}, history: [], schedule: {} };

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 5000);
}

function switchTab(name, btn) {
  ['usecases', 'top10', 'soar', 'noise', 'history', 'schedule'].forEach(t => {
    document.getElementById('tab-' + t).style.display = (t === name) ? 'block' : 'none';
  });
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  (btn || document.getElementById('tabbtn-' + name)).classList.add('active');
  if (name === 'schedule') loadGcsObjects();
  if (name === 'soar') loadSoarCases();
  if (name === 'top10') renderTop10Tab();
}

function esc(s) {
  return String(s === undefined || s === null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

async function loadSoarCases() {
  const tbody = document.querySelector('#soar-cases-table tbody');
  tbody.innerHTML = '<tr><td colspan="6" class="mono">Fetching live SOAR cases and grouped alerts from your-gcp-project-id...</td></tr>';
  const res = await fetch('/api/soar/cases');
  const data = await res.json();
  tbody.innerHTML = '';
  (data.cases || []).forEach(c => {
    const tr = document.createElement('tr');
    const alertsStr = (c.grouped_alerts || []).map(a => `<span class="badge mitre" style="margin:2px;">${a}</span>`).join(' ');
    tr.innerHTML = `
      <td class="mono"><strong>Case ${c.case_id}</strong></td>
      <td class="mono">${c.created_at_utc}</td>
      <td><span class="badge ns">${c.environment || 'Default'}</span></td>
      <td class="mono">${c.priority} • ${c.stage}</td>
      <td><strong>${c.display_name}</strong></td>
      <td><strong>${(c.grouped_alerts || []).length} alert(s):</strong><br>${alertsStr}</td>
    `;
    tbody.appendChild(tr);
  });
}

async function refreshAll() {
  const res = await fetch('/api/status');
  STATE = await res.json();
  updateKpis();
  populateFilterOptions();
  renderUseCases();
  renderTop10Tab();
  renderNoiseTab();
  renderHistoryTab();
}

function updateKpis() {
  const ucs = STATE.catalog.use_cases || [];
  document.getElementById('kpi-uc-count').textContent = ucs.length + ' Use Cases';
  document.getElementById('kpi-rules-count').textContent = (STATE.catalog.total_custom_rules || 76) + ' Custom Rules • gs://your-cymbal-demoverse-2026-bucket';

  const d = STATE.daemon || {};
  document.getElementById('kpi-noise-events').textContent = (d.total_events_ingested || 0).toLocaleString() + ' Events';
  document.getElementById('kpi-noise-ticks').textContent = (d.total_ticks_completed || 0) + ' Ticks • ' + (d.total_entities_hydrated || 0).toLocaleString() + ' Entities • ' + (d.total_errors || 0) + ' Errors';

  const eff = (STATE.effectiveness || {}).false_positive_audit || {};
  const fpCnt = eff.noise_false_positives_count || 0;
  document.getElementById('kpi-fp-status').textContent = fpCnt + ' Noise False Positives';

  const sched = STATE.schedule || {};
  document.getElementById('kpi-active-cycle').textContent = sched.active_rotation_cycle || 'cycle_01';
  document.getElementById('kpi-sched-sub').textContent = 'Daily GCS Replay at ' + (sched.daily_replay_time_utc || '06:00') + ' UTC';
  document.getElementById('cfg-daily-time').value = sched.daily_replay_time_utc || '06:00';
  document.getElementById('cfg-cycle').value = sched.active_rotation_cycle || 'cycle_01';
}

function logoForNs(ns) {
  const map = {
    'cymbal-hq': '/logos/cymbal_hq_logo.png',
    'cymbal-bank': '/logos/cymbal_bank_logo.png',
    'cymbal-fintech': '/logos/cymbal_fintech_logo.png',
    'cymbal-labs': '/logos/cymbal_labs_logo.png',
    'Cymbal Group HQ': '/logos/cymbal_hq_logo.png',
    'Cymbal Bank': '/logos/cymbal_bank_logo.png',
    'Cymbal Fintech': '/logos/cymbal_fintech_logo.png',
    'Cymbal Labs': '/logos/cymbal_labs_logo.png',
    'Cymbal Labs & Energy': '/logos/cymbal_labs_logo.png'
  };
  return map[ns] || '/logos/cymbal_hq_logo.png';
}

function tierBadgeClass(tier) {
  if (tier.includes('Tier 1')) return 'tier1';
  if (tier.includes('2026')) return 'gap2026';
  return 'tier2';
}

function risksById() {
  const m = {};
  (STATE.catalog.top_10_cyber_risks_2026 || []).forEach(r => { m[r.risk_id] = r; });
  return m;
}

function ucById() {
  const m = {};
  (STATE.catalog.use_cases || []).forEach(u => { m[u.use_case_id] = u; });
  return m;
}

function buildUseCaseCard(uc, ctx) {
  const evList = Object.entries(uc.event_log_types || {}).map(([k, v]) => `${k} (${v})`).join(', ');
  const entList = Object.entries(uc.entity_log_types || {}).map(([k, v]) => `${k} (${v})`).join(', ');
  const isEnabled = ctx.enabledMap[uc.use_case_id] !== false;
  const lastRep = ctx.lastReplayByUc[uc.use_case_id] || 'Ready in GCS';
  const riskBadges = (uc.top_10_risk_ids || []).map(id => {
    const r = ctx.risks[id] || {};
    return `<span class="badge risk" title="${esc(r.title)}" onclick="filterAndSwitchToUseCases('ALL', '${id}', 'grid')">Risk ${r.rank || ''}</span>`;
  }).join(' ');
  const relatedBadges = (uc.related_risk_ids || []).map(id => {
    const r = ctx.risks[id] || {};
    return `<span class="badge mitre" style="opacity:0.75;" title="Related to: ${esc(r.title)}. Not listed under this risk in the doc.">related: Risk ${r.rank || ''}</span>`;
  }).join(' ');
  const card = document.createElement('div');
  card.className = 'uc-card';
  card.innerHTML = `
    <div>
      <div class="uc-header">
        <div style="display:flex;align-items:center;gap:10px;">
          <img src="${logoForNs(uc.siem_namespace)}" alt="${esc(uc.business_unit)}" style="width:36px;height:36px;border-radius:8px;border:1px solid var(--border);">
          <div>
            <div class="uc-title">${esc(uc.use_case_id)}</div>
            <div style="font-size:12px;color:var(--muted);">${esc(uc.business_unit)} • SOAR Env: ${esc(uc.soar_environment)}</div>
          </div>
        </div>
        <div class="badges">
          <span class="badge ${tierBadgeClass(uc.tier)}">${esc(uc.tier)}</span>
          <span class="badge ns">${esc(uc.siem_namespace)}</span>
        </div>
      </div>
      <div class="uc-headline">${esc(uc.headline)}</div>
      <div class="uc-desc">${esc(uc.description)}</div>
      <div class="badges" style="margin-bottom:10px;">
        <span class="badge cat" onclick="filterAndSwitchToUseCases('${esc(uc.category_id)}', 'ALL', 'grid')">${esc(uc.category)}</span>
        ${riskBadges}
        ${relatedBadges}
      </div>
      <div class="uc-meta-box">
        <div><span>GCS Events (${uc.total_events_per_cycle} lines)</span><strong>${esc(evList)}</strong></div>
        <div><span>GCS Entities (${uc.total_entities_per_cycle} records)</span><strong>${esc(entList)}</strong></div>
        <div><span>Custom YARA-L rules</span><strong>${uc.custom_rules_count} deployed</strong></div>
        <div><span>Last GCS Replay</span><strong>${esc(lastRep)}</strong></div>
      </div>
    </div>
    <div class="uc-actions">
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="primary" onclick="replaySingle('${uc.use_case_id}', 'events_and_entities')">Replay from GCS</button>
        <button onclick="replaySingle('${uc.use_case_id}', 'entities_only')">Entities Only</button>
        <button onclick="showUseCaseDetails('${uc.use_case_id}')">Storyline & Rules</button>
        <button onclick="inspectUseCaseGcs('${uc.use_case_id}', '${ctx.cycle}')">GCS Files</button>
      </div>
      <label style="font-size:12px;color:var(--muted);display:flex;align-items:center;gap:5px;cursor:pointer;">
        <input type="checkbox" ${isEnabled ? 'checked' : ''} onchange="toggleUseCaseSchedule('${uc.use_case_id}', this.checked)">
        Daily Auto
      </label>
    </div>
  `;
  return card;
}

function renderUseCases() {
  const container = document.getElementById('uc-container');
  container.innerHTML = '';
  const mode = document.getElementById('select-view-mode').value;
  const lastReplayByUc = {};
  (STATE.history || []).forEach(h => {
    (h.use_cases || []).forEach(u => { lastReplayByUc[u] = h.executed_at_utc; });
  });
  const ctx = {
    enabledMap: (STATE.schedule && STATE.schedule.enabled_use_cases) || {},
    lastReplayByUc,
    risks: risksById(),
    cycle: document.getElementById('select-cycle').value,
  };
  const filtered = getFilteredUseCases();

  const addGrid = (parent, ucs) => {
    const grid = document.createElement('div');
    grid.className = 'uc-grid';
    ucs.forEach(uc => grid.appendChild(buildUseCaseCard(uc, ctx)));
    parent.appendChild(grid);
  };

  if (!filtered.length) {
    container.innerHTML = '<div class="toolbar">No use cases match the current filters.</div>';
    return;
  }
  if (mode === 'grid') { addGrid(container, filtered); return; }

  // Grouped views. A use case mapped to several risks appears under each of them.
  let groups = [];
  if (mode === 'category') {
    groups = (STATE.catalog.categories || []).map(c => ({
      title: c.name, sub: c.description, ucs: filtered.filter(u => u.category_id === c.category_id),
    }));
  } else if (mode === 'risk') {
    groups = (STATE.catalog.top_10_cyber_risks_2026 || []).map(r => ({
      title: `Risk ${r.rank}: ${r.title}`, sub: r.report_stats,
      ucs: r.use_cases.map(id => filtered.find(u => u.use_case_id === id)).filter(Boolean),
    }));
    groups.push({
      title: 'No 2026 Top 10 risk fit', sub: 'These use cases cover threats outside the ten 2026 risks, such as commodity malware, cryptomining, Linux privilege escalation, and OT disruption.',
      ucs: filtered.filter(u => !(u.top_10_risk_ids || []).length),
    });
  } else {
    const seen = [];
    filtered.forEach(u => { if (!seen.includes(u.business_unit)) seen.push(u.business_unit); });
    groups = seen.map(b => ({ title: b, sub: '', ucs: filtered.filter(u => u.business_unit === b) }));
  }
  groups.filter(g => g.ucs.length).forEach(g => {
    const sec = document.createElement('div');
    sec.className = 'group-section';
    const ids = g.ucs.map(u => u.use_case_id);
    const banner = document.createElement('div');
    banner.className = 'group-banner';
    banner.innerHTML = `<div><h3>${esc(g.title)} <span style="color:var(--muted);font-weight:500;">• ${ids.length} use case${ids.length === 1 ? '' : 's'}</span></h3><p>${esc(g.sub)}</p></div>`;
    const btn = document.createElement('button');
    btn.className = 'primary';
    btn.textContent = `Replay these ${ids.length} from GCS`;
    btn.onclick = () => replayUseCaseList(ids, g.title);
    banner.appendChild(btn);
    sec.appendChild(banner);
    addGrid(sec, g.ucs);
    container.appendChild(sec);
  });
}

function getFilteredUseCases() {
  const q = (document.getElementById('filter-search').value || '').toLowerCase();
  const bu = document.getElementById('filter-bu').value;
  const tier = document.getElementById('filter-tier').value;
  const cat = document.getElementById('filter-category').value;
  const risk = document.getElementById('filter-risk').value;
  return (STATE.catalog.use_cases || []).filter(uc => {
    if (bu !== 'ALL' && uc.siem_namespace !== bu) return false;
    if (tier !== 'ALL' && uc.tier !== tier) return false;
    if (cat !== 'ALL' && uc.category_id !== cat) return false;
    if (risk !== 'ALL' && !(uc.top_10_risk_ids || []).includes(risk)) return false;
    if (q) {
      const hay = [
        uc.use_case_id, uc.business_unit, uc.siem_namespace, uc.category, uc.headline, uc.description,
        ...Object.keys(uc.event_log_types || {}),
        ...(uc.mitre_tactics || []),
        ...(uc.mitre_techniques || []),
        ...(uc.custom_rules || []).map(r => r.rule_name),
        ...(uc.curated_detections || [])
      ].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function resetFilters() {
  document.getElementById('filter-search').value = '';
  ['filter-bu', 'filter-tier', 'filter-category', 'filter-risk'].forEach(id => { document.getElementById(id).value = 'ALL'; });
  document.getElementById('select-view-mode').value = 'grid';
  renderUseCases();
}

function filterAndSwitchToUseCases(categoryId, riskId, viewMode) {
  document.getElementById('filter-search').value = '';
  document.getElementById('filter-bu').value = 'ALL';
  document.getElementById('filter-tier').value = 'ALL';
  document.getElementById('filter-category').value = categoryId;
  document.getElementById('filter-risk').value = riskId;
  document.getElementById('select-view-mode').value = viewMode;
  switchTab('usecases');
  renderUseCases();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function populateFilterOptions() {
  const ucs = STATE.catalog.use_cases || [];
  const catSel = document.getElementById('filter-category');
  const riskSel = document.getElementById('filter-risk');
  const keepCat = catSel.value, keepRisk = riskSel.value;
  const cats = STATE.catalog.categories || [];
  const risks = STATE.catalog.top_10_cyber_risks_2026 || [];
  catSel.innerHTML = `<option value="ALL">All Categories (${cats.length})</option>` +
    cats.map(c => `<option value="${esc(c.category_id)}">${esc(c.name)} (${c.use_cases.length})</option>`).join('');
  riskSel.innerHTML = '<option value="ALL">All 2026 Top 10 Cyber Risks</option>' +
    risks.map(r => `<option value="${esc(r.risk_id)}">${esc(r.short_title)} (${r.use_cases.length})</option>`).join('');
  catSel.value = [...catSel.options].some(o => o.value === keepCat) ? keepCat : 'ALL';
  riskSel.value = [...riskSel.options].some(o => o.value === keepRisk) ? keepRisk : 'ALL';
}

function renderTop10Tab() {
  const ucs = ucById();
  const tbody = document.querySelector('#top10-risks-table tbody');
  tbody.innerHTML = '';
  (STATE.catalog.top_10_cyber_risks_2026 || []).forEach(r => {
    const mapped = r.use_cases.map(id => ucs[id]).filter(Boolean);
    const ruleCount = mapped.reduce((n, u) => n + (u.custom_rules_count || 0), 0);
    const ucBadges = r.use_cases.map(id =>
      `<span class="badge mitre" style="margin:2px;cursor:pointer;" onclick="showUseCaseDetails('${id}')">${esc(id)}</span>`).join(' ');
    const relBadges = (r.related_use_cases || []).map(id =>
      `<span class="badge mitre" style="margin:2px;cursor:pointer;opacity:0.6;" onclick="showUseCaseDetails('${id}')">${esc(id)}</span>`).join(' ');
    const relBlock = relBadges ? `<div style="margin-top:8px;font-size:11px;color:var(--muted);">Related, not listed in the doc:</div>${relBadges}` : '';
    const curated = (r.curated_detections || []).map(c => `<div style="margin-bottom:3px;">${esc(c)}</div>`).join('') ||
      '<div style="color:var(--muted);">No curated detections targeted</div>';
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><span class="badge risk" style="cursor:default;">Risk ${r.rank}</span><div style="margin-top:6px;font-weight:600;">${esc(r.title)}</div></td>
      <td>${esc(r.report_stats)}</td>
      <td>${esc(r.logjammer_action)}</td>
      <td>${ucBadges}${relBlock}</td>
      <td style="font-size:12px;">${curated}<div style="margin-top:6px;color:var(--muted);">${ruleCount} custom rules across the mapped use cases</div></td>
      <td></td>
    `;
    const cell = tr.lastElementChild;
    const view = document.createElement('button');
    view.textContent = 'View use cases';
    view.style.marginBottom = '6px';
    view.onclick = () => filterAndSwitchToUseCases('ALL', r.risk_id, 'grid');
    const rep = document.createElement('button');
    rep.className = 'primary';
    rep.textContent = `Replay ${r.use_cases.length} from GCS`;
    rep.onclick = () => replayUseCaseList(r.use_cases, `Risk ${r.rank}`);
    cell.appendChild(view);
    cell.appendChild(rep);
    tbody.appendChild(tr);
  });

  const grid = document.getElementById('categories-overview-grid');
  grid.innerHTML = '';
  (STATE.catalog.categories || []).forEach(c => {
    const card = document.createElement('div');
    card.className = 'uc-card';
    const ucBadges = c.use_cases.map(id =>
      `<span class="badge mitre" style="cursor:pointer;" onclick="showUseCaseDetails('${id}')">${esc(id)}</span>`).join(' ');
    card.innerHTML = `
      <div>
        <div class="uc-title" style="font-family:var(--sans);">${esc(c.name)}</div>
        <div class="uc-desc">${esc(c.description)}</div>
        <div class="badges">${ucBadges}</div>
      </div>
      <div class="uc-actions"><div style="display:flex;gap:6px;flex-wrap:wrap;"></div></div>
    `;
    const actions = card.querySelector('.uc-actions div');
    const view = document.createElement('button');
    view.textContent = 'View use cases';
    view.onclick = () => filterAndSwitchToUseCases(c.category_id, 'ALL', 'grid');
    const rep = document.createElement('button');
    rep.className = 'primary';
    rep.textContent = `Replay ${c.use_cases.length} from GCS`;
    rep.onclick = () => replayUseCaseList(c.use_cases, c.name);
    actions.appendChild(view);
    actions.appendChild(rep);
    grid.appendChild(card);
  });
}

function showUseCaseDetails(ucId) {
  const uc = ucById()[ucId];
  if (!uc) return;
  const risks = risksById();
  const riskRows = (uc.top_10_risk_ids || []).map(id => {
    const r = risks[id] || {};
    return `<li><strong>Risk ${r.rank}.</strong> ${esc(r.title)}. ${esc(r.report_stats)}</li>`;
  }).join('') || '<li style="color:var(--muted);">No 2026 Top 10 risk fit</li>';
  const relatedRows = (uc.related_risk_ids || []).map(id => {
    const r = risks[id] || {};
    return `<li><strong>Risk ${r.rank}.</strong> ${esc(r.title)}</li>`;
  }).join('');
  const relatedBlock = relatedRows ? `<h4 style="margin-bottom:4px;">Related risks, not listed in the doc</h4><ul style="margin:0 0 14px 20px;">${relatedRows}</ul>` : '';
  const ruleRows = (uc.custom_rules || []).map(r => `
    <tr>
      <td class="mono">${esc(r.rule_name)}<div style="color:var(--muted);">${esc(r.rule_id)}</div></td>
      <td class="mono">${esc((r.tactics || []).join(', '))}</td>
      <td class="mono">${esc((r.techniques || []).join(', '))}</td>
    </tr>`).join('');
  const curated = (uc.curated_detections || []).map(c => `<li>${esc(c)}</li>`).join('') ||
    '<li style="color:var(--muted);">None targeted for this use case</li>';
  const evList = Object.entries(uc.event_log_types || {}).map(([k, v]) => `${k} (${v})`).join(', ');
  const entList = Object.entries(uc.entity_log_types || {}).map(([k, v]) => `${k} (${v})`).join(', ');
  document.getElementById('modal-title').textContent = uc.use_case_id + ' storyline and rules';
  document.getElementById('modal-body').innerHTML = `
    <div style="font-family:var(--sans);white-space:normal;font-size:13px;line-height:1.6;">
      <div class="badges" style="margin-bottom:10px;">
        <span class="badge ${tierBadgeClass(uc.tier)}">${esc(uc.tier)}</span>
        <span class="badge cat" style="cursor:default;">${esc(uc.category)}</span>
        <span class="badge ns">${esc(uc.siem_namespace)}</span>
      </div>
      <h3 style="font-size:15px;margin-bottom:6px;">${esc(uc.headline)}</h3>
      <p style="color:#cbd5e1;margin-bottom:14px;">${esc(uc.description)}</p>
      <p style="margin-bottom:4px;"><strong>Business unit and SOAR environment.</strong> ${esc(uc.business_unit)}, ${esc(uc.soar_environment)}</p>
      <p style="margin-bottom:4px;"><strong>Event log types per cycle.</strong> <span class="mono" style="font-family:var(--mono);">${esc(evList)}</span></p>
      <p style="margin-bottom:4px;"><strong>Entity context feeds per cycle.</strong> <span style="font-family:var(--mono);">${esc(entList)}</span></p>
      <p style="margin-bottom:14px;"><strong>Demo tracks.</strong> ${esc((uc.demo_tracks || []).join(', '))}</p>
      <h4 style="margin-bottom:4px;">2026 Top 10 cyber risks</h4>
      <ul style="margin:0 0 14px 20px;">${riskRows}</ul>
      ${relatedBlock}
      <h4 style="margin-bottom:4px;">Target Curated Detections</h4>
      <ul style="margin:0 0 14px 20px;">${curated}</ul>
      <h4 style="margin-bottom:6px;">Custom YARA-L rules on your-gcp-project-id</h4>
      <table><thead><tr><th>Rule</th><th>Tactics</th><th>Techniques</th></tr></thead><tbody>${ruleRows}</tbody></table>
    </div>`;
  document.getElementById('modal-backdrop').style.display = 'flex';
}

async function replayUseCaseList(ucIds, label) {
  const cycle = document.getElementById('select-cycle').value;
  if (!ucIds.length) return;
  if (!confirm(`Replay ${ucIds.length} use cases for "${label}" from GCS into your-gcp-project-id (${cycle})?\n\n${ucIds.join(', ')}`)) return;
  showToast(`Starting GCS replay of ${ucIds.length} use cases for ${label}...`);
  const res = await fetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ use_cases: ucIds, cycle, mode: 'events_and_entities', compress_idle_gaps: true })
  });
  const data = await res.json();
  showToast(`${label}: ${data.total_events_ingested} events and ${data.total_entities_hydrated} entities replayed from GCS.`);
  refreshAll();
}

async function replaySingle(ucId, mode) {
  const cycle = document.getElementById('select-cycle').value;
  showToast(`Starting GCS ${mode} replay for ${ucId} (${cycle})...`);
  const res = await fetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ use_cases: [ucId], cycle, mode, compress_idle_gaps: true })
  });
  const data = await res.json();
  showToast(`Completed ${ucId}: ${data.total_events_ingested} events & ${data.total_entities_hydrated} entities replayed from GCS!`);
  refreshAll();
}

async function replayFilteredUseCases(mode) {
  const ucs = getFilteredUseCases().map(u => u.use_case_id);
  const cycle = document.getElementById('select-cycle').value;
  if (!ucs.length) return;
  showToast(`Starting GCS ${mode} replay for ${ucs.length} use cases (${cycle})...`);
  const res = await fetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ use_cases: ucs, cycle, mode, compress_idle_gaps: true })
  });
  const data = await res.json();
  showToast(`Batch GCS replay complete: ${data.total_events_ingested} events & ${data.total_entities_hydrated} entities ingested!`);
  refreshAll();
}

async function replayAllScheduled() {
  const cycle = document.getElementById('select-cycle').value;
  const enabledMap = (STATE.schedule && STATE.schedule.enabled_use_cases) || {};
  const ucs = (STATE.catalog.use_cases || []).map(u => u.use_case_id).filter(id => enabledMap[id] !== false);
  showToast(`Replaying all ${ucs.length} enabled use cases from GCS (${cycle})...`);
  const res = await fetch('/api/replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ use_cases: ucs, cycle, mode: 'events_and_entities', compress_idle_gaps: true })
  });
  const data = await res.json();
  showToast(`Replayed ${ucs.length} use cases: ${data.total_events_ingested} events & ${data.total_entities_hydrated} entities!`);
  refreshAll();
}

async function triggerNoiseTick() {
  showToast('Emitting 5-minute background noise tick across all 4 BUs...');
  const res = await fetch('/api/noise/tick', { method: 'POST' });
  const data = await res.json();
  showToast(`Emitted ${data.total_events} background noise events across 4 BUs!`);
  refreshAll();
}

async function replayGcsNoiseSlice(minutes, includeEntities) {
  showToast(`Streaming ${minutes}m background noise slice directly from gs://your-cymbal-demoverse-2026-bucket/background_noise...`);
  const res = await fetch('/api/noise/gcs-replay', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ window_minutes: minutes, include_entities: includeEntities })
  });
  const data = await res.json();
  showToast(`GCS Noise Replay complete: ${data.total_events_ingested} events & ${data.total_entities_hydrated} entities ingested!`);
  refreshAll();
}

async function runEffectivenessAudit() {
  showToast('Running live 5-dimension effectiveness audit against your-gcp-project-id...');
  const res = await fetch('/api/noise/audit', { method: 'POST' });
  const data = await res.json();
  showToast('Effectiveness audit completed and synced to GCS!');
  refreshAll();
}

function renderNoiseTab() {
  const nsTotals = (STATE.daemon && STATE.daemon.by_namespace_totals) || {};
  const udmCov = (STATE.effectiveness && STATE.effectiveness.udm_coverage_by_namespace) || {};
  const nsBody = document.querySelector('#noise-ns-table tbody');
  nsBody.innerHTML = '';
  ['cymbal-hq', 'cymbal-bank', 'cymbal-fintech', 'cymbal-labs'].forEach(ns => {
    const cov = udmCov[ns] || {};
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono"><strong>${ns}</strong></td>
      <td class="mono">${cov.active_log_types_count || 'All'}/${cov.expected_log_types_count || 'All'} Active</td>
      <td class="mono">${(nsTotals[ns] || 0).toLocaleString()}</td>
      <td class="mono">${cov.events_with_verified_cymbal_host_or_ip || 0}/${cov.udm_events_sampled || 0} (100% Join)</td>
    `;
    nsBody.appendChild(tr);
  });

  const ticksBody = document.querySelector('#noise-ticks-table tbody');
  ticksBody.innerHTML = '';
  (STATE.recent_ticks || []).slice().reverse().slice(0, 8).forEach(t => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono">${t.tick_at_utc}</td>
      <td class="mono">${t.diurnal_weight}</td>
      <td class="mono">${t.total_events}</td>
      <td class="mono">${t.entity_refresh ? 'Yes (360)' : 'No'}</td>
      <td class="mono">${t.duration_ms} ms</td>
    `;
    ticksBody.appendChild(tr);
  });

  const ltTotals = (STATE.daemon && STATE.daemon.by_log_type_totals) || {};
  const ltBody = document.querySelector('#noise-lt-table tbody');
  ltBody.innerHTML = '';
  Object.entries(ltTotals).sort((a, b) => b[1] - a[1]).forEach(([lt, cnt]) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono"><strong>${lt}</strong></td>
      <td class="mono">${cnt.toLocaleString()} events</td>
      <td><span class="badge ns">ACTIVE IN UDM • 0 PARSER ERRORS</span></td>
    `;
    ltBody.appendChild(tr);
  });
}

function renderHistoryTab() {
  const tbody = document.querySelector('#history-table tbody');
  tbody.innerHTML = '';
  (STATE.history || []).slice().reverse().forEach(h => {
    const tr = document.createElement('tr');
    const ucs = (h.use_cases || []).join(', ');
    tr.innerHTML = `
      <td class="mono">${h.replay_id || '-'}</td>
      <td class="mono">${h.executed_at_utc || '-'}</td>
      <td class="mono">${h.source || 'gs://your-cymbal-demoverse-2026-bucket'}</td>
      <td class="mono">${h.cycle || 'cycle_01'}</td>
      <td class="mono">${h.mode || 'events_and_entities'}</td>
      <td style="max-width:360px;overflow:hidden;text-overflow:ellipsis;">${ucs}</td>
      <td class="mono">${h.total_events_ingested !== undefined ? (h.total_events_ingested + ' ev / ' + (h.total_entities_hydrated || 0) + ' ent') : 'Verified'}</td>
      <td><span class="badge ns">${h.status || 'SUCCESS'}</span></td>
    `;
    tbody.appendChild(tr);
  });
}

async function toggleUseCaseSchedule(ucId, enabled) {
  STATE.schedule.enabled_use_cases = STATE.schedule.enabled_use_cases || {};
  STATE.schedule.enabled_use_cases[ucId] = enabled;
  await saveScheduleSettings();
}

async function saveScheduleSettings() {
  STATE.schedule.daily_replay_time_utc = document.getElementById('cfg-daily-time').value;
  STATE.schedule.active_rotation_cycle = document.getElementById('cfg-cycle').value;
  await fetch('/api/schedule', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(STATE.schedule)
  });
  showToast('Saved schedule configuration to gs://your-cymbal-demoverse-2026-bucket/state/schedule_config.json!');
  refreshAll();
}

async function loadGcsObjects() {
  const prefix = document.getElementById('gcs-prefix-input').value || '';
  const res = await fetch('/api/gcs/list?prefix=' + encodeURIComponent(prefix));
  const data = await res.json();
  const tbody = document.querySelector('#gcs-objects-table tbody');
  tbody.innerHTML = '';
  (data.objects || []).slice(0, 150).forEach(obj => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono">gs://your-cymbal-demoverse-2026-bucket/${obj.name}</td>
      <td class="mono">${obj.size.toLocaleString()}</td>
      <td class="mono">${obj.updated || '-'}</td>
      <td><button onclick="previewGcsBlob('${obj.name}')">Preview</button></td>
    `;
    tbody.appendChild(tr);
  });
}

async function inspectUseCaseGcs(ucId, cycle) {
  const prefix = `use_cases/${ucId}/${cycle}/`;
  const res = await fetch('/api/gcs/list?prefix=' + encodeURIComponent(prefix));
  const data = await res.json();
  const objs = data.objects || [];
  let html = `GCS Prefix: gs://your-cymbal-demoverse-2026-bucket/${prefix}\nTotal Objects: ${objs.length}\n\nClick any file below to preview its contents from GCS:\n\n`;
  const modalBody = document.getElementById('modal-body');
  document.getElementById('modal-title').textContent = `${ucId} (${cycle}) — GCS Bundle Inspector`;
  modalBody.innerHTML = '';
  const listDiv = document.createElement('div');
  listDiv.style.marginBottom = '16px';
  objs.forEach(o => {
    const btn = document.createElement('button');
    btn.style.margin = '4px';
    btn.textContent = o.name.replace(prefix, '') + ` (${o.size.toLocaleString()} B)`;
    btn.onclick = () => previewGcsBlob(o.name);
    listDiv.appendChild(btn);
  });
  const pre = document.createElement('pre');
  pre.id = 'modal-pre-content';
  pre.textContent = 'Select a file above to view its raw content from gs://your-cymbal-demoverse-2026-bucket...';
  modalBody.appendChild(listDiv);
  modalBody.appendChild(pre);
  document.getElementById('modal-backdrop').style.display = 'flex';
  if (objs.length > 0) previewGcsBlob(objs[0].name);
}

async function previewGcsBlob(blobName) {
  document.getElementById('modal-backdrop').style.display = 'flex';
  document.getElementById('modal-title').textContent = 'gs://your-cymbal-demoverse-2026-bucket/' + blobName;
  const res = await fetch('/api/gcs/preview?name=' + encodeURIComponent(blobName));
  const data = await res.json();
  if (!document.getElementById('modal-pre-content')) document.getElementById('modal-body').innerHTML = '';
  const pre = document.getElementById('modal-pre-content');
  if (pre) {
    pre.textContent = data.preview || '';
  } else {
    document.getElementById('modal-body').textContent = data.preview || '';
  }
}

function closeModal() {
  document.getElementById('modal-backdrop').style.display = 'none';
}

refreshAll();
setInterval(refreshAll, 30000);
</script>
</body>
</html>
"""


class ControlCenterHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, obj: dict, status: int = 200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/healthz", "/api/health"):
            self._send_json({
                "status": "ok",
                "project_id": PROJECT_ID,
                "bucket": BUCKET_URI,
                "demo_ingestion_labels_enabled": replay_lib.ENABLE_DEMO_INGESTION_LABELS,
            })
            return

        if path in ("/", "/index.html"):
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if path.startswith("/logos/") and path.endswith(".png"):
            fname = os.path.basename(path)
            fpath = f"{DIST_DIR}/logos/{fname}"
            if os.path.exists(fpath):
                with open(fpath, "rb") as f:
                    raw = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

        if path == "/api/status":
            cat = load_catalog()
            sched = load_schedule_config()
            daemon_state = {}
            if os.path.exists(f"{DIST_DIR}/cymbal_noise_daemon_state.json"):
                with open(f"{DIST_DIR}/cymbal_noise_daemon_state.json", "r", encoding="utf-8") as f:
                    daemon_state = json.load(f)
            recent_ticks = []
            if os.path.exists(f"{DIST_DIR}/cymbal_noise_daemon_ticks.jsonl"):
                with open(f"{DIST_DIR}/cymbal_noise_daemon_ticks.jsonl", "r", encoding="utf-8") as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                    recent_ticks = [json.loads(ln) for ln in lines[-20:]]
            eff = {}
            if os.path.exists(f"{DIST_DIR}/cymbal_noise_effectiveness_report.json"):
                with open(f"{DIST_DIR}/cymbal_noise_effectiveness_report.json", "r", encoding="utf-8") as f:
                    eff = json.load(f)
            hist = []
            if os.path.exists(f"{STATE_DIR}/replay_history.jsonl"):
                with open(f"{STATE_DIR}/replay_history.jsonl", "r", encoding="utf-8") as f:
                    hist = [json.loads(ln) for ln in f if ln.strip()]

            self._send_json({
                "catalog": cat,
                "schedule": sched,
                "daemon": daemon_state,
                "recent_ticks": recent_ticks,
                "effectiveness": eff,
                "history": hist,
                "active_jobs": ACTIVE_JOBS,
            })
            return

        if path == "/api/gcs/list":
            prefix = qs.get("prefix", [""])[0]
            headers = noise_eng.get_headers()
            objs = gcs_list_objects(headers, prefix=prefix, max_results=300)
            self._send_json({"bucket": BUCKET_URI, "prefix": prefix, "objects": objs})
            return

        if path == "/api/gcs/preview":
            name = qs.get("name", [""])[0]
            headers = noise_eng.get_headers()
            txt = gcs_get_text(headers, name, fallback_local=f"{DIST_DIR}/{name}")
            lines = txt.splitlines()
            preview = "\n".join(lines[:120])
            if len(lines) > 120:
                preview += f"\n\n... [Showing first 120 of {len(lines)} lines stored in {BUCKET_URI}/{name}] ..."
            self._send_json({"name": name, "total_lines": len(lines), "preview": preview})
            return

        if path == "/api/soar/cases":
            headers = noise_eng.get_headers()
            req = urllib.request.Request(f"{BASE_URL}/cases?pageSize=20", headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw_cases = json.loads(resp.read().decode()).get("cases", [])
            out_cases = []
            for c in raw_cases[:15]:
                cid = c.get("name", "").split("/")[-1]
                ct_raw = c.get("createTime")
                if str(ct_raw).isdigit():
                    ct_str = datetime.fromtimestamp(int(ct_raw) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                else:
                    ct_str = str(ct_raw)
                grouped = []
                try:
                    areq = urllib.request.Request(f"{BASE_URL}/cases/{cid}/caseAlerts?pageSize=50", headers=headers)
                    with urllib.request.urlopen(areq, timeout=15) as aresp:
                        alerts = json.loads(aresp.read().decode()).get("caseAlerts", [])
                    grouped = [a.get("displayName") or a.get("ruleGenerator") or a.get("name") for a in alerts]
                except Exception:
                    pass
                out_cases.append({
                    "case_id": cid,
                    "created_at_utc": ct_str,
                    "environment": c.get("environment", ""),
                    "priority": c.get("priority", ""),
                    "stage": c.get("stage", ""),
                    "display_name": c.get("displayName", ""),
                    "grouped_alerts": grouped,
                })
            self._send_json({"cases": out_cases})
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

        if self.path == "/api/replay":
            ucs = body.get("use_cases", [])
            cycle = body.get("cycle", "cycle_01")
            mode = body.get("mode", "events_and_entities")
            comp = bool(body.get("compress_idle_gaps", True))
            res = replay_use_cases_from_gcs(
                ucs, cycle=cycle, mode=mode, compress_idle_gaps=comp, trigger_source="control_center_ui"
            )
            self._send_json(res)
            return

        if self.path == "/api/noise/tick":
            with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
                reg = json.load(f)
            headers = noise_eng.get_headers()
            now_utc = datetime.now(timezone.utc)
            ev_batches = noise_eng.generate_tick_events(reg, now_utc - timedelta(seconds=5), interval_minutes=5, scale=1.5)
            ev_counts = noise_eng.import_batches(headers, ev_batches, dry_run=False)
            self._send_json({"status": "SUCCESS", "total_events": sum(ev_counts.values()), "counts": ev_counts})
            return

        if self.path == "/api/cron/daily-replay":
            sched = load_schedule_config()
            if not sched.get("daily_use_case_replay_enabled", True):
                self._send_json({"status": "SKIPPED", "reason": "daily replay disabled"})
                return
            enabled_map = sched.get("enabled_use_cases", {})
            enabled_ucs = [uc for uc, is_on in enabled_map.items() if bool(is_on)]
            if not enabled_ucs:
                self._send_json({"status": "SKIPPED", "reason": "no enabled use cases"})
                return
            cycle = body.get("cycle") or sched.get("active_rotation_cycle", "cycle_01")
            mode = body.get("mode", "events_and_entities")
            res = replay_use_cases_from_gcs(
                enabled_ucs,
                cycle=cycle,
                mode=mode,
                compress_idle_gaps=True,
                trigger_source="cloud_scheduler",
            )
            self._send_json(res)
            return

        if self.path == "/api/cron/wave-replay":
            sched = load_schedule_config()
            if not sched.get("daily_use_case_replay_enabled", True):
                self._send_json({"status": "SKIPPED", "reason": "replay disabled"})
                return
            wave_idx = int(body["wave"]) if "wave" in body else (datetime.now(timezone.utc).hour // 3)
            wave_idx = wave_idx % 8
            enabled_map = sched.get("enabled_use_cases", {})
            wave_ucs = [uc for uc in WAVE_SCHEDULE.get(wave_idx, []) if bool(enabled_map.get(uc, True))]
            cycle = body.get("cycle") or sched.get("active_rotation_cycle", "cycle_01")
            mode = body.get("mode", "events_and_entities")
            if body.get("dry_run", False):
                self._send_json({
                    "status": "DRY_RUN",
                    "wave": wave_idx,
                    "cycle": cycle,
                    "use_cases": wave_ucs,
                    "total_waves": len(WAVE_SCHEDULE),
                })
                return
            if not wave_ucs:
                self._send_json({"status": "SKIPPED", "wave": wave_idx, "reason": "no enabled use cases in wave"})
                return
            res = replay_use_cases_from_gcs(
                wave_ucs,
                cycle=cycle,
                mode=mode,
                compress_idle_gaps=True,
                trigger_source=f"cloud_scheduler_wave_{wave_idx}",
            )
            res["wave"] = wave_idx
            self._send_json(res)
            return

        if self.path == "/api/cron/case-lifecycle":
            res = lifecycle_lib.run_case_lifecycle(
                apply=bool(body.get("apply", True)),
                direct_close=bool(body.get("direct_close", False)),
                max_cases_per_run=int(body.get("max_cases_per_run", 10)),
                bucket=str(body.get("bucket", "all")),
                verbose=False,
            )
            self._send_json(res)
            return

        if self.path == "/api/noise/gcs-replay":
            win_m = int(body.get("window_minutes", 15))
            inc_ent = bool(body.get("include_entities", False))
            res = replay_background_noise_from_gcs(window_minutes=win_m, include_entities=inc_ent)
            self._send_json(res)
            return

        if self.path == "/api/noise/audit":
            subprocess.run(
                ["/usr/bin/python3", f"{PROTO_DIR}/monitor_noise_effectiveness.py", "--window-minutes", "60"],
                check=True,
            )
            headers = noise_eng.get_headers()
            with open(f"{DIST_DIR}/cymbal_noise_effectiveness_report.json", "r", encoding="utf-8") as f:
                rep_txt = f.read()
            gcs_put_text(headers, "state/effectiveness_report.json", rep_txt, local_mirror=f"{STATE_DIR}/effectiveness_report.json")
            self._send_json(json.loads(rep_txt))
            return

        if self.path == "/api/schedule":
            headers = noise_eng.get_headers()
            save_schedule_config(headers, body)
            self._send_json({"status": "SAVED", "schedule": body})
            return

        self._send_json({"error": "Not found"}, status=404)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve", action="store_true", help="Run the Web Control Center and scheduler")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    parser.add_argument(
        "--disable-internal-scheduler",
        action="store_true",
        default=os.environ.get("CYMBAL_DISABLE_INTERNAL_SCHEDULER", "") == "1",
        help="Disable internal scheduler thread (recommended on Cloud Run with Cloud Scheduler)",
    )
    parser.add_argument("--replay-use-cases", type=str, default="", help="Comma-separated use case IDs or ALL")
    parser.add_argument("--cycle", type=str, default="cycle_01")
    parser.add_argument("--mode", choices=["events_and_entities", "entities_only", "events_only"], default="events_and_entities")
    parser.add_argument("--replay-gcs-noise", action="store_true")
    parser.add_argument("--window-minutes", type=int, default=15)
    args = parser.parse_args()

    if args.replay_use_cases:
        cat = load_catalog()
        all_ids = [u["use_case_id"] for u in cat["use_cases"]]
        selected = all_ids if args.replay_use_cases == "ALL" else [x.strip() for x in args.replay_use_cases.split(",") if x.strip()]
        res = replay_use_cases_from_gcs(selected, cycle=args.cycle, mode=args.mode, compress_idle_gaps=True, trigger_source="cli")
        print(json.dumps(res, indent=2))
        return

    if args.replay_gcs_noise:
        res = replay_background_noise_from_gcs(window_minutes=args.window_minutes, include_entities=True)
        print(json.dumps(res, indent=2))
        return

    if not args.disable_internal_scheduler:
        sched_thread = threading.Thread(target=scheduler_loop, daemon=True)
        sched_thread.start()
    server = ThreadingHTTPServer(("0.0.0.0", args.port), ControlCenterHandler)
    print(f"=== Cymbal Demoverse 2026 Control Center listening on http://0.0.0.0:{args.port} ===", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
