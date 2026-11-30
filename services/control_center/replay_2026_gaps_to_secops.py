#!/usr/bin/env python3
"""Programmatic Rule Deployment & Backward-Anchored Telemetry Replay for 2026 Cyber Risk Use Cases.

Target Use Cases:
- OKTA (Cymbal Group HQ, cymbal-hq) - 4 YARA-L 2.0 rules (incl. Risk 2 Help Desk Vishing)
- RAT (Cymbal Group HQ, cymbal-hq) - 4 YARA-L 2.0 rules (incl. Risk 3 22-Second Automated Handoff)
- EDGE_APPLIANCE_FOOTHOLD_REENTRY (Cymbal Bank, cymbal-bank) - 3 YARA-L 2.0 rules (Risks 1 & 4)
- RANSOMWARE_RECOVERY_DENIAL (Cymbal Group HQ, cymbal-hq) - 3 YARA-L 2.0 rules (Risk 8)
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import glob
import json
import os
import re
import subprocess
import urllib.error
import urllib.request

PROJECT_ID = os.environ.get("CYMBAL_PROJECT_ID", "your-gcp-project-id")
CUSTOMER_ID = os.environ.get("CYMBAL_CUSTOMER_ID", "00000000-0000-0000-0000-000000000000")
REGION = os.environ.get("CYMBAL_REGION", "us")
FORWARDER_ID = os.environ.get("CYMBAL_FORWARDER_ID", "00000000-0000-0000-0000-000000000000")
ENABLE_DEMO_INGESTION_LABELS = os.environ.get("CYMBAL_ENABLE_DEMO_INGESTION_LABELS", "false").lower() in (
    "1",
    "true",
    "yes",
)

BASE_URL = f"https://{REGION}-chronicle.googleapis.com/v1alpha/projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}"
FORWARDER_RESOURCE = f"projects/{PROJECT_ID}/locations/{REGION}/instances/{CUSTOMER_ID}/forwarders/{FORWARDER_ID}"

DIST_DIR = os.environ.get(
    "CYMBAL_CATALOG_DIR",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "catalog")),
)
USE_CASES_DIR = os.path.join(DIST_DIR, "use_cases")

TARGET_USE_CASES = {
    "OKTA": "cymbal-hq",
    "RAT": "cymbal-hq",
    "EDGE_APPLIANCE_FOOTHOLD_REENTRY": "cymbal-bank",
    "RANSOMWARE_RECOVERY_DENIAL": "cymbal-hq",
    "OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE": "cymbal-fintech",
    "EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD": "cymbal-bank",
}

ISO_TS_RE = re.compile(r"(2026-\d{2}-\d{2})([T ])(\d{2}:\d{2}:\d{2})(\.\d+)?(Z)?")
EPOCH_JSON_RE = re.compile(
    r'("(?:time|EventTime|EventReceivedTime)"\s*:\s*)("?)(17\d{8}(?:\.\d+)?)("?)'
)
EPOCH_MS_JSON_RE = re.compile(
    r'("(?:created_at|@timestamp)"\s*:\s*)("?)(17\d{11})("?)'
)
EPOCH_USEC_JSON_RE = re.compile(
    r'("(?:timestamp_usec)"\s*:\s*)("?)(17\d{14})("?)'
)
AUDIT_MSG_RE = re.compile(r"msg=audit\((17\d{8}(?:\.\d+)?):(\d+)\)")
# Firewall formats (added for EDGE_DEVICE_ZERO_DAY_INTRUSION). FortiOS key=value and PAN-OS CSV carry no ISO timestamps.
FORTI_DATETIME_RE = re.compile(r"\bdate=(2026-\d{2}-\d{2}) time=(\d{2}:\d{2}:\d{2})")
FORTI_EPOCH_RE = re.compile(r"\b(eventtime|timestamp)=(17\d{8})\b")
PAN_SLASH_TS_RE = re.compile(r"(2026)/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2})")
# Slack audit logs (added for SAAS_DATA_THEFT_SALESFORCE_SLACK) carry one epoch-seconds field.
SLACK_EPOCH_RE = re.compile(r'("date_create"\s*:\s*)(17\d{8})\b')
# Workday sign-on audit CSV (added for INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT): "YYYY MM DD HH MM SS mmm +zzzz".
WORKDAY_SPACED_TS_RE = re.compile(r"(2026) (\d{2}) (\d{2}) (\d{2}) (\d{2}) (\d{2}) (\d{3}) ([+-]\d{4})")
SYSLOG_PREFIX_RE = re.compile(r"^(<\d+>)([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")


def get_headers() -> dict:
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
                "x-goog-user-project": PROJECT_ID,
            }
    except Exception:
        pass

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


def api_request(
    method: str, url: str, headers: dict, payload: dict | None = None, timeout: int = 60
) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} on {method} {url}: {err_body[:600]}") from e


# Formats added on 20 November 2026 after an audit found six log files whose lines were replayed with their original dates.
# Nozomi Guardian CEF (OT_LATERAL_MOVEMENT): start=<epoch milliseconds>.
CEF_EPOCH_MS_RE = re.compile(r"\b(start|end|rt)=(17\d{11})\b")
# CrowdStrike EDR and AWS WAF JSON: epoch seconds or milliseconds, quoted or not, with optional decimals.
GENERIC_EPOCH_JSON_RE = re.compile(r'("(?:timestamp|ContextTimeStamp|ProcessStartTime|ProcessEndTime)"\s*:\s*)("?)(17\d{8}(?:\d{3})?)(\.\d+)?("?)')
# Windows DHCP server CSV: ID,MM/DD/YY,HH:MM:SS,...
WINDOWS_DHCP_TS_RE = re.compile(r"^(\d+,)(\d{2})/(\d{2})/(26),(\d{2}:\d{2}:\d{2}),")
# Syslog with a host before the timestamp and no year (Infoblox DHCP): "<13> host Nov 10 14:08:33 ...". The year is taken as 2026.
SYSLOG_HOST_TS_RE = re.compile(r"^(<\d+>\s*\S+\s+)([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")


def _extra_timestamps(line: str) -> list[datetime]:
    out = []
    for m in CEF_EPOCH_MS_RE.finditer(line):
        out.append(datetime.fromtimestamp(int(m.group(2)) / 1000.0, tz=timezone.utc))
    for m in GENERIC_EPOCH_JSON_RE.finditer(line):
        v = int(m.group(3))
        out.append(datetime.fromtimestamp(v / 1000.0 if len(m.group(3)) == 13 else v, tz=timezone.utc))
    m = WINDOWS_DHCP_TS_RE.match(line)
    if m:
        out.append(datetime.fromisoformat(f"20{m.group(4)}-{m.group(2)}-{m.group(3)}T{m.group(5)}+00:00"))
    m = SYSLOG_HOST_TS_RE.match(line)
    if m:
        out.append(datetime.strptime(f"2026 {m.group(2)} {m.group(3)} {m.group(4)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc))
    return out


def _shift_extra_timestamps(line: str, delta: timedelta, shifted_dts: list) -> str:
    delta_sec = delta.total_seconds()

    def _cef(m: re.Match) -> str:
        new_ms = int(round(int(m.group(2)) + delta_sec * 1000.0))
        shifted_dts.append(datetime.fromtimestamp(new_ms / 1000.0, tz=timezone.utc))
        return f"{m.group(1)}={new_ms}"

    def _json(m: re.Match) -> str:
        is_ms = len(m.group(3)) == 13
        new_v = int(round(int(m.group(3)) + delta_sec * (1000.0 if is_ms else 1.0)))
        shifted_dts.append(datetime.fromtimestamp(new_v / 1000.0 if is_ms else new_v, tz=timezone.utc))
        return f"{m.group(1)}{m.group(2)}{new_v}{m.group(4) or ''}{m.group(5)}"

    def _dhcp(m: re.Match) -> str:
        dt = datetime.fromisoformat(f"20{m.group(4)}-{m.group(2)}-{m.group(3)}T{m.group(5)}+00:00") + delta
        shifted_dts.append(dt)
        return m.group(1) + dt.strftime("%m/%d/%y,%H:%M:%S,")

    def _syslog(m: re.Match) -> str:
        dt = datetime.strptime(f"2026 {m.group(2)} {m.group(3)} {m.group(4)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc) + delta
        shifted_dts.append(dt)
        return m.group(1) + dt.strftime("%b ") + f"{dt.day:2d} " + dt.strftime("%H:%M:%S")

    line = CEF_EPOCH_MS_RE.sub(_cef, line)
    line = GENERIC_EPOCH_JSON_RE.sub(_json, line)
    line = WINDOWS_DHCP_TS_RE.sub(_dhcp, line)
    return SYSLOG_HOST_TS_RE.sub(_syslog, line)


def parse_iso_match(m: re.Match) -> datetime:
    date_part, _, time_part, frac_part, _ = m.groups()
    frac = frac_part if frac_part else ""
    if len(frac) > 7:
        frac = frac[:7]
    return datetime.fromisoformat(f"{date_part}T{time_part}{frac}+00:00")


def format_iso_shifted(
    dt: datetime, sep: str, frac_part: str | None, z_part: str | None
) -> str:
    base = dt.strftime(f"%Y-%m-%d{sep}%H:%M:%S")
    if frac_part:
        decimals = len(frac_part) - 1
        micros = f"{dt.microsecond:06d}"
        if decimals <= 6:
            frac_str = "." + micros[:decimals]
        else:
            frac_str = "." + micros + ("0" * (decimals - 6))
    else:
        frac_str = ""
    z_str = "Z" if z_part else ""
    return f"{base}{frac_str}{z_str}"


def extract_event_timestamps_from_line(line: str) -> list[datetime]:
    results = []
    for m in ISO_TS_RE.finditer(line):
        results.append(parse_iso_match(m))
    for m in EPOCH_JSON_RE.finditer(line):
        sec = float(m.group(3))
        results.append(datetime.fromtimestamp(sec, tz=timezone.utc))
    for m in EPOCH_MS_JSON_RE.finditer(line):
        ms = int(m.group(3))
        results.append(datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc))
    for m in EPOCH_USEC_JSON_RE.finditer(line):
        usec = int(m.group(3))
        results.append(datetime.fromtimestamp(usec / 1000000.0, tz=timezone.utc))
    for m in AUDIT_MSG_RE.finditer(line):
        sec = float(m.group(1))
        results.append(datetime.fromtimestamp(sec, tz=timezone.utc))
    for m in WORKDAY_SPACED_TS_RE.finditer(line):
        y, mo, d, hh, mm, ss, ms, _ = m.groups()
        results.append(datetime.fromisoformat(f"{y}-{mo}-{d}T{hh}:{mm}:{ss}.{ms}+00:00"))
    for m in SLACK_EPOCH_RE.finditer(line):
        results.append(datetime.fromtimestamp(int(m.group(2)), tz=timezone.utc))
    for m in FORTI_DATETIME_RE.finditer(line):
        results.append(datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}+00:00"))
    for m in FORTI_EPOCH_RE.finditer(line):
        results.append(datetime.fromtimestamp(int(m.group(2)), tz=timezone.utc))
    for m in PAN_SLASH_TS_RE.finditer(line):
        results.append(datetime.fromisoformat(f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}+00:00"))
    results.extend(_extra_timestamps(line))
    return results


def line_shift_delta(line_dts: list[datetime], compressed_target_by_dt: dict, delta: timedelta, anchor_utc: datetime) -> timedelta:
    """Returns the shift to apply to every timestamp in one raw line.

    A line can carry timestamps that are not the event time, such as an instance launch time weeks earlier. The line is
    placed by its first timestamp that lies within an hour of its latest one. If the latest timestamp would still land
    after the anchor, the line is placed by its latest timestamp instead.
    """
    if not line_dts:
        return delta
    latest = max(line_dts)
    if compressed_target_by_dt:
        primary = next(d for d in line_dts if (latest - d).total_seconds() <= 3600)
        line_delta = compressed_target_by_dt[primary] - primary
    else:
        line_delta = delta
    if latest + line_delta > anchor_utc:
        # Place the line by its latest timestamp instead, which keeps capped lines in their original order.
        line_delta = (compressed_target_by_dt[latest] - latest) if compressed_target_by_dt else (anchor_utc - latest)
    return line_delta


def shift_line_timestamps(
    line: str, delta: timedelta
) -> tuple[str, datetime | None]:
    shifted_dts = []
    delta_sec = delta.total_seconds()

    def _repl_iso(m: re.Match) -> str:
        dt = parse_iso_match(m) + delta
        shifted_dts.append(dt)
        return format_iso_shifted(dt, m.group(2), m.group(4), m.group(5))

    line = ISO_TS_RE.sub(_repl_iso, line)

    def _repl_epoch_sec(m: re.Match) -> str:
        prefix, quote1, val_str, quote2 = m.groups()
        orig_sec = float(val_str)
        new_sec = orig_sec + delta_sec
        dt = datetime.fromtimestamp(new_sec, tz=timezone.utc)
        shifted_dts.append(dt)
        if "." in val_str:
            decimals = len(val_str.split(".")[1])
            formatted = f"{new_sec:.{decimals}f}"
        else:
            formatted = str(int(round(new_sec)))
        return f"{prefix}{quote1}{formatted}{quote2}"

    line = EPOCH_JSON_RE.sub(_repl_epoch_sec, line)

    def _repl_epoch_ms(m: re.Match) -> str:
        prefix, quote1, val_str, quote2 = m.groups()
        orig_ms = int(val_str)
        new_ms = int(round(orig_ms + delta_sec * 1000.0))
        dt = datetime.fromtimestamp(new_ms / 1000.0, tz=timezone.utc)
        shifted_dts.append(dt)
        return f"{prefix}{quote1}{new_ms}{quote2}"

    line = EPOCH_MS_JSON_RE.sub(_repl_epoch_ms, line)

    def _repl_epoch_usec(m: re.Match) -> str:
        prefix, quote1, val_str, quote2 = m.groups()
        orig_usec = int(val_str)
        new_usec = int(round(orig_usec + delta_sec * 1000000.0))
        dt = datetime.fromtimestamp(new_usec / 1000000.0, tz=timezone.utc)
        shifted_dts.append(dt)
        return f"{prefix}{quote1}{new_usec}{quote2}"

    line = EPOCH_USEC_JSON_RE.sub(_repl_epoch_usec, line)

    def _repl_audit(m: re.Match) -> str:
        val_str, seq_str = m.groups()
        orig_sec = float(val_str)
        new_sec = orig_sec + delta_sec
        dt = datetime.fromtimestamp(new_sec, tz=timezone.utc)
        shifted_dts.append(dt)
        decimals = len(val_str.split(".")[1]) if "." in val_str else 3
        return f"msg=audit({new_sec:.{decimals}f}:{seq_str})"

    line = AUDIT_MSG_RE.sub(_repl_audit, line)

    def _repl_workday_spaced(m: re.Match) -> str:
        y, mo, d, hh, mm, ss, ms, off = m.groups()
        dt = datetime.fromisoformat(f"{y}-{mo}-{d}T{hh}:{mm}:{ss}.{ms}+00:00") + delta
        shifted_dts.append(dt)
        return dt.strftime("%Y %m %d %H %M %S ") + f"{dt.microsecond // 1000:03d} {off}"

    line = WORKDAY_SPACED_TS_RE.sub(_repl_workday_spaced, line)

    def _repl_slack_epoch(m: re.Match) -> str:
        new_sec = int(round(int(m.group(2)) + delta_sec))
        shifted_dts.append(datetime.fromtimestamp(new_sec, tz=timezone.utc))
        return f"{m.group(1)}{new_sec}"

    line = SLACK_EPOCH_RE.sub(_repl_slack_epoch, line)

    def _repl_forti_dt(m: re.Match) -> str:
        dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}+00:00") + delta
        shifted_dts.append(dt)
        return dt.strftime("date=%Y-%m-%d time=%H:%M:%S")

    line = FORTI_DATETIME_RE.sub(_repl_forti_dt, line)

    def _repl_forti_epoch(m: re.Match) -> str:
        new_sec = int(round(int(m.group(2)) + delta_sec))
        shifted_dts.append(datetime.fromtimestamp(new_sec, tz=timezone.utc))
        return f"{m.group(1)}={new_sec}"

    line = FORTI_EPOCH_RE.sub(_repl_forti_epoch, line)

    def _repl_pan_slash(m: re.Match) -> str:
        dt = datetime.fromisoformat(f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}+00:00") + delta
        shifted_dts.append(dt)
        return dt.strftime("%Y/%m/%d %H:%M:%S")

    line = PAN_SLASH_TS_RE.sub(_repl_pan_slash, line)
    line = _shift_extra_timestamps(line, delta, shifted_dts)

    if shifted_dts and SYSLOG_PREFIX_RE.match(line):
        primary_dt = shifted_dts[0]
        syslog_ts = (
            primary_dt.strftime("%b ")
            + f"{primary_dt.day:2d} "
            + primary_dt.strftime("%H:%M:%S")
        )
        line = SYSLOG_PREFIX_RE.sub(rf"\g<1>{syslog_ts}", line)

    primary = shifted_dts[0] if shifted_dts else None
    return line, primary


def deploy_and_enable_rules(headers: dict, dry_run: bool = False) -> dict[str, str]:
    """Deploys and enables (enabled=True, alerting=True) all 14 YARA-L 2.0 rules."""
    existing_by_name = {}
    if not dry_run:
        resp = api_request("GET", f"{BASE_URL}/rules?pageSize=1000&view=FULL", headers)
        for r in resp.get("rules", []):
            dname = r.get("displayName") or r.get("ruleName")
            if dname:
                rid = r["name"].split("/")[-1]
                existing_by_name[dname] = {"rule_id": rid, "text": r.get("text", "")}

    deployed = {}
    for uc in TARGET_USE_CASES:
        rules_dir = os.path.join(USE_CASES_DIR, uc, "cycle_01", "rules")
        for rpath in sorted(glob.glob(os.path.join(rules_dir, "*.yaral"))):
            rname = os.path.splitext(os.path.basename(rpath))[0]
            with open(rpath, "r", encoding="utf-8") as f:
                rtext = f.read()

            if dry_run:
                deployed[rname] = "ru_dry_run"
                print(f"  [DRY-RUN RULE] {uc}/{rname}")
                continue

            if rname in existing_by_name:
                rid = existing_by_name[rname]["rule_id"]
                if existing_by_name[rname]["text"].strip() != rtext.strip():
                    api_request(
                        "PATCH",
                        f"{BASE_URL}/rules/{rid}?updateMask=text",
                        headers,
                        {"text": rtext},
                    )
                    status_str = "UPDATED_VERSION"
                else:
                    status_str = "EXISTS"
            else:
                created = api_request(
                    "POST", f"{BASE_URL}/rules", headers, {"text": rtext}
                )
                rid = created["name"].split("/")[-1]
                status_str = "CREATED"

            # Enable live rule evaluation + alerting
            api_request(
                "PATCH",
                f"{BASE_URL}/rules/{rid}/deployment?updateMask=enabled,alerting",
                headers,
                {"enabled": True, "alerting": True},
            )
            deployed[rname] = rid
            print(f"  [RULE] {uc}/{rname} -> {rid} ({status_str}, enabled=True, alerting=True)")

    return deployed


def import_logs_batch(
    headers: dict,
    log_type: str,
    entries: list[dict],
    use_case: str,
    dry_run: bool = False,
) -> int:
    if not entries:
        return 0
    if dry_run:
        return len(entries)

    url = f"{BASE_URL}/logTypes/{log_type}/logs:import"
    total_sent = 0
    chunk_size = 200
    for i in range(0, len(entries), chunk_size):
        chunk = entries[i : i + chunk_size]
        logs_payload = []
        for item in chunk:
            entry = {
                "data": base64.b64encode(item["raw"].encode("utf-8")).decode("ascii"),
                "log_entry_time": item["log_entry_time"],
                "environment_namespace": item["namespace"],
            }
            if ENABLE_DEMO_INGESTION_LABELS:
                entry["labels"] = {
                    "replayedFrom": {"value": "Demoverse2026"},
                    "sourceUsecase": {"value": use_case},
                    "sourceFolder": {"value": "CymbalGroup"},
                }
            logs_payload.append(entry)
        payload = {
            "inline_source": {
                "forwarder": FORWARDER_RESOURCE,
                "logs": logs_payload,
            }
        }
        api_request("POST", url, headers, payload, timeout=60)
        total_sent += len(chunk)
    return total_sent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-rules", action="store_true")
    parser.add_argument("--compress-idle-gaps", action="store_true")
    parser.add_argument("--use-cases", type=str, default="")
    args = parser.parse_args()

    headers = {} if args.dry_run else get_headers()

    selected_ucs = (
        {k: v for k, v in TARGET_USE_CASES.items() if k in [x.strip() for x in args.use_cases.split(",") if x.strip()]}
        if args.use_cases
        else TARGET_USE_CASES
    )

    out_rules = os.path.join(DIST_DIR, "deployed_2026_gap_rules.json")
    if args.skip_rules and os.path.exists(out_rules):
        with open(out_rules, "r", encoding="utf-8") as f:
            deployed_rules = json.load(f)
        print(f"=== Step 1: Loaded {len(deployed_rules)} Already-Enabled Rules from {out_rules} ===")
    else:
        print("=== Step 1: Deploying & Enabling All 20 YARA-L 2.0 Rules ===")
        deployed_rules = deploy_and_enable_rules(headers, dry_run=args.dry_run)
        if not args.dry_run:
            with open(out_rules, "w", encoding="utf-8") as f:
                json.dump(deployed_rules, f, indent=2)
            print(f"[+] Saved deployed rules map to {out_rules}")

    now_utc = datetime.now(timezone.utc)
    anchor_utc = now_utc - timedelta(seconds=15)
    print(f"\n[*] Current UTC time: {now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print(f"[*] Backward anchor time (T_anchor = now - 15s): {anchor_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    summary = {
        "executed_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "anchor_utc": anchor_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": args.dry_run,
        "deployed_rules": deployed_rules,
        "use_cases": {},
    }

    print("\n=== Step 2: Hydrating Entity Context & Replaying Event Telemetry ===")
    for uc, ns in selected_ucs.items():
        uc_dir = os.path.join(USE_CASES_DIR, uc, "cycle_01")
        entity_files = sorted(glob.glob(os.path.join(uc_dir, "ENTITIES", "*.log")))
        event_files = sorted(glob.glob(os.path.join(uc_dir, "EVENTS", "*.log")))

        all_event_dts = []
        for fpath in event_files:
            with open(fpath, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        all_event_dts.extend(extract_event_timestamps_from_line(line))

        if not all_event_dts:
            raise RuntimeError(f"No event timestamps found in {uc}")

        t_min_orig = min(all_event_dts)
        t_max_orig = max(all_event_dts)
        delta = anchor_utc - t_max_orig

        # Optional piecewise idle-gap compression for long-span use cases (OKTA, RAT)
        # Preserves the first 60s of RAT (the 22s handoff) and the last 60s of OKTA (the 25s Help Desk vishing chain)
        # at 1.0x real-time while compressing multi-minute gaps so the entire scenario fits in < 5 minutes.
        compressed_target_by_dt = {}
        if args.compress_idle_gaps and (t_max_orig - t_min_orig).total_seconds() > 300:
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
            t_max_shifted = anchor_utc
        else:
            t_min_shifted = t_min_orig + delta
            t_max_shifted = t_max_orig + delta

        print(f"\n--- {uc} (namespace={ns}) ---")
        print(
            f"  Original window : {t_min_orig.strftime('%Y-%m-%dT%H:%M:%SZ')} -> {t_max_orig.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
        print(
            f"  Shifted window  : {t_min_shifted.strftime('%Y-%m-%dT%H:%M:%SZ')} -> {t_max_shifted.strftime('%Y-%m-%dT%H:%M:%SZ')} (span={(t_max_shifted - t_min_shifted).total_seconds():.1f}s)"
        )

        entity_entry_dt = min(
            t_min_shifted - timedelta(seconds=60), anchor_utc - timedelta(seconds=120)
        )
        entity_entry_str = entity_entry_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        entity_counts = {}

        for fpath in entity_files:
            lt = os.path.splitext(os.path.basename(fpath))[0]
            batch = []
            with open(fpath, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    shifted_line, _ = shift_line_timestamps(line, delta)
                    batch.append(
                        {
                            "raw": shifted_line,
                            "log_entry_time": entity_entry_str,
                            "namespace": ns,
                        }
                    )
            if batch:
                sent = import_logs_batch(
                    headers, lt, batch, uc, dry_run=args.dry_run
                )
                entity_counts[f"{ns}:{lt}"] = sent
                print(
                    f"  [ENTITY] {ns} / {lt}: {sent} records hydrated (log_entry_time={entity_entry_str})"
                )

        event_counts = {}
        max_obs = None
        min_obs = None

        for fpath in event_files:
            lt = os.path.splitext(os.path.basename(fpath))[0]
            batch = []
            with open(fpath, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    line_dts = extract_event_timestamps_from_line(line)
                    line_delta = line_shift_delta(line_dts, compressed_target_by_dt, delta, anchor_utc)
                    shifted_line, ev_dt = shift_line_timestamps(line, line_delta)
                    if ev_dt is None:
                        ev_dt = anchor_utc
                    if ev_dt > now_utc:
                        raise AssertionError(
                            f"Future timestamp in {uc}/{lt}: {ev_dt} > {now_utc}"
                        )
                    if max_obs is None or ev_dt > max_obs:
                        max_obs = ev_dt
                    if min_obs is None or ev_dt < min_obs:
                        min_obs = ev_dt

                    entry_dt = min(
                        ev_dt + timedelta(seconds=1), now_utc - timedelta(seconds=2)
                    )
                    entry_str = entry_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                    batch.append(
                        {
                            "raw": shifted_line,
                            "log_entry_time": entry_str,
                            "namespace": ns,
                        }
                    )
            if batch:
                sent = import_logs_batch(
                    headers, lt, batch, uc, dry_run=args.dry_run
                )
                event_counts[f"{ns}:{lt}"] = sent
                print(f"  [EVENT]  {ns} / {lt}: {sent} events ingested")

        summary["use_cases"][uc] = {
            "namespace": ns,
            "orig_min_utc": t_min_orig.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "orig_max_utc": t_max_orig.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "shifted_min_utc": (
                min_obs.strftime("%Y-%m-%dT%H:%M:%SZ") if min_obs else None
            ),
            "shifted_max_utc": (
                max_obs.strftime("%Y-%m-%dT%H:%M:%SZ") if max_obs else None
            ),
            "entity_counts": entity_counts,
            "event_counts": event_counts,
        }

    out_manifest = os.path.join(DIST_DIR, "live_2026_gaps_replay_manifest.json")
    with open(out_manifest, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\n[+] Saved execution manifest to {out_manifest}")


if __name__ == "__main__":
    main()
