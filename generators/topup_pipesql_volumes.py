#!/usr/bin/env python3
"""Top up OKTA password-spray / push-fatigue and CEP_GUS Chrome paste/upload volumes
for the Pipe SQL demo (okta_auth_anomalies.sql and ai_runtime_shadow_ai.sql).

Clones authentic existing templates from each cycle so 100% of fields remain
compatible with Chronicle Default PREBUILT parsers and existing rules.
"""

import copy
import hashlib
import json
import os
import shutil
import uuid
from datetime import datetime, timedelta, timezone

BASE_DIR = "."
DIST_DIR = os.path.join(BASE_DIR, "dist", "use_cases")
BAK_DIR = os.path.join(BASE_DIR, "backup_pipesql_topup")
REGISTRY_PATH = os.path.join(BASE_DIR, "cymbal_registry_v1_prototype.json")


def load_registry():
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def det_uuid(seed: str) -> str:
    return str(uuid.UUID(hashlib.md5(seed.encode("utf-8")).hexdigest()))


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def fmt_iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(dt.microsecond / 1000):03d}Z"


def topup_okta(reg: dict):
    hq_users = [
        (u.get("email"), u.get("display_name") or uid.replace(".", " ").title())
        for uid, u in sorted(reg.get("users", {}).items())
        if u.get("email", "").endswith("@cymbalgroup.com")
    ]
    for cycle in ("cycle_01", "cycle_02"):
        p = os.path.join(DIST_DIR, "OKTA", cycle, "EVENTS", "OKTA.log")
        bak = os.path.join(BAK_DIR, "OKTA", cycle, "OKTA.log")
        if not os.path.exists(bak):
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            shutil.copy2(p, bak)

        with open(bak, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]

        spray_tmpl = None
        push_send_tmpl = None
        push_deny_tmpl = None
        existing_spray_users = set()
        spray_times = []
        push_times = []

        for ev in events:
            et = ev.get("eventType")
            res = (ev.get("outcome") or {}).get("result")
            if et == "user.session.start" and res == "FAILURE":
                if spray_tmpl is None:
                    spray_tmpl = copy.deepcopy(ev)
                existing_spray_users.add((ev.get("actor") or {}).get("alternateId", ""))
                spray_times.append(parse_iso(ev["published"]))
            elif et == "system.push.send_factor_verify_push" and res == "SUCCESS":
                if push_send_tmpl is None:
                    push_send_tmpl = copy.deepcopy(ev)
                push_times.append(parse_iso(ev["published"]))
            elif et == "user.mfa.okta_verify.deny_push" and res == "FAILURE":
                if push_deny_tmpl is None:
                    push_deny_tmpl = copy.deepcopy(ev)
                push_times.append(parse_iso(ev["published"]))

        assert spray_tmpl and push_send_tmpl and push_deny_tmpl

        # 1. Add 18 more spray failures (total 24 across 16 distinct users)
        extra_users = [(e, dn) for e, dn in hq_users if e not in existing_spray_users][:10]
        # Build 18 targets: 10 new distinct users + 8 second attempts across them
        spray_targets = extra_users + extra_users[:8]
        t_spray_base = min(spray_times)
        for idx, (email, dname) in enumerate(spray_targets):
            ev = copy.deepcopy(spray_tmpl)
            dt = t_spray_base + timedelta(seconds=12 + idx * 14)
            ev["published"] = fmt_iso(dt)
            ev["uuid"] = det_uuid(f"okta-spray-{cycle}-{idx}-{email}")
            ev["actor"]["alternateId"] = email
            ev["actor"]["displayName"] = dname
            ev["actor"]["id"] = "00u" + hashlib.sha256(email.encode()).hexdigest()[:17]
            if ev.get("transaction"):
                ev["transaction"]["id"] = hashlib.sha256(f"tx-spray-{cycle}-{idx}".encode()).hexdigest()[:24]
            events.append(ev)

        # 2. Add 7 more push sends (total 12) and 4 more push denials (total 6)
        t_push_base = min(push_times)
        for idx in range(7):
            ev = copy.deepcopy(push_send_tmpl)
            dt = t_push_base + timedelta(seconds=5 + idx * 9)
            ev["published"] = fmt_iso(dt)
            ev["uuid"] = det_uuid(f"okta-push-send-{cycle}-{idx}")
            if ev.get("transaction"):
                ev["transaction"]["id"] = hashlib.sha256(f"tx-psend-{cycle}-{idx}".encode()).hexdigest()[:24]
            events.append(ev)
        for idx in range(4):
            ev = copy.deepcopy(push_deny_tmpl)
            dt = t_push_base + timedelta(seconds=9 + idx * 11)
            ev["published"] = fmt_iso(dt)
            ev["uuid"] = det_uuid(f"okta-push-deny-{cycle}-{idx}")
            if ev.get("transaction"):
                ev["transaction"]["id"] = hashlib.sha256(f"tx-pdeny-{cycle}-{idx}".encode()).hexdigest()[:24]
            events.append(ev)

        events.sort(key=lambda e: e.get("published", ""))
        with open(p, "w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev, separators=(",", ":")) + "\n")

        mp = os.path.join(DIST_DIR, "OKTA", cycle, "cycle_manifest.json")
        if os.path.exists(mp):
            m = json.load(open(mp))
            if "counts" in m and isinstance(m["counts"], dict):
                m["counts"]["OKTA"] = len(events)
            m["total_events"] = len(events)
            json.dump(m, open(mp, "w"), indent=2)

        print(f"OKTA {cycle}: {len(events)} total events (spray_failures=24, pushes_sent=12, pushes_denied=6)")


def topup_cep_gus(reg: dict):
    bank_ws = [
        (w.get("hostname"), w.get("fqdn"), w.get("ip"), w.get("assigned_user"))
        for w in reg.get("workstations", {}).values()
        if w.get("business_unit") == "cymbal-bank" and w.get("assigned_user")
    ]
    if not bank_ws:
        bank_ws = [
            ("CYM-BNK-WS-001", "cym-bnk-ws-001.ad.bank.cymbalgroup.com", "10.110.10.10", "amal.c"),
            ("CYM-BNK-WS-002", "cym-bnk-ws-002.ad.bank.cymbalgroup.com", "10.110.10.11", "ariel.d"),
            ("CYM-BNK-WS-003", "cym-bnk-ws-003.ad.bank.cymbalgroup.com", "10.110.10.12", "bola.e"),
            ("CYM-BNK-WS-004", "cym-bnk-ws-004.ad.bank.cymbalgroup.com", "10.110.10.13", "charlie.f"),
        ]
    genai_urls = [
        "https://chatgpt.com/c/673a91e4-treasury-summary",
        "https://claude.ai/chat/882b1c90-swift-draft",
        "https://poe.com/chat/3910a8c2-fx-hedging",
        "https://www.perplexity.ai/search/commercial-loan-covenant-review",
        "https://chatgpt.com/c/673a92f9-client-kyc-notes",
        "https://claude.ai/chat/882b1d44-board-deck-kpi",
    ]
    upload_files = [
        ("Q4_Treasury_Counterparty_Limits.xlsx", "https://chatgpt.com/c/673a94aa-upload"),
        ("Wealth_Client_Portfolio_Export.csv", "https://claude.ai/chat/882b1e10-upload"),
        ("Wire_Compliance_Exceptions_Draft.pdf", "https://poe.com/chat/3910a9d1-upload"),
        ("SWIFT_Correspondent_Routing_Table.xlsx", "https://chatgpt.com/c/673a95bc-upload"),
        ("Commercial_Credit_Committee_Memo.docx", "https://claude.ai/chat/882b1f22-upload"),
    ]

    for cycle in ("cycle_01", "cycle_02"):
        p = os.path.join(DIST_DIR, "CEP_GUS", cycle, "EVENTS", "CHROME_MANAGEMENT.log")
        bak = os.path.join(BAK_DIR, "CEP_GUS", cycle, "CHROME_MANAGEMENT.log")
        if not os.path.exists(bak):
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            shutil.copy2(p, bak)

        with open(bak, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]

        paste_tmpl = None
        upload_tmpl = None
        times = [ev["time"] for ev in events if "time" in ev]
        for ev in events:
            raw = json.dumps(ev)
            if "sensitiveDataEvent" in raw and "WEB_CONTENT_UPLOAD" in raw and paste_tmpl is None:
                paste_tmpl = copy.deepcopy(ev)
            elif "sensitiveDataEvent" in raw and "FILE_UPLOAD" in raw and upload_tmpl is None:
                upload_tmpl = copy.deepcopy(ev)

        assert paste_tmpl and upload_tmpl
        t_min = min(times)
        t_span = max(max(times) - t_min, 600.0)

        def set_nested_url_and_file(obj, url, fname=None):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k in ("url", "tab_url") and isinstance(v, str):
                        obj[k] = url
                    elif fname and k in ("file_name", "fileName") and isinstance(v, str):
                        obj[k] = fname
                    else:
                        set_nested_url_and_file(v, url, fname)
            elif isinstance(obj, list):
                for x in obj:
                    set_nested_url_and_file(x, url, fname)

        # Add 15 more WEB_CONTENT_UPLOAD clipboard pastes (total 18)
        for idx in range(15):
            ev = copy.deepcopy(paste_tmpl)
            host, fqdn, ip, uid = bank_ws[idx % len(bank_ws)]
            url = genai_urls[idx % len(genai_urls)]
            ev["time"] = round(t_min + 25.0 + (idx / 15.0) * (t_span - 50.0), 3)
            ev["device_name"] = host
            if fqdn:
                ev["device_fqdn"] = fqdn
            if ip:
                ev["local_ips"] = [ip]
            ev["device_user"] = f"CYMBANK\\{uid}"
            ev["profile_user"] = f"{uid}@bank.cymbalgroup.com"
            ev["profile_identifier"] = f"C:\\Users\\{uid}\\AppData\\Local\\Google\\Chrome\\User Data\\Default"
            set_nested_url_and_file(ev, url)
            events.append(ev)

        # Add 5 more FILE_UPLOAD events (total 8)
        for idx in range(5):
            ev = copy.deepcopy(upload_tmpl)
            host, fqdn, ip, uid = bank_ws[(idx + 1) % len(bank_ws)]
            fname, url = upload_files[idx % len(upload_files)]
            ev["time"] = round(t_min + 45.0 + (idx / 5.0) * (t_span - 90.0), 3)
            ev["device_name"] = host
            if fqdn:
                ev["device_fqdn"] = fqdn
            if ip:
                ev["local_ips"] = [ip]
            ev["device_user"] = f"CYMBANK\\{uid}"
            ev["profile_user"] = f"{uid}@bank.cymbalgroup.com"
            ev["profile_identifier"] = f"C:\\Users\\{uid}\\AppData\\Local\\Google\\Chrome\\User Data\\Default"
            set_nested_url_and_file(ev, url, fname)
            events.append(ev)

        events.sort(key=lambda e: e.get("time", 0))
        with open(p, "w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev, separators=(",", ":")) + "\n")

        mp = os.path.join(DIST_DIR, "CEP_GUS", cycle, "cycle_manifest.json")
        if os.path.exists(mp):
            m = json.load(open(mp))
            if "counts" in m and isinstance(m["counts"], dict):
                m["counts"]["CHROME_MANAGEMENT"] = len(events)
            m["total_events"] = len(events)
            json.dump(m, open(mp, "w"), indent=2)

        print(f"CEP_GUS {cycle}: {len(events)} total CHROME_MANAGEMENT events (WEB_CONTENT_UPLOAD=18, FILE_UPLOAD=8)")


def main():
    reg = load_registry()
    topup_okta(reg)
    topup_cep_gus(reg)


if __name__ == "__main__":
    main()
