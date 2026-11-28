#!/usr/bin/env python3
"""Deterministic compiler for EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD (cycle_01 and cycle_02).

Expands telemetry from 11 bare events to ~426 realistic events per cycle across GMAIL_LOGS,
WORKSPACE_ACTIVITY, and GCP_CLOUDAUDIT with benign Cymbal Bank Treasury look-alikes,
dedicated routable attacker IPs (185.196.220.44 / 185.196.220.78), and RFC 5737 office IPs
for benign traffic. Preserves all 3 custom rule predicates, Curated Detection predicates,
and existing ENTITIES/ and rules/ files.
"""
import datetime
import hashlib
import json
import os
import random
import shutil

PROTO = "."
DIST_UC = f"{PROTO}/dist/use_cases/EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD"
BAK_DIR = f"{PROTO}/backup_bec_pre_rebuild"
REG_PATH = f"{PROTO}/cymbal_registry_v1_prototype.json"

CYCLES = {
    "cycle_01": {
        "salt": "DB1117",
        "victim": "bola.e@bank.cymbalgroup.com",
        "coworker": "amal.c@bank.cymbalgroup.com",
        "victim_profile_id": "132906366291860177828",
        "attacker_ip": "185.196.220.44",
        "base_dt": datetime.datetime(2026, 11, 8, 15, 50, 0, tzinfo=datetime.timezone.utc),
        "seed": 20261101,
    },
    "cycle_02": {
        "salt": "C21124",
        "victim": "charlie.f@bank.cymbalgroup.com",
        "coworker": "dana.h@bank.cymbalgroup.com",
        "victim_profile_id": "132906366291860177944",
        "attacker_ip": "185.196.220.78",
        "base_dt": datetime.datetime(2026, 11, 24, 15, 50, 0, tzinfo=datetime.timezone.utc),
        "seed": 20261102,
    },
}

BENIGN_SUBJECTS = [
    "Q4 Treasury Liquidity Reconciliation Summary",
    "Daily Nostro Account Balance Check - London & Zurich",
    "Compliance Review: Private Wealth Client Onboarding Pack",
    "Routine Vendor Invoice #INV-88412 - Market Data Feed",
    "Weekly Wealth Advisory Committee Notes",
    "FX Hedging Position Update - EUR/USD Desk",
    "Audit Request: Q3 Custodial Fee Schedule",
    "Treasury Operations Shift Handover Notes",
    "Client Portfolio Rebalancing Confirmation",
    "Internal Memo: Holiday Clearing Calendar Reminder",
    "Correspondent Banking SLA Monthly Metrics",
    "Monthly Credit Risk Exposure Dashboard Link",
]

SANCTIONED_APPS = [
    ("Google Calendar Sync", "901122334455-cal.apps.googleusercontent.com", ["https://www.googleapis.com/auth/calendar.readonly"]),
    ("Workday Enterprise SSO", "901122334455-wday.apps.googleusercontent.com", ["openid", "email", "profile"]),
    ("Slack for Cymbal Bank", "901122334455-slk.apps.googleusercontent.com", ["https://www.googleapis.com/auth/userinfo.email"]),
    ("DocuSign Wealth Agreements", "901122334455-docusign.apps.googleusercontent.com", ["https://www.googleapis.com/auth/drive.file"]),
]

BENIGN_BQ_QUERIES = [
    ("wealth_reporting", "daily_nav_summary", "SELECT fund_id, nav_usd, as_of_date FROM `cymbal-bank-prod.wealth_reporting.daily_nav_summary` WHERE as_of_date = CURRENT_DATE() LIMIT 100"),
    ("risk_analytics", "portfolio_exposure", "SELECT desk_id, SUM(notional_usd) AS gross_exposure FROM `cymbal-bank-prod.risk_analytics.portfolio_exposure` GROUP BY desk_id"),
    ("treasury_core", "fx_spot_rates", "SELECT ccy_pair, mid_rate, updated_at FROM `cymbal-bank-prod.treasury_core.fx_spot_rates` ORDER BY updated_at DESC LIMIT 50"),
    ("wealth_reporting", "client_fee_schedule", "SELECT tier, bps_rate FROM `cymbal-bank-prod.wealth_reporting.client_fee_schedule` WHERE active = TRUE"),
]


def iso_z(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def iso_ns(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.519283746Z")


def usec_str(dt):
    return str(int(dt.timestamp() * 1_000_000))


def sha256_of(s):
    return hashlib.sha256(s.encode()).hexdigest()


def load_bank_users():
    reg = json.load(open(REG_PATH))
    return sorted(
        [u for u in reg["users"].values() if "bank.cymbalgroup.com" in (u.get("email") or "")],
        key=lambda u: u["email"],
    )


def make_gmail_event(dt, msg_id, subject, src_addr, src_name, dst_addrs, client_ip, is_internal, dkim_spf, link_domains=None, att_seed=None):
    ev = {
        "event_info": {"timestamp_usec": usec_str(dt), "elapsed_time_usec": str(35000 + (hash(msg_id) % 25000)), "success": True},
        "message_info": {
            "action_type": "2",
            "rfc2822_message_id": msg_id,
            "subject": subject,
            "payload_size": str(2400 + (hash(subject + msg_id) % 6000)),
            "source": {
                "address": src_addr,
                "service": "gmail-ui" if is_internal else "smtp-inbound",
                "from_header_address": src_addr,
                "from_header_displayname": src_name,
            },
            "destination": [{"address": d, "service": "gmail-ui", "selector": "gmail"} for d in dst_addrs],
            "flattened_destinations": ",".join(f"gmail-ui:gmail:{d}" for d in dst_addrs),
            "connection_info": {
                "client_ip": client_ip,
                "failed_smtp_out_connect_ip": [],
                "smtp_tls_state": "1",
                "smtp_reply_code": "250",
                "smtp_user_agent_ip": client_ip,
                "is_intra_domain": is_internal,
                "authenticated_domain": ["bank.cymbalgroup.com"] if dkim_spf else [],
                "is_internal": is_internal,
                "dkim_pass": dkim_spf,
                "spf_pass": dkim_spf,
            },
            "is_policy_check_for_sender": False,
            "num_message_attachments": "1" if att_seed else "0",
            "message_set": [{"type": "1"}, {"type": "11"}],
            "triggered_rule_info": [],
            "smime_content_type": "0",
            "link_domain": link_domains or [],
        },
    }
    if att_seed:
        ev["message_info"]["attachment"] = [
            {"file_extension_type": "pdf", "sha256": sha256_of(att_seed), "malware_family": "ATTACHMENT_UNSCANNED"}
        ]
    return ev


def make_ws_event(dt, uq, app_name, email, profile_id, ip, ev_type, ev_name, params):
    return {
        "kind": "admin#reports#activity",
        "id": {"time": iso_z(dt), "uniqueQualifier": str(uq), "applicationName": app_name, "customerId": "C08cymbalbnk"},
        "actor": {"callerType": "USER", "email": email, "profileId": str(profile_id)},
        "ipAddress": ip,
        "events": [{"type": ev_type, "name": ev_name, "parameters": params}],
    }


def make_gcp_event(dt, insert_id, log_suffix, op_id, producer, email, perm, resource, method, req_obj, caller_ip, ua, service, res_type="audited_resource"):
    return {
        "insertId": insert_id,
        "logName": f"projects/cymbal-bank-prod/logs/cloudaudit.googleapis.com%2F{log_suffix}",
        "operation": {"first": True, "id": op_id, "last": True, "producer": producer},
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "authenticationInfo": {"principalEmail": email},
            "authorizationInfo": [{"granted": True, "permission": perm, "resource": resource}],
            "methodName": method,
            "request": req_obj,
            "requestMetadata": {"callerIp": caller_ip, "callerSuppliedUserAgent": ua},
            "resourceName": resource,
            "serviceName": service,
            "status": {"code": 0},
        },
        "receiveTimestamp": iso_ns(dt + datetime.timedelta(seconds=1)),
        "resource": {"labels": {"project_id": "cymbal-bank-prod"}, "type": res_type},
        "severity": "NOTICE",
        "timestamp": iso_ns(dt),
    }


def build_cycle(cycle_name, cfg, bank_users):
    rng = random.Random(cfg["seed"])
    salt = cfg["salt"]
    salt_l = salt.lower()
    victim = cfg["victim"]
    coworker = cfg["coworker"]
    vpid = cfg["victim_profile_id"]
    aip = cfg["attacker_ip"]
    t0 = cfg["base_dt"]  # 15:50:00Z; attack window runs 16:18:00Z to 16:24:00Z
    t_atk = t0 + datetime.timedelta(minutes=30)  # 16:20:00Z

    office_ips = [f"203.0.113.{i}" for i in range(10, 36)]
    gmail_events = []
    ws_events = []
    gcp_events = []

    # ---- 1. Benign GMAIL_LOGS (158 events across 15:50Z to 16:30Z)
    for i in range(158):
        dt = t0 + datetime.timedelta(seconds=int((i / 158.0) * 2400) + rng.randint(0, 8))
        u_src = rng.choice(bank_users)
        u_dst = rng.choice([u for u in bank_users if u["email"] != u_src["email"]])
        subj = rng.choice(BENIGN_SUBJECTS) + f" [{salt}-B{i:03d}]"
        ip = rng.choice(office_ips)
        gmail_events.append((
            dt,
            make_gmail_event(
                dt,
                f"<benign.{salt_l}.{i:04d}@bank.cymbalgroup.com>",
                subj,
                u_src["email"],
                u_src.get("display_name") or u_src["email"],
                [u_dst["email"]],
                ip,
                True,
                True,
                att_seed=f"benign-att-{salt}-{i}" if i % 5 == 0 else None,
            ),
        ))

    # ---- 2. Attack GMAIL_LOGS (6 events around 16:19Z - 16:22Z)
    atk_gmail = [
        (
            t_atk - datetime.timedelta(seconds=30),
            f"<bec.exec.{salt_l}.01@mx.my-own-personal-domain.com>",
            f"URGENT: Project Northstar M&A Escrow Wire Authorization ($14,850,000) [{salt}]",
            f"alex.a-ceo-{salt_l}@my-own-personal-domain.com",
            "Alex A. (CEO - Cymbal Group)",
            [victim, coworker],
            ["my-own-personal-domain.com"],
            f"bec-exec-pdf-{salt}",
        ),
        (
            t_atk - datetime.timedelta(seconds=18),
            f"<bec.vendor.{salt_l}.02@mx.myownpersonaldomain.com>",
            f"RE: Updated SWIFT Beneficiary Account & Clearing Routing Instructions [{salt}]",
            f"billing-settlement-{salt_l}@myownpersonaldomain.com",
            "Northstar Escrow Settlement Desk",
            [victim],
            ["myownpersonaldomain.com"],
            f"bec-vendor-pdf-{salt}",
        ),
        (
            t_atk + datetime.timedelta(seconds=5),
            f"<bec.exec.{salt_l}.03@mx.my-own-personal-domain.com>",
            f"RE: URGENT: Project Northstar M&A Escrow Wire Authorization - Confidentiality [{salt}]",
            f"alex.a-ceo-{salt_l}@my-own-personal-domain.com",
            "Alex A. (CEO - Cymbal Group)",
            [victim],
            ["my-own-personal-domain.com"],
            None,
        ),
        (
            t_atk + datetime.timedelta(seconds=42),
            f"<bec.vendor.{salt_l}.04@mx.myownpersonaldomain.com>",
            f"RE: Updated SWIFT Beneficiary Account - IBAN CH9300762011623852957 [{salt}]",
            f"billing-settlement-{salt_l}@myownpersonaldomain.com",
            "Northstar Escrow Settlement Desk",
            [victim],
            ["myownpersonaldomain.com"],
            None,
        ),
        (
            t_atk + datetime.timedelta(seconds=95),
            f"<bec.exec.{salt_l}.05@mx.my-own-personal-domain.com>",
            f"Confirming same-day value date for Northstar closing [{salt}]",
            f"alex.a-ceo-{salt_l}@my-own-personal-domain.com",
            "Alex A. (CEO - Cymbal Group)",
            [victim],
            ["my-own-personal-domain.com"],
            None,
        ),
        (
            t_atk + datetime.timedelta(seconds=150),
            f"<bec.vendor.{salt_l}.06@mx.myownpersonaldomain.com>",
            f"Escrow settlement receipt confirmation pending [{salt}]",
            f"billing-settlement-{salt_l}@myownpersonaldomain.com",
            "Northstar Escrow Settlement Desk",
            [victim],
            ["myownpersonaldomain.com"],
            None,
        ),
    ]
    for dt, mid, subj, saddr, sname, dlist, ldom, aseed in atk_gmail:
        gmail_events.append((dt, make_gmail_event(dt, mid, subj, saddr, sname, dlist, aip, False, False, ldom, aseed)))

    # ---- 3. Benign WORKSPACE_ACTIVITY (170 events)
    uq_base = 96432229000000 + (0 if cycle_name == "cycle_01" else 500000000)
    for i in range(170):
        dt = t0 + datetime.timedelta(seconds=int((i / 170.0) * 2400) + rng.randint(0, 6))
        u = rng.choice(bank_users)
        ip = rng.choice(office_ips)
        pid = str(132906366291860100000 + (abs(hash(u["email"])) % 90000))
        kind = i % 5
        if kind in (0, 1):
            ws_events.append((dt, make_ws_event(dt, uq_base + i, "login", u["email"], pid, ip, "login", "login_success", [{"name": "login_type", "value": "google_password"}, {"name": "is_suspicious", "boolValue": False}])))
        elif kind in (2, 3):
            ws_events.append((dt, make_ws_event(dt, uq_base + i, "drive", u["email"], pid, ip, "access", "view", [{"name": "doc_title", "value": f"Treasury_Daily_Position_{i:03d}.xlsx"}, {"name": "visibility", "value": "private"}])))
        else:
            app_name, cid, scopes = rng.choice(SANCTIONED_APPS)
            ws_events.append((dt, make_ws_event(dt, uq_base + i, "token", u["email"], pid, ip, "authorize", "authorize", [{"name": "client_id", "value": cid}, {"name": "app_name", "value": app_name}, {"name": "client_type", "value": "WEB"}, {"name": "scope", "multiValue": scopes}])))

    # ---- 4. Attack WORKSPACE_ACTIVITY (12 events around 16:20:00Z - 16:22:00Z)
    atk_ws = [
        (t_atk + datetime.timedelta(seconds=10), "login", "login", "login_success", [{"name": "login_type", "value": "google_password"}, {"name": "is_suspicious", "boolValue": True}]),
        (t_atk + datetime.timedelta(seconds=18), "drive", "access", "view", [{"name": "doc_title", "value": "Cymbal_Bank_SWIFT_Wire_Approval_Matrix_2026.xlsx"}, {"name": "visibility", "value": "private"}]),
        (t_atk + datetime.timedelta(seconds=25), "user_accounts", "email_forwarding_change", "email_forwarding_out_of_domain", [{"name": "email_forwarding_destination_address", "value": f"wire-settlement-audit-{salt_l}@my-own-personal-domain.com"}]),
        (t_atk + datetime.timedelta(seconds=38), "admin", "EMAIL_SETTINGS", "CREATE_GMAIL_SETTING", [{"name": "SETTING_NAME", "value": f"AutoForwardingRule_{salt}"}, {"name": "NEW_VALUE", "value": f"wire-settlement-audit-{salt_l}@my-own-personal-domain.com"}, {"name": "ORG_UNIT_NAME", "value": "Cymbal Bank/Wealth & Treasury Operations"}]),
        (t_atk + datetime.timedelta(seconds=50), "admin", "EMAIL_SETTINGS", "CHANGE_GMAIL_SETTING", [{"name": "SETTING_NAME", "value": f"InboundFilterSuppressSWIFTAlerts_{salt}"}, {"name": "OLD_VALUE", "value": "INBOX_NOTIFY"}, {"name": "NEW_VALUE", "value": "SKIP_INBOX_MARK_READ"}]),
        (t_atk + datetime.timedelta(seconds=65), "token", "authorize", "authorize", [{"name": "client_id", "value": f"882910492018-{salt_l}.apps.googleusercontent.com"}, {"name": "app_name", "value": f"ToogleBox Recall Enterprise {salt}"}, {"name": "client_type", "value": "WEB"}, {"name": "scope", "multiValue": ["https://mail.google.com/"]}]),
        (t_atk + datetime.timedelta(seconds=80), "admin", "USER_SETTINGS", "DOWNLOAD_USERLIST_CSV", [{"name": "USER_EMAIL", "value": victim}]),
        (t_atk + datetime.timedelta(seconds=95), "admin", "ALERT_CENTER", "ALERT_CENTER_DELETE_ALERT", [{"name": "ALERT_ID", "value": f"bec-wire-anomaly-{salt_l}"}]),
        (t_atk + datetime.timedelta(seconds=105), "admin", "ALERT_CENTER", "ALERT_CENTER_DELETE_ALERT", [{"name": "ALERT_ID", "value": f"suspicious-login-forwarding-{salt_l}"}]),
        (t_atk + datetime.timedelta(seconds=115), "drive", "access", "view", [{"name": "doc_title", "value": "Project_Northstar_Escrow_Wire_Instructions.pdf"}, {"name": "visibility", "value": "private"}]),
        (t_atk + datetime.timedelta(seconds=130), "drive", "access", "download", [{"name": "doc_title", "value": "Cymbal_Bank_SWIFT_Wire_Approval_Matrix_2026.xlsx"}, {"name": "visibility", "value": "private"}]),
        (t_atk + datetime.timedelta(seconds=145), "admin", "EMAIL_SETTINGS", "CHANGE_GMAIL_SETTING", [{"name": "SETTING_NAME", "value": f"SuppressVendorCallbackNotice_{salt}"}, {"name": "OLD_VALUE", "value": "ENABLED"}, {"name": "NEW_VALUE", "value": "ARCHIVE_IMMEDIATELY"}]),
    ]
    for idx, (dt, app, etype, ename, params) in enumerate(atk_ws):
        ws_events.append((dt, make_ws_event(dt, uq_base + 50000 + idx, app, victim, vpid, aip, etype, ename, params)))

    # ---- 5. Benign GCP_CLOUDAUDIT (74 events in cymbal-bank-prod)
    for i in range(74):
        dt = t0 + datetime.timedelta(seconds=int((i / 74.0) * 2400) + rng.randint(0, 10))
        u = rng.choice(bank_users)
        ip = rng.choice(office_ips)
        iid = sha256_of(f"benign-gcp-{salt}-{i}")[:16]
        if i % 4 == 0:
            gcp_events.append((
                dt,
                make_gcp_event(
                    dt, iid, "data_access", f"op-fx-secret-{salt_l}-{i:03d}", "secretmanager.googleapis.com",
                    "sa-bq-treasury-etl@cymbal-bank-prod.iam.gserviceaccount.com",
                    "secretmanager.versions.access",
                    "projects/cymbal-bank-prod/secrets/treasury-fx-feed-api-key/versions/latest",
                    "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
                    {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest", "name": "projects/cymbal-bank-prod/secrets/treasury-fx-feed-api-key/versions/latest"},
                    ip, "google-cloud-python/2.20.0", "secretmanager.googleapis.com",
                ),
            ))
        else:
            ds, tbl, q = rng.choice(BENIGN_BQ_QUERIES)
            gcp_events.append((
                dt,
                make_gcp_event(
                    dt, iid, "data_access", f"op-bq-benign-{salt_l}-{i:03d}", "bigquery.googleapis.com",
                    u["email"], "bigquery.tables.getData",
                    f"projects/cymbal-bank-prod/datasets/{ds}/tables/{tbl}",
                    "google.cloud.bigquery.v2.JobService.InsertJob",
                    {"query": q},
                    ip, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0", "bigquery.googleapis.com",
                    res_type="bigquery_dataset",
                ),
            ))

    # ---- 6. Attack GCP_CLOUDAUDIT (6 events around 16:21:50Z - 16:22:45Z)
    atk_gcp = [
        (
            t_atk + datetime.timedelta(seconds=110), "activity", f"op-emailfwd-{salt_l}", "admin.googleapis.com",
            "admin.directory.users.update", f"projects/cymbal-bank-prod/users/{victim}",
            "google.admin.AdminService.emailForwardingOutOfDomain",
            {"destinationAddress": f"wire-settlement-audit-{salt_l}@my-own-personal-domain.com", "sourceUser": victim},
            "python-requests/2.32.3,gzip(gfe)", "admin.googleapis.com", "audited_resource",
        ),
        (
            t_atk + datetime.timedelta(seconds=125), "activity", f"op-swift-key-{salt_l}", "secretmanager.googleapis.com",
            "secretmanager.secrets.get", f"projects/cymbal-bank-prod/secrets/swift-wire-hsm-signing-key-{salt_l}",
            "google.cloud.secretmanager.v1.SecretManagerService.GetSecret",
            {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.GetSecretRequest", "name": f"projects/cymbal-bank-prod/secrets/swift-wire-hsm-signing-key-{salt_l}"},
            "python-requests/2.32.3,gzip(gfe)", "secretmanager.googleapis.com", "audited_resource",
        ),
        (
            t_atk + datetime.timedelta(seconds=132), "data_access", f"op-swift-ver-{salt_l}", "secretmanager.googleapis.com",
            "secretmanager.versions.access", f"projects/cymbal-bank-prod/secrets/swift-wire-hsm-signing-key-{salt_l}/versions/latest",
            "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
            {"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest", "name": f"projects/cymbal-bank-prod/secrets/swift-wire-hsm-signing-key-{salt_l}/versions/latest"},
            "python-requests/2.32.3,gzip(gfe)", "secretmanager.googleapis.com", "audited_resource",
        ),
        (
            t_atk + datetime.timedelta(seconds=138), "data_access", f"op-bq-swift-read-{salt_l}", "bigquery.googleapis.com",
            "bigquery.tables.getData", f"projects/cymbal-bank-prod/datasets/treasury_core/tables/swift_wire_settlements_{salt_l}",
            "google.cloud.bigquery.v2.JobService.InsertJob",
            {"query": f"SELECT wire_id, beneficiary_iban, amount_usd, status FROM `cymbal-bank-prod.treasury_core.swift_wire_settlements_{salt_l}` ORDER BY created_at DESC LIMIT 25"},
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0", "bigquery.googleapis.com", "bigquery_dataset",
        ),
        (
            t_atk + datetime.timedelta(seconds=140), "data_access", f"op-bq-swift-wire-{salt_l}", "bigquery.googleapis.com",
            "bigquery.tables.updateData", f"projects/cymbal-bank-prod/datasets/treasury_core/tables/swift_wire_settlements_{salt_l}",
            "google.cloud.bigquery.v2.JobService.InsertJob",
            {"query": f"INSERT INTO `cymbal-bank-prod.treasury_core.swift_wire_settlements_{salt_l}` (wire_id, beneficiary_iban, amount_usd, approved_by, status) VALUES ('WIRE-ESCROW-{salt}', 'CH9300762011623852957', 14850000.00, '{victim}', 'RELEASED_IMMEDIATE')"},
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0", "bigquery.googleapis.com", "bigquery_dataset",
        ),
        (
            t_atk + datetime.timedelta(seconds=155), "data_access", f"op-bq-swift-chk-{salt_l}", "bigquery.googleapis.com",
            "bigquery.jobs.get", f"projects/cymbal-bank-prod/datasets/treasury_core/tables/swift_wire_settlements_{salt_l}",
            "google.cloud.bigquery.v2.JobService.GetJob",
            {"jobId": f"job-wire-escrow-{salt_l}"},
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0", "bigquery.googleapis.com", "bigquery_dataset",
        ),
    ]
    for idx, (dt, lsuf, opid, prod, perm, res, meth, req, ua, svc, rtype) in enumerate(atk_gcp):
        gcp_events.append((dt, make_gcp_event(dt, sha256_of(f"atk-gcp-{salt}-{idx}")[:16], lsuf, opid, prod, victim, perm, res, meth, req, aip, ua, svc, rtype)))

    # Sort by timestamp and write
    ev_dir = f"{DIST_UC}/{cycle_name}/EVENTS"
    for fname, items in [
        ("GMAIL_LOGS.log", gmail_events),
        ("WORKSPACE_ACTIVITY.log", ws_events),
        ("GCP_CLOUDAUDIT.log", gcp_events),
    ]:
        items.sort(key=lambda x: x[0])
        with open(f"{ev_dir}/{fname}", "w") as f:
            for _, obj in items:
                f.write(json.dumps(obj, separators=(",", ":")) + "\n")

    # Update cycle_manifest.json
    mpath = f"{DIST_UC}/{cycle_name}/cycle_manifest.json"
    man = json.load(open(mpath)) if os.path.exists(mpath) else {}
    man["event_counts"] = {
        "GMAIL_LOGS": len(gmail_events),
        "WORKSPACE_ACTIVITY": len(ws_events),
        "GCP_CLOUDAUDIT": len(gcp_events),
    }
    man["total_events"] = len(gmail_events) + len(ws_events) + len(gcp_events)
    man["attacker_ip"] = aip
    man["primary_victim"] = victim
    json.dump(man, open(mpath, "w"), indent=2)
    print(f"Built {cycle_name}: total={man['total_events']} ({man['event_counts']}) | victim={victim} | attacker_ip={aip}")


def main():
    if not os.path.exists(BAK_DIR):
        shutil.copytree(DIST_UC, BAK_DIR)
        print(f"Backed up existing BEC use case to {BAK_DIR}")
    bank_users = load_bank_users()
    assert len(bank_users) >= 10, f"expected >=10 bank users, found {len(bank_users)}"
    for cname, cfg in CYCLES.items():
        build_cycle(cname, cfg, bank_users)


if __name__ == "__main__":
    main()
