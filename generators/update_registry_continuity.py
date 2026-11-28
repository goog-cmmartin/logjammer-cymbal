#!/usr/bin/env python3
"""Registry continuity pass: register the 5 missing infrastructure hosts and
1 missing GCP service account referenced by Cymbal Demoverse manifests."""

import json
import os
import shutil

BASE_DIR = "."
REG_PATH = os.path.join(BASE_DIR, "cymbal_registry_v1_prototype.json")
BAK_PATH = os.path.join(BASE_DIR, "backup_registry_pre_continuity.json")

NEW_HOSTS = {
    "CYM-BNK-FGT-EDGE01": {
        "hostname": "CYM-BNK-FGT-EDGE01",
        "fqdn": "vpn.bank.cymbalgroup.com",
        "business_unit": "cymbal-bank",
        "siem_namespace": "cymbal-bank",
        "role": "Internet edge firewall and SSL-VPN gateway",
        "ip": "10.110.1.1",
        "wan_ip": "203.0.113.10",
        "os": "FortiOS 7.2",
        "criticality": "CRITICAL",
        "purdue_level": 4,
        "auto_isolate_allowed": "false",
    },
    "CYM-BNK-PA-CORE01": {
        "hostname": "CYM-BNK-PA-CORE01",
        "fqdn": "cym-bnk-pa-core01.bank.cymbalgroup.com",
        "business_unit": "cymbal-bank",
        "siem_namespace": "cymbal-bank",
        "role": "Internal segmentation firewall for the ledger data plane",
        "ip": "10.110.1.2",
        "os": "PAN-OS 11.1",
        "criticality": "CRITICAL",
        "purdue_level": 4,
        "auto_isolate_allowed": "false",
    },
    "CYM-BNK-SQL01": {
        "hostname": "CYM-BNK-SQL01",
        "fqdn": "cym-bnk-sql01.ad.bank.cymbalgroup.com",
        "business_unit": "cymbal-bank",
        "siem_namespace": "cymbal-bank",
        "role": "Core banking ledger SQL database server",
        "ip": "10.110.20.20",
        "os": "Windows Server 2022",
        "criticality": "CRITICAL",
        "purdue_level": 4,
        "auto_isolate_allowed": "false",
    },
    "CYM-LAB-FS01": {
        "hostname": "CYM-LAB-FS01",
        "fqdn": "cym-lab-fs01.ot.labs.cymbalgroup.com",
        "business_unit": "cymbal-labs",
        "siem_namespace": "cymbal-labs",
        "role": "Research and batch record file server",
        "ip": "10.130.20.10",
        "os": "Windows Server 2022",
        "criticality": "HIGH",
        "purdue_level": 3,
        "auto_isolate_allowed": "false",
    },
    "CYM-LAB-BKP01": {
        "hostname": "CYM-LAB-BKP01",
        "fqdn": "cym-lab-bkp01.ot.labs.cymbalgroup.com",
        "business_unit": "cymbal-labs",
        "siem_namespace": "cymbal-labs",
        "role": "Backup and patch management server",
        "ip": "10.130.20.12",
        "os": "Windows Server 2022",
        "criticality": "CRITICAL",
        "purdue_level": 3,
        "auto_isolate_allowed": "false",
    },
}

NEW_SAS = {
    "sa-dispute-ledger-reader": {
        "principal_id": "sa-dispute-ledger-reader@cymbal-bank-prod.iam.gserviceaccount.com",
        "unique_id": "109482716503928174711",
        "display_name": "Cymbal Bank Dispute Ledger Reader Service Account",
        "business_unit": "cymbal-bank",
        "siem_namespace": "cymbal-bank",
        "type": "GCP_SERVICE_ACCOUNT",
        "purpose": "Cross-BU read-only access for Cymbal Fintech Vertex AI dispute triage",
        "allowed_hosts": ["cym-fin-llm-gw01"],
        "cross_bu_targets": ["cymbal-fintech"],
    }
}


def main():
    if not os.path.exists(BAK_PATH):
        shutil.copy2(REG_PATH, BAK_PATH)
    with open(REG_PATH, "r", encoding="utf-8") as f:
        reg = json.load(f)

    added_hosts = []
    for k, v in NEW_HOSTS.items():
        if k not in reg["infrastructure_assets"]:
            reg["infrastructure_assets"][k] = v
            added_hosts.append(k)

    added_sas = []
    for k, v in NEW_SAS.items():
        if k not in reg["service_accounts"]:
            reg["service_accounts"][k] = v
            added_sas.append(k)

    with open(REG_PATH, "w", encoding="utf-8") as f:
        json.dump(reg, f, indent=2)
        f.write("\n")

    print(f"Added hosts ({len(added_hosts)}): {added_hosts}")
    print(f"Added service accounts ({len(added_sas)}): {added_sas}")


if __name__ == "__main__":
    main()
