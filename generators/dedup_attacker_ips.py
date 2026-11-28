#!/usr/bin/env python3
"""Deduplicate colliding public attacker IPs across Cymbal Demoverse use cases.

Replaces the 5 colliding IPs (185.175.208.12, 185.220.101.64, 185.220.101.47,
185.220.101.52, 115.42.150.180) in non-canonical (use_case, cycle) directories
with dedicated, verified-unused routable IPs from 193.142.148.0/24.
Saves pre-change backups before modifying any file.
"""

import glob
import os
import shutil

BASE_DIR = "."
DIST_DIR = os.path.join(BASE_DIR, "dist", "use_cases")
BAK_DIR = os.path.join(BASE_DIR, "backup_ip_dedup")

# (use_case, cycle) -> {old_ip: new_ip}
REPLACEMENTS = {
    ("AZURE_ADMIN_COMPROMISE", "cycle_02"): {"185.175.208.12": "193.142.148.12"},
    ("AI_AGENT_IDENTITY_HIJACK", "cycle_01"): {"185.175.208.12": "193.142.148.21"},
    ("EDGE_DEVICE_ZERO_DAY_INTRUSION", "cycle_01"): {
        "185.175.208.12": "193.142.148.31",
        "185.220.101.64": "193.142.148.33",
    },
    ("EDGE_DEVICE_ZERO_DAY_INTRUSION", "cycle_02"): {
        "185.175.208.12": "193.142.148.32",
        "185.220.101.64": "193.142.148.34",
    },
    ("M365_ACCOUNT_TAKEOVER", "cycle_01"): {
        "185.175.208.12": "193.142.148.41",
        "185.220.101.64": "193.142.148.43",
        "185.220.101.52": "193.142.148.46",
        "115.42.150.180": "193.142.148.47",
    },
    ("M365_ACCOUNT_TAKEOVER", "cycle_02"): {
        "185.175.208.12": "193.142.148.42",
        "185.220.101.64": "193.142.148.44",
        "185.220.101.47": "193.142.148.45",
        "115.42.150.180": "193.142.148.48",
    },
    ("RANSOMWARE_DOUBLE_EXTORTION_CHAIN", "cycle_01"): {
        "185.175.208.12": "193.142.148.51",
    },
}


def main():
    total_files = 0
    total_subs = 0
    for (uc, cycle), mapping in sorted(REPLACEMENTS.items()):
        cdir = os.path.join(DIST_DIR, uc, cycle)
        targets = (
            glob.glob(os.path.join(cdir, "EVENTS", "*"))
            + glob.glob(os.path.join(cdir, "_parsed", "*"))
            + [os.path.join(cdir, "cycle_manifest.json")]
        )
        uc_files = 0
        uc_subs = 0
        for path in sorted(targets):
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            new_txt = txt
            file_subs = 0
            for old_ip, new_ip in mapping.items():
                cnt = new_txt.count(old_ip)
                if cnt:
                    new_txt = new_txt.replace(old_ip, new_ip)
                    file_subs += cnt
            if file_subs:
                rel = os.path.relpath(path, DIST_DIR)
                bak = os.path.join(BAK_DIR, rel)
                if not os.path.exists(bak):
                    os.makedirs(os.path.dirname(bak), exist_ok=True)
                    shutil.copy2(path, bak)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(new_txt)
                uc_files += 1
                uc_subs += file_subs
        total_files += uc_files
        total_subs += uc_subs
        print(f"{uc}/{cycle}: updated {uc_files} files ({uc_subs} IP replacements)")
    print(f"TOTAL: {total_files} files updated, {total_subs} IP replacements")


if __name__ == "__main__":
    main()
