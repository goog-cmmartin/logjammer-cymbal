#!/usr/bin/env python3
"""Standardizes MITRE ATT&CK tactic and technique metadata across custom YARA-L 2.0 rules.

Default mode is fill-missing-only: rules that already have valid tactic, technique,
mitre_attack_tactic, and mitre_attack_technique labels (validated against
mitremappings.textproto) are left untouched. Pass --force to recompute and overwrite.
Pass --dry-run to validate and report what would change without writing files.
"""

import argparse
import glob
import json
import os
import re

MITRE_MAPPINGS_PATH = "/google/src/files/head/depot/google3/googlex/security/malachite/rules/scripts/uppercase/mitremappings.textproto"
MITRE_SYSTEM_TAG_MAPPINGS_PATH = "/google/src/files/head/depot/google3/googlex/security/malachite/rules/scripts/uppercase/mitresystemtagmappings.textproto"
DIST_DIR = "./catalog"
RULE_NAME_MAP_PATH = "./rule_name_map.json"

# Legacy-to-v19.1 technique remapping for codes renamed in MITRE ATT&CK v19.1
LEGACY_TECH_REMAP = {
    "T1562": ["T1685", "T1629.003"],
    "T1562.001": ["T1685", "T1629.003"],
    "T1562.004": ["T1686", "T1675"],
    "T1562.007": ["T1686.001"],
    "T1562.008": ["T1685.002"],
    "T1070.001": ["T1685.005", "T1070"],
    "T0855": ["T1692.001", "T1498.001"],
}

# Explicit mappings for rules that previously lacked MITRE tags or benefit from v19.1 AI/OT/BEC tags
EXPLICIT_RULE_MITRE = {
    "demoverse_Chrome_Browser_Alert_SideLoaded_Extensions": {
        "techniques": ["T1176"],
        "tactics": ["TA0003"],
    },
    "demoverse_Chrome_Browser_DLP_Alert_Paste_Content": {
        "techniques": ["T1115", "T1567"],
        "tactics": ["TA0009", "TA0010"],
    },
    "demoverse_Chrome_Browser_DLP_File_Transfer_Alert": {
        "techniques": ["T1567", "T1567.002"],
        "tactics": ["TA0010"],
    },
    "demoverse_Chrome_Shadow_AI_Extension_Exfil": {
        "techniques": ["T1682", "T1176", "T1567.002"],
        "tactics": ["TA0043", "TA0003", "TA0010"],
    },
    "demoverse_Chrome_Browser_DLP_Warn_Alert": {
        "techniques": ["T1567"],
        "tactics": ["TA0010"],
    },
    "demoverse_Chrome_Browser_DLP_Warn_Ignored": {
        "techniques": ["T1567", "T1567.002"],
        "tactics": ["TA0010"],
    },
    "demoverse_Chrome_DLP_Audit_Low_Volume_Pastes": {
        "techniques": ["T1115", "T1567"],
        "tactics": ["TA0009", "TA0010"],
    },
    "demoverse_Chrome_DLP_Egress_Activity_Blocks": {
        "techniques": ["T1115", "T1567", "T1567.002"],
        "tactics": ["TA0009", "TA0010"],
    },
    "demoverse_ModelArmorSanitizationAlert": {
        "techniques": ["T1682", "T1674"],
        "tactics": ["TA0043", "TA0002"],
    },
    "demoverse_ModelArmor_PromptInjection_And_SDP_Block": {
        "techniques": ["T1674", "T1682", "T1567"],
        "tactics": ["TA0002", "TA0043", "TA0010"],
    },
    "demoverse_Suspicious_Wscript_Dropper_Spreader": {
        "techniques": ["T1059.005", "T1547.001", "T1091"],
        "tactics": ["TA0002", "TA0003", "TA0008"],
    },
    "demoverse_PROMPTFLUX_Composite_Thinking_Robot": {
        "techniques": ["T1683.001", "T1682", "T1059.005", "T1547.001", "T1091", "T1071.001"],
        "tactics": ["TA0042", "TA0043", "TA0002", "TA0003", "TA0008", "TA0011"],
    },
    "demoverse_ot_plc_dos_flood": {
        "techniques": ["T0814", "T1692.001", "T1498.001"],
        "tactics": ["TA0040", "TA0105", "TA0106"],
    },
    "demoverse_ot_it_to_plc_lateral_killchain": {
        "techniques": ["T0886", "T0814", "T1692.001", "T1021.001", "T1498.001"],
        "tactics": ["TA0008", "TA0040", "TA0109", "TA0106"],
    },
    "demoverse_ot_jumphost_cip_scan_execution": {
        "techniques": ["T1021.001", "T1059.001", "T0886"],
        "tactics": ["TA0008", "TA0002", "TA0109"],
    },
    "demoverse_okta_helpdesk_vishing_mfa_reset_and_new_factor_activate": {
        "techniques": ["T1566.004", "T1684.001", "T1556.006", "T1098.005"],
        "tactics": ["TA0001", "TA0005", "TA0003", "TA0006"],
    },
    "demoverse_bec_executive_impersonation_and_forwarding_rule": {
        "techniques": ["T1566.002", "T1684.002", "T1114.003", "T1098"],
        "tactics": ["TA0001", "TA0005", "TA0003", "TA0009"],
    },
    "demoverse_supply_chain_github_oauth_dumper_and_secret_bypass": {
        "techniques": ["T1195.002", "T1677", "T1555.006", "T1213.003"],
        "tactics": ["TA0001", "TA0002", "TA0006", "TA0009"],
    },
    "demoverse_github_pat_granted_followed_by_mass_private_repo_clones": {
        "techniques": ["T1213.003", "T1098.001", "T1552.001"],
        "tactics": ["TA0009", "TA0003", "TA0006"],
    },
    "demoverse_github_secret_scanning_disabled_and_ssh_key_persistence": {
        "techniques": ["T1685", "T1629.003", "T1098.004"],
        "tactics": ["TA0112", "TA0003", "TA0005"],
    },
    "demoverse_github_audit_stream_destroyed_and_auth_controls_disabled": {
        "techniques": ["T1685.002", "T1556"],
        "tactics": ["TA0112", "TA0003", "TA0005", "TA0006"],
    },
}


def load_mitre_taxonomies():
    with open(MITRE_MAPPINGS_PATH) as f:
        mtxt = f.read()
    mitre_map = dict(re.findall(r'key:\s*"([^"]+)"\s*value:\s*"([^"]+)"', mtxt))

    with open(MITRE_SYSTEM_TAG_MAPPINGS_PATH) as f:
        stxt = f.read()
    blocks = stxt.split("mappings: {")
    tech_to_tactics = {}
    for b in blocks[1:]:
        m_key = re.search(r'key:\s*"google\.mitre\.technique\.(t\d{4}(?:\.\d{3})?)"', b)
        if m_key:
            tid = m_key.group(1).upper()
            parents = [p.upper() for p in re.findall(r'parent_tags:\s*"google\.mitre\.tactic\.(ta\d{4})"', b)]
            parent_techs = [p.upper() for p in re.findall(r'parent_tags:\s*"google\.mitre\.technique\.(t\d{4})"', b)]
            tech_to_tactics[tid] = (parents, parent_techs)

    for tid, (tacs, ptechs) in list(tech_to_tactics.items()):
        if not tacs and ptechs:
            for pt in ptechs:
                if pt in tech_to_tactics:
                    tacs.extend(tech_to_tactics[pt][0])
            tech_to_tactics[tid] = (sorted(set(tacs)), ptechs)

    return mitre_map, tech_to_tactics


def dedup_preserve_order(seq):
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def load_explicit_mitre():
    """Index EXPLICIT_RULE_MITRE under both legacy demoverse_* and renamed cymbal_* rule names."""
    out = dict(EXPLICIT_RULE_MITRE)
    if os.path.exists(RULE_NAME_MAP_PATH):
        with open(RULE_NAME_MAP_PATH) as f:
            rmap = json.load(f)
        for old_name, new_name in rmap.items():
            if old_name in EXPLICIT_RULE_MITRE:
                out[new_name] = EXPLICIT_RULE_MITRE[old_name]
    return out


def existing_mitre_valid(kv, mitre_map):
    """Return (tactics, techs, tactic_names, all_techs) if all 4 required keys exist and validate."""
    required = ("tactic", "technique", "mitre_attack_tactic", "mitre_attack_technique")
    if not all(kv.get(k, "").strip() for k in required):
        return None
    tactics = dedup_preserve_order(re.findall(r'TA\d{4}', kv["tactic"]))
    techs = dedup_preserve_order(re.findall(r'T\d{4}(?:\.\d{3})?', kv["technique"]))
    if not tactics or not techs:
        return None
    if any(t not in mitre_map or t in LEGACY_TECH_REMAP for t in techs):
        return None
    if any(tac not in mitre_map for tac in tactics):
        return None
    tactic_names = [x.strip() for x in kv["mitre_attack_tactic"].split(",") if x.strip()]
    all_techs = dedup_preserve_order(re.findall(r'T\d{4}(?:\.\d{3})?', kv["mitre_attack_technique"]))
    return tactics, techs, tactic_names, all_techs


def compute_rule_mitre(rule_name, kv, mitre_map, tech_to_tactics, explicit_map):
    if rule_name in explicit_map:
        techs = list(explicit_map[rule_name]["techniques"])
        tactics = list(explicit_map[rule_name]["tactics"])
    else:
        raw_tech_str = " ".join([
            kv.get("technique", ""),
            kv.get("techniques", ""),
            kv.get("mitre_attack_technique", ""),
        ])
        raw_techs = dedup_preserve_order(re.findall(r'T\d{4}(?:\.\d{3})?', raw_tech_str))
        techs = []
        for rt in raw_techs:
            if rt in LEGACY_TECH_REMAP:
                techs.extend(LEGACY_TECH_REMAP[rt])
            elif rt in mitre_map:
                techs.append(rt)
            else:
                base = rt.split(".")[0]
                if base in mitre_map:
                    techs.append(base)
        techs = dedup_preserve_order(techs)

        # Preserve existing valid TAxxxx tactics if present; only derive from techniques if missing.
        existing_tacs = [
            tac for tac in dedup_preserve_order(re.findall(r'TA\d{4}', kv.get("tactic", "")))
            if tac in mitre_map
        ]
        if existing_tacs:
            tactics = existing_tacs
        else:
            tactics = []
            for t in techs:
                if t in tech_to_tactics:
                    tactics.extend(tech_to_tactics[t][0])
            tactics = dedup_preserve_order(tactics)

    # Validate all against mitre_map and ensure non-empty
    assert len(techs) > 0, f"Rule {rule_name}: empty techniques"
    assert len(tactics) > 0, f"Rule {rule_name}: empty tactics"
    for t in techs:
        assert t in mitre_map, f"Rule {rule_name}: technique {t} not in mitremappings.textproto"
    for tac in tactics:
        assert tac in mitre_map, f"Rule {rule_name}: tactic {tac} not in mitremappings.textproto"

    tactic_names = dedup_preserve_order([mitre_map[tac] for tac in tactics])
    return tactics, techs, tactic_names


def update_yaral_meta(file_path, mitre_map, tech_to_tactics, explicit_map, force=False, dry_run=False):
    with open(file_path) as f:
        content = f.read()

    m_rule = re.search(r'^\s*rule\s+([a-zA-Z0-9_]+)\s*\{', content, re.M)
    if not m_rule:
        raise ValueError(f"Could not parse rule name in {file_path}")
    rule_name = m_rule.group(1)

    meta_split = content.split("events:", 1)
    if len(meta_split) != 2:
        raise ValueError(f"Could not find events: block in {file_path}")
    meta_part, rest_part = meta_split

    kv = dict(re.findall(r'^\s*([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"', meta_part, re.M))
    if not force:
        existing = existing_mitre_valid(kv, mitre_map)
        if existing is not None:
            tactics, techs, tactic_names, all_techs = existing
            return {
                "rule_name": rule_name,
                "tactics": tactics,
                "tactic_names": tactic_names,
                "techniques": techs,
                "technique_names": [mitre_map[t] for t in techs],
                "mitre_attack_technique": all_techs,
                "modified": False,
            }

    tactics, techs, tactic_names = compute_rule_mitre(rule_name, kv, mitre_map, tech_to_tactics, explicit_map)

    tactic_code_str = ", ".join(tactics)
    tech_code_str = ", ".join(techs)
    tactic_name_str = ", ".join(tactic_names)

    # Preserve existing legacy technique string if it had legacy codes so legacy playbooks still match
    existing_legacy_tech = kv.get("mitre_attack_technique", "")
    all_legacy_and_new_techs = dedup_preserve_order(
        techs + re.findall(r'T\d{4}(?:\.\d{3})?', existing_legacy_tech)
    )
    mitre_attack_tech_str = ", ".join(all_legacy_and_new_techs)

    # Rebuild meta lines cleanly while preserving order of non-MITRE keys
    lines = meta_part.splitlines()
    new_lines = []
    inserted_mitre = False
    skip_keys = {"tactic", "technique", "tactics", "techniques", "mitre_attack_tactic", "mitre_attack_technique"}

    for line in lines:
        m_kv = re.match(r'^(\s*)([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"\s*$', line)
        if m_kv:
            indent, k, _ = m_kv.groups()
            if k in skip_keys:
                if not inserted_mitre:
                    new_lines.append(f'{indent}tactic = "{tactic_code_str}"')
                    new_lines.append(f'{indent}technique = "{tech_code_str}"')
                    new_lines.append(f'{indent}mitre_attack_tactic = "{tactic_name_str}"')
                    new_lines.append(f'{indent}mitre_attack_technique = "{mitre_attack_tech_str}"')
                    inserted_mitre = True
                continue
        new_lines.append(line)

    if not inserted_mitre:
        # Insert right after severity or description
        final_lines = []
        for line in new_lines:
            final_lines.append(line)
            m_sev = re.match(r'^(\s*)(severity|priority)\s*=\s*"([^"]*)"\s*$', line)
            if m_sev and not inserted_mitre:
                indent = m_sev.group(1)
                final_lines.append(f'{indent}tactic = "{tactic_code_str}"')
                final_lines.append(f'{indent}technique = "{tech_code_str}"')
                final_lines.append(f'{indent}mitre_attack_tactic = "{tactic_name_str}"')
                final_lines.append(f'{indent}mitre_attack_technique = "{mitre_attack_tech_str}"')
                inserted_mitre = True
        new_lines = final_lines

    updated_content = "\n".join(new_lines) + "\n  events:" + rest_part
    # Clean up any double indentation before events:
    updated_content = re.sub(r'\n\s*\n  events:', '\n\n  events:', updated_content)
    changed = updated_content != content
    if changed and not dry_run:
        with open(file_path, "w") as f:
            f.write(updated_content)

    return {
        "rule_name": rule_name,
        "tactics": tactics,
        "tactic_names": tactic_names,
        "techniques": techs,
        "technique_names": [mitre_map[t] for t in techs],
        "mitre_attack_technique": all_legacy_and_new_techs,
        "modified": changed,
    }


def main():
    parser = argparse.ArgumentParser(description="Validate and fill missing MITRE ATT&CK metadata in YARA-L rules.")
    parser.add_argument("--dry-run", action="store_true", help="Validate and report changes without writing files.")
    parser.add_argument("--force", action="store_true", help="Recompute and overwrite existing valid MITRE labels.")
    args = parser.parse_args()

    mitre_map, tech_to_tactics = load_mitre_taxonomies()
    explicit_map = load_explicit_mitre()
    cycle1_files = sorted(glob.glob(f"{DIST_DIR}/use_cases/*/cycle_01/rules/*.yaral"))
    cycle2_files = sorted(glob.glob(f"{DIST_DIR}/use_cases/*/cycle_02/rules/*.yaral"))

    manifest_by_uc = {}
    all_tactics = set()
    all_techniques = set()
    modified_files = []

    for yf in cycle1_files:
        uc = yf.split("/use_cases/")[1].split("/")[0]
        info = update_yaral_meta(yf, mitre_map, tech_to_tactics, explicit_map, force=args.force, dry_run=args.dry_run)
        if info["modified"]:
            modified_files.append(yf)
        manifest_by_uc.setdefault(uc, []).append(info)
        all_tactics.update(info["tactics"])
        all_techniques.update(info["techniques"])

    for yf in cycle2_files:
        info = update_yaral_meta(yf, mitre_map, tech_to_tactics, explicit_map, force=args.force, dry_run=args.dry_run)
        if info["modified"]:
            modified_files.append(yf)

    summary = {
        "total_use_cases": len(manifest_by_uc),
        "total_custom_rules_per_cycle": len(cycle1_files),
        "total_files_scanned": len(cycle1_files) + len(cycle2_files),
        "total_files_modified": len(modified_files),
        "distinct_valid_tactics_count": len(all_tactics),
        "distinct_valid_tactics": [
            {"code": tac, "name": mitre_map[tac]} for tac in sorted(all_tactics)
        ],
        "distinct_valid_techniques_count": len(all_techniques),
        "distinct_valid_techniques": [
            {"code": tech, "name": mitre_map[tech]} for tech in sorted(all_techniques)
        ],
        "use_cases": manifest_by_uc,
    }

    if not args.dry_run:
        out_path = f"{DIST_DIR}/standardized_mitre_rules_manifest.json"
        with open(out_path, "w") as f:
            json.dump(summary, f, indent=2)

    mode = "DRY-RUN" if args.dry_run else "APPLIED"
    print(f"[{mode}] Scanned {summary['total_files_scanned']} .yaral files across {summary['total_use_cases']} use cases; modified {len(modified_files)}.")
    print(f"Distinct validated MITRE Tactic codes: {summary['distinct_valid_tactics_count']}")
    print(f"Distinct validated MITRE Technique codes: {summary['distinct_valid_techniques_count']}")
    for m in modified_files[:20]:
        print("  would modify:" if args.dry_run else "  modified:", m)


if __name__ == "__main__":
    main()
