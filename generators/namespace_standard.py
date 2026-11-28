#!/usr/bin/env python3
"""Namespace standard for Cymbal Demoverse custom rules.

Every custom rule names its namespace and SOAR environment in its metadata and limits every event variable to the namespace
of its use case. apply() makes one rule text conform and changes nothing if it already does. enforce_dist() does this for the
rule files under dist/use_cases, for both cycles. The deploy script and the catalog build call enforce_dist(), so a rule
regenerated from an older template is brought back to the standard before it reaches the tenant or the bucket.

Usage: namespace_standard.py [--check]    --check reports files that do not conform and writes nothing.
"""
import glob, json, os, re, sys

PROTO_DIR = os.path.dirname(os.path.abspath(__file__))
SOAR_ENVIRONMENT = {"cymbal-hq": "Cymbal Group HQ", "cymbal-bank": "Cymbal Bank", "cymbal-fintech": "Cymbal Fintech", "cymbal-labs": "Cymbal Labs"}
# Rules forked on 22 November 2026. The original Demoverse SOAR job owns the old names on the tenant and re-syncs their text
# daily, so this project deploys its own copies under the enterprise naming scheme cymbal_<unit>_<domain>_<source>_<behaviour>.
FORKED_NAMES = {
    "demoverse_Chrome_Browser_Alert_SideLoaded_Extensions": "cymbal_bank_browser_chrome_sideloaded_extension",
    "demoverse_Chrome_Browser_DLP_Alert_Paste_Content": "cymbal_bank_dlp_chrome_sensitive_paste",
    "demoverse_Chrome_Browser_DLP_File_Transfer_Alert": "cymbal_bank_dlp_chrome_blocked_file_transfer",
    "demoverse_workspace_MalwareDownload": "cymbal_bank_browser_workspace_malware_file_download",
    "demoverse_user_download_executable_from_macro": "cymbal_bank_endpoint_crowdstrike_excel_spawned_downloaded_executable",
    "demoverse_suspicious_auth_unusual_interval_time": "cymbal_hq_identity_workspace_impossible_travel_sso",
    "demoverse_ot_plc_dos_flood": "cymbal_labs_ot_nozomi_plc_ethernetip_flood",
    "demoverse_Suspicious_Wscript_Dropper_Spreader": "cymbal_fin_endpoint_windows_wscript_dropper_and_spread",
    "demoverse_PROMPTFLUX_Composite_Thinking_Robot": "cymbal_fin_endpoint_composite_promptflux_ai_assisted_dropper",
}
# Rules that read another rule's detections by name must point at the forked name, or they also match the legacy copy.
_REFERENCE_FIXES = {"rule_name = /Suspicious_Wscript_Dropper_Spreader/": 'rule_name = "cymbal_fin_endpoint_windows_wscript_dropper_and_spread"'}


# Second pass rename (from 22 November 2026): rules renamed in place on the tenant, one business unit at a time. The applied
# old to new names are recorded in rule_name_map.json by scratch/rename/rename_unit.py and loaded here.
_MAP_FILE = os.path.join(PROTO_DIR, "rule_name_map.json")
if os.path.exists(_MAP_FILE):
    FORKED_NAMES.update(json.load(open(_MAP_FILE)))


def fork_names(text: str) -> str:
    """Returns the rule text with forked rule names and references applied."""
    m = re.match(r"\s*rule\s+(\w+)\s*\{", text)
    if m and m.group(1) in FORKED_NAMES:
        text = text.replace(f"rule {m.group(1)} {{", f"rule {FORKED_NAMES[m.group(1)]} {{", 1)
    for old, new in _REFERENCE_FIXES.items():
        text = text.replace(old, new)
    for old, new in FORKED_NAMES.items():  # quoted references to another rule by name
        text = text.replace(f'"{old}"', f'"{new}"')
    return text


_NOUNS = "metadata|principal|target|src|network|security_result|additional|intermediary|about|observer|extensions|extracted|udm"
_FIRST_USE = re.compile(rf"^(\s*)\(*\s*(?:not\s+|any\s+|all\s+)?(?:re\.\w+\(|strings\.\w+\(|net\.\w+\()?(\$\w+)\.(?:{_NOUNS})\b")
_SECTION = re.compile(r"\s*(match|outcome|condition):\s*$")


def apply(text: str, namespace: str) -> str:
    """Returns the rule text with the namespace standard applied."""
    env = SOAR_ENVIRONMENT[namespace]
    lines = text.split("\n")
    ev_start = next(i for i, l in enumerate(lines) if l.strip() == "events:")
    ev_end = next(i for i, l in enumerate(lines) if i > ev_start and _SECTION.match(l))
    body = "\n".join(lines[ev_start:ev_end])
    scoped = set(re.findall(r"(\$\w+)\.metadata\.base_labels\.namespaces", body)) | set(re.findall(r'(\$\w+)\.principal\.namespace\s*=\s*"', body))
    out, seen, at_top, depth = [], set(), [], 0
    for i, line in enumerate(lines):
        if ev_start < i < ev_end:
            m = _FIRST_USE.match(line)
            if m and m.group(2) not in seen and m.group(2) not in scoped:
                seen.add(m.group(2))
                cond = f'{m.group(2)}.metadata.base_labels.namespaces = "{namespace}"'
                if depth == 0:
                    out.append(m.group(1) + cond)
                else:  # first use is inside parentheses: the condition goes at the top of the events section
                    at_top.append(cond)
            depth += line.count("(") - line.count(")")
        out.append(line)
    if at_top:
        i = out.index(next(l for l in out if l.strip() == "events:"))
        indent = re.match(r"\s*", out[i + 1]).group(0)
        out[i + 1:i + 1] = [indent + c for c in at_top]
    new = "\n".join(out)
    add = []
    if not re.search(r"^\s*siem_namespace\s*=", new, re.M): add.append(f'    siem_namespace = "{namespace}"')
    if not re.search(r"^\s*soar_environment\s*=", new, re.M): add.append(f'    soar_environment = "{env}"')
    if add:
        out = new.split("\n"); meta_last = None; in_meta = False
        for i, l in enumerate(out):
            if l.strip() == "meta:": in_meta = True
            elif l.strip() == "events:": break
            elif in_meta and re.match(r'\s*\w+\s*=\s*"', l): meta_last = i
        out[meta_last + 1:meta_last + 1] = add
        new = "\n".join(out)
    return re.sub(r'(soar_environment = ")[^"]*(")', rf"\g<1>{env}\g<2>", new, count=1)


def _namespaces() -> dict:
    return {u["use_case_id"]: u["siem_namespace"] for u in json.load(open(f"{PROTO_DIR}/dist/registry/cymbal_use_case_catalog.json"))["use_cases"]}


def enforce_dist(use_case: str | None = None, check_only: bool = False) -> list[str]:
    """Applies the standard to dist rule files. Returns the files that changed, or would change with check_only."""
    ns_by_uc = _namespaces(); changed = []
    for path in sorted(glob.glob(f"{PROTO_DIR}/dist/use_cases/{use_case or '*'}/cycle_0[12]/rules/*.yaral")):
        uc = path.split("/use_cases/")[1].split("/")[0]
        if uc not in ns_by_uc: continue
        text = open(path, encoding="utf-8").read(); new = fork_names(apply(text, ns_by_uc[uc]))
        base = os.path.basename(path)[:-6]; target = os.path.join(os.path.dirname(path), FORKED_NAMES.get(base, base) + ".yaral")
        if new != text or target != path:
            changed.append(os.path.relpath(path, f"{PROTO_DIR}/dist"))
            if not check_only:
                open(target, "w", encoding="utf-8").write(new)
                if target != path: os.remove(path)
    return changed


if __name__ == "__main__":
    check = "--check" in sys.argv
    files = enforce_dist(check_only=check)
    print(f"{'Would change' if check else 'Changed'} {len(files)} rule files.")
    for f in files: print("  ", f)
    sys.exit(1 if (check and files) else 0)
