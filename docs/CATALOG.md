# Cymbal Demoverse 2026 catalog

Auto-generated from `catalog/use_cases/*/cycle_01/`: **32 use cases**, **100 custom YARA-L 2.0 rules**, **14,240 `cycle_01` events**, **18 MITRE ATT&CK tactics**, and **117 techniques**.

## Use case summary

| Use case | SIEM namespace | SOAR environment | `cycle_01` events | Rules | Log types |
| --- | --- | --- | ---: | ---: | --- |
| `AI_AGENT_IDENTITY_HIJACK` | `cymbal-fintech` | Cymbal Fintech | 516 | 3 | `GCP_CLOUDAUDIT` (511), `GCP_SECURITYCENTER_THREAT` (5) |
| `AOF_AGENTIC_IDENTITY_PROBING` | `cymbal-fintech` | Cymbal Fintech | 4,521 | 3 | `AWS_CLOUDTRAIL` (167), `GCP_LOADBALANCING` (942), `IIS` (930), `OKTA` (2482) |
| `AWS` | `cymbal-fintech` | Cymbal Fintech | 434 | 3 | `AWS_CLOUDTRAIL` (371), `AWS_WAF` (1), `GUARDDUTY` (62) |
| `AZURE_ADMIN_COMPROMISE` | `cymbal-hq` | Cymbal Group HQ | 106 | 3 | `AZURE_AD` (44), `CS_EDR` (31), `WINDOWS_SYSMON` (31) |
| `CDIR` | `cymbal-bank` | Cymbal Bank | 40 | 3 | `GCP_CLOUDAUDIT` (10), `GCP_SECURITYCENTER_MISCONFIGURATION` (2), `GCP_SECURITYCENTER_THREAT` (28) |
| `CEP_GUS` | `cymbal-bank` | Cymbal Bank | 56 | 4 | `CHROME_MANAGEMENT` (56) |
| `CEP_STREAM` | `cymbal-bank` | Cymbal Bank | 1,440 | 7 | `CHROME_MANAGEMENT` (1440) |
| `CRYPTOCURRENCY_MINING` | `cymbal-fintech` | Cymbal Fintech | 64 | 3 | `GCP_SECURITYCENTER_THREAT` (1), `WINDOWS_SYSMON` (13), `WINEVTLOG` (50) |
| `EDGE_APPLIANCE_FOOTHOLD_REENTRY` | `cymbal-bank` | Cymbal Bank | 392 | 3 | `AUDITD` (240), `GCP_CLOUDAUDIT` (150), `GCP_SECURITYCENTER_THREAT` (2) |
| `EDGE_DEVICE_ZERO_DAY_INTRUSION` | `cymbal-bank` | Cymbal Bank | 492 | 3 | `FORTINET_FIREWALL` (169), `PAN_FIREWALL` (323) |
| `EDR_DETECTION` | `cymbal-bank` | Cymbal Bank | 36 | 3 | `CS_EDR` (14), `GCP_CLOUDAUDIT` (2), `TANIUM_TH` (4), `WINDOWS_DHCP` (4), `WINEVTLOG` (4), `WORKSPACE_ACTIVITY` (2), `ZSCALER_WEBPROXY` (6) |
| `EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD` | `cymbal-bank` | Cymbal Bank | 426 | 3 | `GCP_CLOUDAUDIT` (80), `GMAIL_LOGS` (164), `WORKSPACE_ACTIVITY` (182) |
| `EXFILTRATION` | `cymbal-bank` | Cymbal Bank | 15 | 3 | `GCP_CLOUDAUDIT` (5), `GCP_SECURITYCENTER_THREAT` (9), `GMAIL_LOGS` (1) |
| `GCP` | `cymbal-bank` | Cymbal Bank | 18 | 3 | `GCP_CLOUDAUDIT` (18) |
| `GITHUB` | `cymbal-fintech` | Cymbal Fintech | 39 | 3 | `GITHUB` (39) |
| `IMPOSSIBLE_TRAVEL` | `cymbal-hq` | Cymbal Group HQ | 13 | 2 | `WORKSPACE_ACTIVITY` (13) |
| `INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT` | `cymbal-fintech` | Cymbal Fintech | 551 | 3 | `CHROME_MANAGEMENT` (27), `GITHUB` (92), `WORKDAY_AUDIT` (26), `WORKDAY_USER_ACTIVITY` (68), `WORKSPACE_ACTIVITY` (338) |
| `LINUX` | `cymbal-fintech` | Cymbal Fintech | 24 | 3 | `AUDITD` (9), `INFOBLOX_DHCP` (2), `NIX_SYSTEM` (13) |
| `M365_ACCOUNT_TAKEOVER` | `cymbal-hq` | Cymbal Group HQ | 374 | 3 | `AZURE_AD` (47), `AZURE_AD_AUDIT` (13), `MICROSOFT_DEFENDER_ENDPOINT` (19), `OFFICE_365` (258), `OFFICE_365_MESSAGETRACE` (37) |
| `MANDIANT_FRONTLINE` | `cymbal-hq` | Cymbal Group HQ | 33 | 3 | `WINDOWS_SYSMON` (33) |
| `MODEL_ARMOR` | `cymbal-fintech` | Cymbal Fintech | 548 | 2 | `GCP_CLOUDAUDIT` (548) |
| `NEMESIIS_IIS_RCE` | `cymbal-fintech` | Cymbal Fintech | 258 | 3 | `GCP_CLOUDAUDIT` (2), `GCP_LOADBALANCING` (125), `IIS` (125), `WINDOWS_SYSMON` (5), `WINEVTLOG` (1) |
| `OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE` | `cymbal-fintech` | Cymbal Fintech | 421 | 3 | `GCP_CLOUDAUDIT` (120), `GCP_SECURITYCENTER_THREAT` (1), `GITHUB` (160), `WORKSPACE_ACTIVITY` (140) |
| `OKTA` | `cymbal-hq` | Cymbal Group HQ | 72 | 4 | `OKTA` (72) |
| `OT_LATERAL_MOVEMENT` | `cymbal-labs` | Cymbal Labs | 294 | 3 | `NOZOMI_GUARDIAN` (281), `WINEVTLOG` (13) |
| `PROMPTFLUX` | `cymbal-fintech` | Cymbal Fintech | 368 | 2 | `GCP_CLOUDAUDIT` (10), `GCP_DNS` (4), `GCP_LOADBALANCING` (1), `GCP_VPC_FLOW` (9), `IIS` (1), `WINDOWS_SYSMON` (339), `WINEVTLOG` (4) |
| `RANSOMWARE_DOUBLE_EXTORTION_CHAIN` | `cymbal-labs` | Cymbal Labs | 452 | 3 | `WINDOWS_SYSMON` (424), `WINEVTLOG` (28) |
| `RANSOMWARE_RECOVERY_DENIAL` | `cymbal-hq` | Cymbal Group HQ | 431 | 3 | `AUDITD` (150), `GCP_CLOUDAUDIT` (120), `GCP_SECURITYCENTER_THREAT` (1), `WINDOWS_SYSMON` (160) |
| `RAT` | `cymbal-hq` | Cymbal Group HQ | 1,288 | 4 | `GCP_FIREWALL` (5), `WINDOWS_DEFENDER_AV` (4), `WINDOWS_SYSMON` (743), `WINEVTLOG` (536) |
| `SAAS_DATA_THEFT_SALESFORCE_SLACK` | `cymbal-hq` | Cymbal Group HQ | 442 | 3 | `OKTA` (68), `SALESFORCE` (222), `SLACK_AUDIT` (152) |
| `SUSPECTED_COMPROMISED_USER` | `cymbal-bank` | Cymbal Bank | 18 | 3 | `CHROME_MANAGEMENT` (6), `WORKSPACE_ACTIVITY` (12) |
| `WORKSPACE` | `cymbal-hq` | Cymbal Group HQ | 58 | 3 | `CHROME_MANAGEMENT` (1), `GCP_CLOUDAUDIT` (1), `WORKSPACE_ACTIVITY` (51), `WORKSPACE_ALERTS` (5) |

## Custom rules by use case

### `AI_AGENT_IDENTITY_HIJACK` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0006, TA0007, TA0009 | Techniques: T1078.004, T1087.004, T1098.001, T1530, T1548.005, T1555.006
- `cymbal_fin_ai_agent_gcp_impersonation_then_cross_project_bigquery_read`
- `cymbal_fin_ai_agent_gcp_service_account_key_created_then_used_externally`
- `cymbal_fin_ai_agent_modelarmor_prompt_injection_then_out_of_scope_api_calls`

### `AOF_AGENTIC_IDENTITY_PROBING` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0006, TA0043 | Techniques: T1110.003, T1594, T1595.002, T1595.003
- `cymbal_fin_identity_multi_source_same_source_web_recon_and_identity_attack`
- `cymbal_fin_identity_okta_metronomic_password_spray`
- `cymbal_fin_web_gcplb_source_map_recon_then_api_probing`

### `AWS` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0003, TA0004, TA0006, TA0010, TA0011, TA0040, TA0112 | Techniques: T1048, T1071.004, T1098.001, T1098.003, T1485, T1496, T1537, T1552.005, T1556.006, T1685.002
- `cymbal_fin_cloud_aws_defense_evasion_and_data_destruction`
- `cymbal_fin_cloud_aws_iam_privesc_then_mfa_deactivation`
- `cymbal_fin_cloud_guardduty_c2_and_credential_exfiltration`

### `AZURE_ADMIN_COMPROMISE` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0005, TA0006, TA0009, TA0010, TA0112 | Techniques: T1041, T1070.004, T1560.001, T1621, T1686.001
- `cymbal_hq_endpoint_edr_tar_archive_staging_and_curl_exfil`
- `cymbal_hq_identity_azure_entra_mfa_fatigue_then_nsg_modification`
- `cymbal_hq_identity_azure_hybrid_admin_compromise_composite`

### `CDIR` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0005, TA0006, TA0007, TA0010, TA0011, TA0040, TA0112 | Techniques: T1069.003, T1078.004, T1090.003, T1485, T1552.007, T1556, T1567.002
- `cymbal_bank_cloud_scc_bigquery_and_cloudsql_exfiltration`
- `cymbal_bank_cloud_scc_gke_rbac_escalation_and_cluster_destruction`
- `cymbal_bank_cloud_scc_iam_discovery_and_vpcsc_evasion`

### `CEP_GUS` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0003, TA0009, TA0010, TA0043 | Techniques: T1115, T1176, T1567, T1567.002, T1682
- `cymbal_bank_browser_chrome_shadow_ai_extension_exfil`
- `cymbal_bank_browser_chrome_sideloaded_extension`
- `cymbal_bank_dlp_chrome_blocked_file_transfer`
- `cymbal_bank_dlp_chrome_sensitive_paste`

### `CEP_STREAM` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0006, TA0009, TA0010, TA0112 | Techniques: T1115, T1556, T1566.002, T1567, T1567.002
- `cymbal_bank_browser_chrome_password_reuse`
- `cymbal_bank_browser_chrome_safe_browsing_user_bypass`
- `cymbal_bank_dlp_chrome_audit_low_volume_pastes`
- `cymbal_bank_dlp_chrome_egress_blocked`
- `cymbal_bank_dlp_chrome_warn_bypassed`
- `cymbal_bank_dlp_chrome_warn_shown`
- `cymbal_bank_dlp_composite_paste_egress_after_upload_declined`

### `CRYPTOCURRENCY_MINING` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0003, TA0004, TA0005, TA0040, TA0112 | Techniques: T1068, T1070, T1496, T1547.001, T1685.005
- `cymbal_fin_cloud_multi_source_cryptominer_then_audit_log_cleared`
- `cymbal_fin_cloud_scc_vmtd_cryptocurrency_mining`
- `cymbal_fin_endpoint_sysmon_cryptominer_persistence_and_driver_load`

### `EDGE_APPLIANCE_FOOTHOLD_REENTRY` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0005, TA0006, TA0009 | Techniques: T1078.004, T1098.001, T1098.004, T1190, T1505.003, T1530, T1552.005
- `cymbal_bank_edge_auditd_webshell_drop_and_metadata_token_theft`
- `cymbal_bank_edge_gcp_foothold_dormant_sa_key_creation`
- `cymbal_bank_edge_gcp_foothold_unrotated_sa_key_reentry_and_ssh_persistence`

### `EDGE_DEVICE_ZERO_DAY_INTRUSION` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0007, TA0008, TA0011 | Techniques: T1021.001, T1046, T1071.001, T1133, T1136.001, T1190
- `cymbal_bank_edge_fortigate_external_admin_console_and_account_creation`
- `cymbal_bank_edge_fortigate_ips_exploit_then_new_vpn_user_tunnel`
- `cymbal_bank_edge_paloalto_vpn_pool_internal_sweep_and_c2`

### `EDR_DETECTION` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0002, TA0003, TA0006, TA0011 | Techniques: T1071.004, T1136.003, T1204.002, T1555.003
- `cymbal_bank_endpoint_crowdstrike_excel_spawned_downloaded_executable`
- `cymbal_bank_endpoint_crowdstrike_macro_dropper_chrome_credential_access`
- `cymbal_bank_endpoint_multi_source_endpoint_to_gcp_rogue_service_account`

### `EXECUTIVE_BEC_FINANCIAL_WIRE_FRAUD` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0005, TA0006, TA0009, TA0040, TA0112 | Techniques: T1098, T1114.003, T1555.006, T1565.001, T1566.002, T1671, T1684.002, T1685.002
- `cymbal_bank_fraud_gcp_unauthorized_swift_wire_settlement_change`
- `cymbal_bank_fraud_gmail_executive_impersonation_and_forwarding_rule`
- `cymbal_bank_fraud_workspace_message_recall_and_alert_center_evasion`

### `EXFILTRATION` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0005, TA0007, TA0010, TA0040, TA0112 | Techniques: T1069.003, T1078.004, T1098.001, T1485, T1496, T1567.002, T1578.002
- `cymbal_bank_cloud_gcp_bigquery_cloudsql_export_then_deletion`
- `cymbal_bank_cloud_gcp_leaked_sa_key_and_scoutsuite_recon`
- `cymbal_bank_cloud_gcp_rogue_gce_creation_and_cryptomining`

### `GCP` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0006, TA0009, TA0040, TA0112 | Techniques: T1485, T1490, T1530, T1552.004, T1629.003, T1685, T1685.002, T1686.001
- `cymbal_bank_cloud_gcp_kms_key_destruction_extortion`
- `cymbal_bank_cloud_gcp_public_exposure_and_iam_guardrail_deletion`
- `cymbal_bank_cloud_gcp_threat_detection_and_service_disable`

### `GITHUB` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0003, TA0005, TA0006, TA0009, TA0112 | Techniques: T1098.001, T1098.004, T1213.003, T1552.001, T1556, T1629.003, T1685, T1685.002
- `cymbal_fin_code_github_audit_stream_destroyed_and_auth_controls_disabled`
- `cymbal_fin_code_github_pat_granted_then_mass_private_repo_clones`
- `cymbal_fin_code_github_secret_scanning_disabled_and_ssh_key_persistence`

### `IMPOSSIBLE_TRAVEL` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0005, TA0006, TA0009 | Techniques: T1078.004, T1213.002, T1528
- `cymbal_hq_identity_workspace_impossible_travel_oauth_then_drive_exfil`
- `cymbal_hq_identity_workspace_impossible_travel_sso`

### `INSIDER_DEPARTING_EMPLOYEE_DATA_THEFT` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0007, TA0009, TA0010 | Techniques: T1087, T1119, T1213, T1213.003, T1530, T1567.002
- `cymbal_fin_insider_multi_source_notice_period_exfil`
- `cymbal_fin_insider_workday_resignation_then_hr_data_access`
- `cymbal_fin_insider_workspace_departing_user_bulk_data_movement`

### `LINUX` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0001, TA0002, TA0003, TA0004, TA0005, TA0006, TA0007, TA0011 | Techniques: T1053.003, T1078.003, T1087.001, T1098, T1105, T1110.001, T1548.001, T1548.003
- `cymbal_fin_endpoint_auditd_suid_recon_and_sudoers_tampering`
- `cymbal_fin_endpoint_linux_cron_c2_and_sudo_group_persistence`
- `cymbal_fin_endpoint_linux_su_bruteforce_then_root_escalation`

### `M365_ACCOUNT_TAKEOVER` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0003, TA0005, TA0006, TA0009 | Techniques: T1114.003, T1213.002, T1539, T1550.004, T1556.006, T1564.008
- `cymbal_hq_identity_m365_account_takeover_to_sharepoint_exfil`
- `cymbal_hq_identity_m365_inbox_rule_concealment_and_external_forwarding`
- `cymbal_hq_identity_m365_token_theft_then_mfa_registration`

### `MANDIANT_FRONTLINE` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0002, TA0003, TA0004, TA0005, TA0006, TA0008, TA0011, TA0112 | Techniques: T1003.003, T1036.003, T1053.005, T1112, T1127.001, T1218.003, T1218.005, T1218.007, T1219, T1543.003, T1547.001, T1550.002, T1552.002
- `cymbal_hq_endpoint_sysmon_credential_access_and_lsa_downgrade`
- `cymbal_hq_endpoint_sysmon_lolbin_proxy_execution`
- `cymbal_hq_endpoint_sysmon_netsupport_rat_and_persistence`

### `MODEL_ARMOR` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0002, TA0010, TA0043 | Techniques: T1567, T1674, T1682
- `cymbal_fin_ai_modelarmor_prompt_injection_and_sdp_block`
- `cymbal_fin_ai_modelarmor_sanitization_verdict`

### `OAUTH_SUPPLY_CHAIN_TOKEN_ABUSE` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0001, TA0002, TA0003, TA0004, TA0005, TA0006, TA0008, TA0009 | Techniques: T1078.004, T1195.002, T1199, T1213, T1213.003, T1550.001, T1555.006, T1677
- `cymbal_fin_supply_chain_gcp_cicd_secret_manager_harvest`
- `cymbal_fin_supply_chain_github_oauth_repo_dump_and_secret_bypass`
- `cymbal_fin_supply_chain_workspace_oauth_grant_then_drive_exfil`

### `OKTA` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0001, TA0003, TA0004, TA0005, TA0006, TA0008 | Techniques: T1078.004, T1098.001, T1098.005, T1110.003, T1110.004, T1550.004, T1556.006, T1566, T1566.004, T1621, T1684.001
- `cymbal_hq_identity_okta_helpdesk_vishing_mfa_reset_then_new_factor`
- `cymbal_hq_identity_okta_mfa_push_fatigue_and_suspicious_activity_report`
- `cymbal_hq_identity_okta_password_spray_and_credential_stuffing`
- `cymbal_hq_identity_okta_session_cookie_hijack_then_api_token_created`

### `OT_LATERAL_MOVEMENT` (`cymbal-labs` / Cymbal Labs)
- **MITRE ATT&CK:** Tactics: TA0002, TA0008, TA0040, TA0105, TA0106, TA0109 | Techniques: T0814, T0886, T1021.001, T1059.001, T1498.001, T1692.001
- `cymbal_labs_ot_multi_source_it_to_plc_lateral_killchain`
- `cymbal_labs_ot_nozomi_plc_ethernetip_flood`
- `cymbal_labs_ot_windows_jumphost_cip_scan_execution`

### `PROMPTFLUX` (`cymbal-fintech` / Cymbal Fintech)
- **MITRE ATT&CK:** Tactics: TA0002, TA0003, TA0008, TA0011, TA0042, TA0043 | Techniques: T1059.005, T1071.001, T1091, T1547.001, T1682, T1683.001
- `cymbal_fin_endpoint_composite_promptflux_ai_assisted_dropper`
- `cymbal_fin_endpoint_windows_wscript_dropper_and_spread`

### `RANSOMWARE_DOUBLE_EXTORTION_CHAIN` (`cymbal-labs` / Cymbal Labs)
- **MITRE ATT&CK:** Tactics: TA0006, TA0009, TA0010, TA0011, TA0040 | Techniques: T1003.001, T1219, T1486, T1490, T1560.001, T1567.002
- `cymbal_labs_ransomware_sysmon_archive_and_rclone_exfil`
- `cymbal_labs_ransomware_sysmon_recovery_wipe_then_mass_file_rename`
- `cymbal_labs_ransomware_sysmon_rmm_foothold_to_lsass_dump`

### `RANSOMWARE_RECOVERY_DENIAL` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0002, TA0007, TA0040, TA0112 | Techniques: T1485, T1490, T1529, T1673, T1675, T1686
- `cymbal_hq_ransomware_esxi_hypervisor_discovery_and_vm_kill`
- `cymbal_hq_ransomware_gcp_backupdr_vault_and_snapshot_destruction`
- `cymbal_hq_ransomware_sysmon_shadow_copy_and_recovery_wipe`

### `RAT` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0002, TA0003, TA0004, TA0006, TA0007, TA0008, TA0011 | Techniques: T1003, T1018, T1021.001, T1072, T1219, T1543.003, T1558.003
- `cymbal_hq_endpoint_defender_tier0_entra_connect_and_rubeus`
- `cymbal_hq_endpoint_multi_source_tier0_dc_lateral_pivot_and_rmm_service`
- `cymbal_hq_endpoint_sysmon_access_broker_to_rmm_handoff`
- `cymbal_hq_endpoint_windows_unsanctioned_rmm_and_ldifde_discovery`

### `SAAS_DATA_THEFT_SALESFORCE_SLACK` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0001, TA0006, TA0009, TA0010 | Techniques: T1078.004, T1119, T1213, T1528, T1530, T1550.004, T1566.004
- `cymbal_hq_saas_okta_session_from_new_network_then_app_access`
- `cymbal_hq_saas_salesforce_connected_app_bulk_api_export`
- `cymbal_hq_saas_slack_bulk_file_download_after_new_ip_login`

### `SUSPECTED_COMPROMISED_USER` (`cymbal-bank` / Cymbal Bank)
- **MITRE ATT&CK:** Tactics: TA0001, TA0002, TA0003, TA0004, TA0005, TA0009, TA0010 | Techniques: T1078.004, T1176, T1204.002, T1213.002, T1566.002, T1567
- `cymbal_bank_browser_workspace_malware_file_download`
- `cymbal_bank_identity_multi_source_workspace_login_to_chrome_killchain`
- `cymbal_bank_identity_workspace_suspicious_login_then_drive_mass_download`

### `WORKSPACE` (`cymbal-hq` / Cymbal Group HQ)
- **MITRE ATT&CK:** Tactics: TA0003, TA0004, TA0006, TA0009, TA0010, TA0040, TA0112 | Techniques: T1098.003, T1114.003, T1484.002, T1485, T1556, T1567.002
- `cymbal_hq_dlp_workspace_drive_label_removal_and_external_exfil`
- `cymbal_hq_identity_workspace_admin_role_escalation_and_domain_trust`
- `cymbal_hq_identity_workspace_auth_downgrade_and_external_forwarding`

