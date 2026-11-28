"""Builds 'Cymbal GCP Cloud Posture and Exfiltration Response' for Cymbal Bank (use cases GCP, EXFILTRATION, and CDIR).
Reuses the saved intake, cloud identity containment, network block, and close-out blocks without modifying them.
Usage: build_gcp_posture.py            saves with a placeholder trigger that matches no rule
       build_gcp_posture.py --live     saves with the 9 rule names as the trigger"""
import json, sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

RULES = [
    "cymbal_bank_cloud_gcp_kms_key_destruction_extortion",
    "cymbal_bank_cloud_gcp_public_exposure_and_iam_guardrail_deletion",
    "cymbal_bank_cloud_gcp_threat_detection_and_service_disable",
    "cymbal_bank_cloud_gcp_bigquery_cloudsql_export_then_deletion",
    "cymbal_bank_cloud_gcp_leaked_sa_key_and_scoutsuite_recon",
    "cymbal_bank_cloud_gcp_rogue_gce_creation_and_cryptomining",
    "cymbal_bank_cloud_scc_bigquery_and_cloudsql_exfiltration",
    "cymbal_bank_cloud_scc_gke_rbac_escalation_and_cluster_destruction",
    "cymbal_bank_cloud_scc_iam_discovery_and_vpcsc_evasion",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal GCP Cloud Posture and Exfiltration Response"
BY = "Cymbal Demoverse playbook"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, cloud, nb, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Cloud Identity Containment",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    "Cymbal Demoverse 2026. Response to Google Cloud posture tampering, KMS destruction, BigQuery/CloudSQL exfiltration, GKE escalation, and leaked service account keys in Cymbal Bank. Investigates, asks an analyst to approve, then runs simulated service account and network containment.",
    ["Cymbal Bank"],
    priority=1,
    rule_names=RULES if live else None,
)
t = pb.action("Tag case", "Siemplify", "Case Tag", {"Tag": "Cymbal GCP Cloud Posture", "Delimiter": ""}, skip_on_failure=True)
b1 = pb.block("Intake and triage", intake)
i1 = pb.action(
    "Get service account IAM policy",
    "GoogleCloudIAM",
    "Get Service Account IAM Policy",
    {},
    mock="True",
    description=SIM,
    mock_json=[
        {
            "Entity": "sa-bq-treasury-etl@cymbal-bank-prod.iam.gserviceaccount.com",
            "EntityResult": {
                "bindings": [
                    {"role": "roles/bigquery.dataViewer", "members": ["serviceAccount:sa-bq-treasury-etl@cymbal-bank-prod.iam.gserviceaccount.com"]},
                    {"role": "roles/cloudkms.admin", "members": ["serviceAccount:sa-bq-treasury-etl@cymbal-bank-prod.iam.gserviceaccount.com"]},
                ]
            },
        }
    ],
)
q = pb.question(
    "Approve containment",
    "Approve containment? The affected Google Cloud service account will be disabled and its keys rotated, and external attacker addresses will be blocked on the firewalls. Product steps are simulated.",
)
b2 = pb.block("Cloud identity containment", cloud)
b3 = pb.block("Network block", nb)
f1 = pb.action(
    "Record GCP posture follow up",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Follow up needed: Google Cloud posture restoration",
        "Message": "Service account containment and firewall blocking were simulated. Manual tasks for Cloud Platform engineers, which have no marketplace action: cancel any pending Cloud KMS key destruction schedules, re-enable disabled SCC or Cloud Logging services, revert unauthorized IAM/VPC-SC/GKE RBAC changes, and terminate any rogue GCE instances.",
        "Triggered By": BY,
    },
    skip_on_failure=True,
)
b4 = pb.block("Close out", close)
no = pb.action("Record containment declined", "Siemplify", "Case Comment", {"Comment": "Containment was declined by the analyst. No containment step ran."}, skip_on_failure=True)

pb.chain(t, b1, i1, q)
pb.then(q, b2, 1)
pb.then(q, no, 2)
pb.chain(b2, b3, f1, b4)

print("SAVED", json.dumps(c.save(a, pb)))
d = a.get_playbook_full_info(pb.id)
print("TRIGGER", json.dumps([x.get("value") for x in (d.get("trigger") or {}).get("conditions", [])]), "| enabled", d.get("isEnabled"), "| simulated", d.get("isDebugMode"))
