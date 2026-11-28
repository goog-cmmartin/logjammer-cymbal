"""AWS Cloud Intrusion and GuardDuty Response playbook for Cymbal Fintech (AWS).
Uses AWSIAM, AWSGuardDuty, and AWSEC2 placeholder instances plus shared intake, network block, and close-out blocks.
Usage: build_aws.py --save [--live]"""
import json
import sys
import cymbal_pb as c
from adapters.google_secops import GoogleSecOpsAdapter

AWS_RULES = [
    "cymbal_fin_cloud_aws_defense_evasion_and_data_destruction",
    "cymbal_fin_cloud_aws_iam_privesc_then_mfa_deactivation",
    "cymbal_fin_cloud_guardduty_c2_and_credential_exfiltration",
]
SIM = "Simulated step. No call was made to the product."
PLAYBOOK = "Cymbal AWS Cloud Intrusion and GuardDuty Response"
live = "--live" in sys.argv
a = GoogleSecOpsAdapter()
base = f"/v1alpha/projects/{a.project_number}/locations/{a.location}/instances/{a.customer_id}"


def defaults(integration: str, action: str) -> dict:
    acts = {
        x["displayName"]: x
        for x in a._request("GET", base + f"/integrations/{integration}/actions", params={"pageSize": 200}).get("actions", [])
    }
    full = a._request("GET", base + f"/integrations/{integration}/actions/{acts[action]['id']}")
    return {p["displayName"]: (p.get("defaultValue") or "") for p in full.get("parameters") or []}


print("removed:", c.remove_existing(a, [PLAYBOOK]))
intake, net, close = (
    c.SavedBlock(a, n)
    for n in (
        "Cymbal Block Intake and Triage",
        "Cymbal Block Network Block",
        "Cymbal Block Close Out",
    )
)

pb = c.Playbook(
    PLAYBOOK,
    (
        "Cymbal Demoverse 2026. Response to AWS CloudTrail defense evasion, IAM privilege escalation, "
        "KMS/Secrets Manager destruction, and GuardDuty EC2 C2/credential exfiltration in Cymbal Fintech "
        "(AWS account 210987654321). Investigates IAM, GuardDuty, and EC2 state, prompts analyst approval, "
        "then runs simulated IAM user disablement, EC2 forensic snapshot + egress revocation, and firewall blocking."
    ),
    ["Cymbal Fintech"],
    priority=1,
    rule_names=AWS_RULES if live else None,
)

t = pb.action(
    "Tag case",
    "Siemplify",
    "Case Tag",
    {"Tag": "Cymbal AWS Intrusion", "Delimiter": ""},
    skip_on_failure=True,
)
b_intake = pb.block("Intake and triage", intake)

i_iam = pb.action(
    "AWS IAM list policies",
    "AWSIAM",
    "List Policies",
    defaults("AWSIAM", "List Policies"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "PolicyName": "AdministratorAccess",
            "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "AttachedTo": ["arn:aws:iam::210987654321:user/izumi.n"],
        }
    ],
)

i_gd = pb.action(
    "AWS GuardDuty list findings",
    "AWSGuardDuty",
    "List Findings for a Detector",
    defaults("AWSGuardDuty", "List Findings for a Detector"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "DetectorId": "det-cymbal-fintech-210987654321",
            "Findings": [
                "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
                "Backdoor:EC2/C&CActivity.B!DNS",
                "Recon:IAMUser/TorIPCaller",
            ],
        }
    ],
)

i_ec2 = pb.action(
    "AWS EC2 list instances",
    "AWSEC2",
    "List Instances",
    defaults("AWSEC2", "List Instances"),
    mock="True",
    description=SIM,
    mock_json=[
        {
            "InstanceId": "i-0f84a219c3b7e0511",
            "Role": "cymbal-fintech-ci-deployer",
            "PrivateIpAddress": "10.120.30.15",
            "State": "running",
        }
    ],
)

q = pb.question(
    "Approve AWS cloud containment",
    (
        "Approve AWS containment for Cymbal Fintech (account 210987654321)? "
        "Compromised IAM user access will be disabled, a forensic EC2 snapshot taken, EC2 egress revoked, "
        "and attacker IPs blocked on Palo Alto NGFW. Product steps are simulated."
    ),
)

c_iam = pb.action(
    "AWS IAM disable user access",
    "AWSIAM",
    "Disable User Access",
    defaults("AWSIAM", "Disable User Access"),
    mock="True",
    scope="All users",
    description=SIM,
)

c_snap = pb.action(
    "AWS EC2 take forensic snapshot",
    "AWSEC2",
    "Take Snapshot",
    defaults("AWSEC2", "Take Snapshot"),
    mock="True",
    description=SIM,
)

c_egress = pb.action(
    "AWS EC2 revoke security group egress",
    "AWSEC2",
    "Revoke Security Group Egress",
    defaults("AWSEC2", "Revoke Security Group Egress"),
    mock="True",
    description=SIM,
)

b_net = pb.block("Network block (attacker IPs)", net)

aws_rec = pb.action(
    "Record AWS containment and recovery checklist",
    "Siemplify",
    "Add General Insight",
    {
        "Title": "Simulated containment: AWS IAM, EC2 & CloudTrail recovery",
        "Message": (
            "Compromised IAM user access disabled (Cymbal_Fintech_AWSIAM), forensic EC2 snapshot captured and "
            "egress revoked (Cymbal_Fintech_AWSEC2), and external IPs blocked on Palo Alto NGFW. "
            "Cloud Ops manual recovery checklist for account 210987654321: re-enable CloudTrail StartLogging, "
            "cancel KMS ScheduleKeyDeletion, restore S3 Account PublicAccessBlock, and rotate compromised IAM keys."
        ),
        "Triggered By": "Cymbal Demoverse playbook",
    },
    skip_on_failure=True,
)

b_close = pb.block("Close out", close)
no = pb.action(
    "Record containment declined",
    "Siemplify",
    "Case Comment",
    {"Comment": "AWS cloud containment was declined by the analyst. No containment step ran."},
    skip_on_failure=True,
)

pb.chain(t, b_intake, i_iam, i_gd, i_ec2, q)
pb.then(q, c_iam, 1)
pb.then(q, no, 2)
pb.chain(c_iam, c_snap, c_egress, b_net, aws_rec, b_close)

if "--save" in sys.argv:
    print("SAVED", json.dumps(c.save(a, pb)))
else:
    print("DRYRUN payload steps:", len(pb.payload().get("steps", [])))
