#!/usr/bin/env python3
"""Compiles Use Case 25 (M365_ACCOUNT_TAKEOVER) in Cymbal Group HQ.

Adversary-in-the-middle phishing of a People & Legal user, session token replay
from several countries, attacker MFA registration, inbox rule concealment and
external forwarding, SharePoint collection, and an OAuth consent grant for
persistence. 2026 Risk 5 (Stolen Identity & OAuth Tokens) with Risk 2 as a
secondary fit.

Log shapes follow the LogJammer guides for OFFICE_365, AZURE_AD,
AZURE_AD_AUDIT, OFFICE_365_MESSAGETRACE and MICROSOFT_DEFENDER_ENDPOINT. Field
values that Curated Detections match on were confirmed by dry-run parsing on
your-gcp-project-id (see scratch/m365_uc/evaluate.py). Each cycle also carries benign
look-alike activity that should sit below the rule thresholds.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import random

PROTO_DIR = "."
USE_CASE = "M365_ACCOUNT_TAKEOVER"

TENANT_NAME = "cymbalgroup.onmicrosoft.com"
SP_HOST = "cymbalgroup.sharepoint.com"
APP_EXO = "00000002-0000-0ff1-ce00-000000000000"
APP_SPO = "00000003-0000-0ff1-ce00-000000000000"
APP_GRAPH = "00000003-0000-0000-c000-000000000000"
APP_OFFICEHOME = "89bee630-d373-422a-9744-8de808ac6330"
APP_MYSIGNINS = "19db86c3-b2b9-44cc-b339-36da233a3be2"

UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0"
UA_AXIOS = "axios/1.7.2"
UA_ONEDRIVE = "Microsoft SkyDriveSync 24.201.1006.0005 ship; Windows NT 10.0 (26100)"

COHORT = ["raha.d", "rosario.e", "sasha.f", "tal.g", "taylor.h", "tristan.j", "yuri.k", "alex.b"]
IT_ADMIN = "hao.j"

# Countries below are what your-gcp-project-id geo enrichment returned for each address on 2026-11-16.
ATTACKER_IPS = {
    1: {"aitm": ("185.220.101.64", "DE", "Stuttgart"), "replay": ("185.175.208.12", "BG", "Sofia"),
        "hop": ("115.42.150.180", "SG", "Singapore"), "mfa": ("185.220.101.52", "IR", "Tehran")},
    2: {"aitm": ("185.175.208.12", "BG", "Sofia"), "replay": ("185.220.101.64", "DE", "Stuttgart"),
        "hop": ("185.220.101.47", "IR", "Tehran"), "mfa": ("115.42.150.180", "SG", "Singapore")},
}
PHISH_HOST_IP = {1: "203.0.113.74", 2: "203.0.113.72"}
EXFIL_MAILBOX = {1: "baklavainthebalkans@gmail.com", 2: "cloudysanfrancisco@gmail.com"}
PROJECT = {1: "Halcyon", 2: "Meridian"}
TRAVEL_IP = {1: "198.51.100.42", 2: "198.51.100.43"}


def det_uuid(seed_str: str) -> str:
    h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def det_hex(seed_str: str, n: int) -> str:
    return hashlib.sha256(seed_str.encode("utf-8")).hexdigest()[:n]


TENANT_ID = det_uuid("entra_tenant:" + TENANT_NAME)


def t_o365(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S")
def t_7z(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
def t_7off(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0+00:00"
def t_7(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0"
def t_z(dt): return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def entra_id(uid): return det_uuid(f"entra_user:{uid}")
def puid(uid): return "1003" + det_hex(f"puid:{uid}", 12).upper()
def mailbox_guid(name): return det_uuid(f"exo_mailbox:{name}")


class Cycle:
    def __init__(self, reg, cycle_idx, base_dt):
        self.reg, self.idx, self.t0 = reg, cycle_idx, base_dt
        self.name = f"cycle_{cycle_idx:02d}"
        self.salt = hashlib.sha256(f"{USE_CASE}:{self.name}".encode()).hexdigest()[:6].upper()
        self.rng = random.Random(f"{USE_CASE}:{self.name}")
        self.users, self.ws = reg["users"], reg["workstations"]
        self.victim = self.users["raha.d" if cycle_idx == 1 else "rosario.e"]
        self.victim_ws = self.ws[self.victim["primary_workstation"]]
        self.ev = {k: [] for k in ("OFFICE_365", "AZURE_AD", "AZURE_AD_AUDIT", "OFFICE_365_MESSAGETRACE", "MICROSOFT_DEFENDER_ENDPOINT")}
        self.n = 0
        self.ips = ATTACKER_IPS[cycle_idx]
        self.stolen_session = det_uuid(f"aad_session:stolen:{self.salt}")
        self.app_name = f"{PROJECT[cycle_idx]} Docs Sync"
        self.app_id = det_uuid(f"oauth_app:{self.salt}")
        self.app_sp_id = det_uuid(f"oauth_sp:{self.salt}")
        self.phish_host = f"cymbalgroup-sharepoint-{self.salt.lower()}.my-own-personal-domain.com"

    # ------------------------------------------------------------------ helpers
    def add(self, lt, dt, obj):
        self.ev[lt].append((dt, json.dumps(obj, separators=(",", ":"))))

    def uid(self, tag):
        self.n += 1
        return det_uuid(f"{self.salt}:{tag}:{self.n}")

    def at(self, minutes, seconds=0): return self.t0 + timedelta(minutes=minutes, seconds=seconds, microseconds=self.rng.randrange(1000, 999000))
    def wsip(self, u): return self.ws[u["primary_workstation"]]["ip"]
    def session(self, u): return det_uuid(f"aad_session:{self.salt}:{u['uid']}")

    # ------------------------------------------------------------------ AZURE_AD
    def signin(self, dt, u, ip, cc, city, app_id, app_name, ua=UA_EDGE, interactive=True, risk=None, mfa="token", managed=True, level="none"):
        risk = risk or []
        corr = self.uid("corr")
        if mfa == "push":
            auth = [{"authenticationStepDateTime": t_7off(dt), "authenticationMethod": "Password", "succeeded": True, "authenticationStepResultDetail": "Correct password", "authenticationStepRequirement": "Primary authentication"},
                    {"authenticationStepDateTime": t_7off(dt + timedelta(seconds=14)), "authenticationMethod": "Mobile app notification", "succeeded": True, "authenticationStepResultDetail": "MFA successfully completed", "authenticationStepRequirement": "Multi-factor authentication"}]
            req, detail = "multiFactorAuthentication", "MFA completed in Azure AD"
        else:
            auth = [{"authenticationStepDateTime": t_7off(dt), "authenticationMethod": "Previously satisfied", "succeeded": True, "authenticationStepResultDetail": "MFA requirement satisfied by claim in the token", "authenticationStepRequirement": "Primary authentication"}]
            req, detail = "singleFactorAuthentication", "MFA requirement satisfied by claim in the token"
        dev = {"deviceId": self.ws[u["primary_workstation"]]["asset_uuid"], "displayName": u["primary_workstation"], "operatingSystem": "Windows11", "browser": "Edge 130.0.0", "isCompliant": True, "isManaged": True, "trustType": "Hybrid Azure AD joined"} if managed else {"deviceId": "", "operatingSystem": "Windows10", "browser": "Edge 130.0.0" if ua == UA_EDGE else "Other"}
        props = {"id": self.uid("signin"), "createdDateTime": t_7off(dt), "userDisplayName": u["display_name"], "userPrincipalName": u["email"], "userId": entra_id(u["uid"]),
                 "appId": app_id, "appDisplayName": app_name, "ipAddress": ip, "clientAppUsed": "Browser" if interactive else "Mobile Apps and Desktop clients", "userAgent": ua,
                 "correlationId": corr, "conditionalAccessStatus": "success", "isInteractive": interactive, "riskDetail": "none", "riskLevelAggregated": level, "riskLevelDuringSignIn": level,
                 "riskState": "atRisk" if risk else "none", "riskEventTypes": risk, "riskEventTypes_v2": risk, "resourceDisplayName": app_name, "resourceId": app_id,
                 "status": {"errorCode": 0, "additionalDetails": detail}, "deviceDetail": dev,
                 "location": {"city": city, "state": "", "countryOrRegion": cc}, "authenticationRequirement": req, "authenticationDetails": auth,
                 "tokenIssuerType": "AzureAD", "userType": "Member"}
        self.add("AZURE_AD", dt, {"time": t_7z(dt), "resourceId": f"/tenants/{TENANT_ID}/providers/Microsoft.aadiam", "operationName": "Sign-in activity", "operationVersion": "1.0",
                                  "category": "SignInLogs" if interactive else "NonInteractiveUserSignInLogs", "tenantId": TENANT_NAME, "resultType": "0", "resultSignature": "None", "durationMs": 0,
                                  "callerIpAddress": ip, "correlationId": corr, "identity": u["display_name"], "Level": 4, "location": cc, "properties": props})

    # ------------------------------------------------------------------ AZURE_AD_AUDIT
    def audit(self, dt, op, category, service, actor, ip, targets, reason="", optype="Update", details=None, ua=UA_EDGE):
        corr = self.uid("acorr")
        props = {"id": f"Directory_{self.uid('audit')}_{det_hex(self.salt + str(self.n), 5).upper()}_{self.rng.randrange(10000000, 99999999)}", "category": category, "correlationId": corr,
                 "result": "success", "resultReason": reason, "activityDisplayName": op, "activityDateTime": t_7off(dt), "loggedByService": service, "operationType": optype, "userAgent": ua,
                 "initiatedBy": {"user": {"id": entra_id(actor["uid"]), "displayName": None, "userPrincipalName": actor["email"], "ipAddress": ip, "roles": []}},
                 "targetResources": targets, "additionalDetails": details or [{"key": "User-Agent", "value": ua}]}
        self.add("AZURE_AD_AUDIT", dt, {"time": t_7z(dt), "resourceId": f"/tenants/{TENANT_ID}/providers/Microsoft.aadiam", "operationName": op, "operationVersion": "1.0", "category": "AuditLogs",
                                        "tenantId": TENANT_NAME, "resultSignature": "None", "resultDescription": reason, "durationMs": 0, "callerIpAddress": ip, "correlationId": corr, "Level": 4, "properties": props})

    def t_user(self, u, mods=None):
        return [{"id": entra_id(u["uid"]), "displayName": u["display_name"], "type": "User", "userPrincipalName": u["email"], "modifiedProperties": mods or [], "administrativeUnits": []}]

    def t_sp(self, sp_id, name, app_id, mods):
        return [{"id": sp_id, "displayName": name, "type": "ServicePrincipal", "modifiedProperties": mods + [{"displayName": "TargetId.ServicePrincipalNames", "oldValue": None, "newValue": json.dumps(app_id)}], "administrativeUnits": []}]

    # ------------------------------------------------------------------ OFFICE_365
    def o365_base(self, dt, op, rtype, workload, u, **kw):
        o = {"CreationTime": t_o365(dt), "Id": self.uid("ual"), "Operation": op, "OrganizationId": TENANT_ID, "RecordType": rtype, "UserType": 0, "Version": 1, "Workload": workload, "UserId": u["email"]}
        o.update(kw)
        return o

    def o365_login(self, dt, u, ip, ua=UA_EDGE, session=None, app=APP_EXO, managed=True):
        dev = [{"Name": "OS", "Value": "Windows11" if managed else "Windows10"}, {"Name": "BrowserType", "Value": "Edge" if ua == UA_EDGE else "Other"}, {"Name": "IsCompliantAndManaged", "Value": "True" if managed else "False"}, {"Name": "SessionId", "Value": session or self.session(u)}]
        if managed:
            dev[0:0] = [{"Name": "Id", "Value": self.ws[u["primary_workstation"]]["asset_uuid"]}, {"Name": "DisplayName", "Value": u["primary_workstation"]}]
        self.add("OFFICE_365", dt, self.o365_base(dt, "UserLoggedIn", 15, "AzureActiveDirectory", u, ResultStatus="Success", UserKey=entra_id(u["uid"]), ClientIP=ip, ObjectId=app, AzureActiveDirectoryEventType=1,
                 ExtendedProperties=[{"Name": "ResultStatusDetail", "Value": "Success"}, {"Name": "UserAgent", "Value": ua}, {"Name": "RequestType", "Value": "OAuth2:Authorize" if ua == UA_EDGE else "OAuth2:Token"}], ModifiedProperties=[],
                 Actor=[{"ID": entra_id(u["uid"]), "Type": 0}, {"ID": u["email"], "Type": 5}], ActorContextId=TENANT_ID, ActorIpAddress=ip, InterSystemsId=self.uid("isys"), IntraSystemId=self.uid("intra"), SupportTicketId="",
                 Target=[{"ID": app, "Type": 0}], TargetContextId=TENANT_ID, ApplicationId=app, DeviceProperties=dev, ErrorNumber="0"))

    def o365_exo_admin(self, dt, op, u, ip, session, rule_name, params):
        self.add("OFFICE_365", dt, self.o365_base(dt, op, 1, "Exchange", u, ResultStatus="True", UserKey=puid(u["uid"]), UserType=2, ClientIP=f"{ip}:{self.rng.randrange(20000, 60000)}",
                 ObjectId=f"NAMPR11A001.PROD.OUTLOOK.COM/Microsoft Exchange Hosted Organizations/{TENANT_NAME}/{u['uid']}\\{rule_name}", AppId=APP_EXO, AppPoolName="MSExchangeOWAAppPool", ClientAppId="", ExternalAccess=False,
                 OrganizationName=TENANT_NAME, OriginatingServer="BN8PR11MB3001 (15.20.8158.013)", Parameters=[{"Name": "AlwaysDeleteOutlookRulesBlob", "Value": "False"}, {"Name": "Force", "Value": "False"}] + [{"Name": k, "Value": v} for k, v in params] + [{"Name": "Name", "Value": rule_name}],
                 RequestId=self.uid("req"), SessionId=session))

    def exo_common(self, u, ip, session, owner=None, owner_sid=None, client="Client=OWA;Action=ViaProxy", app=APP_EXO, client_app=None, logon=0):
        owner = owner or u["email"]
        c = {"ResultStatus": "Succeeded", "UserKey": puid(u["uid"]), "ClientIP": ip, "ClientIPAddress": ip, "ClientInfoString": client, "AppId": app, "ExternalAccess": False, "InternalLogonType": 0, "LogonType": logon,
             "LogonUserSid": u["ad_sid"], "MailboxGuid": mailbox_guid(owner), "MailboxOwnerSid": owner_sid or u["ad_sid"], "MailboxOwnerUPN": owner, "OrganizationName": TENANT_NAME,
             "OriginatingServer": "BN8PR11MB3001 (15.20.8158.013)", "SessionId": session}
        if client_app: c["ClientAppId"] = client_app
        return c

    def o365_delete(self, dt, op, u, ip, session, subject, client="Client=OWA;Action=ViaProxy"):
        fid, iid = "LgAAAAC" + det_hex(u["uid"] + "inbox", 20), "RgAAAAC" + det_hex(self.uid("item"), 24)
        self.add("OFFICE_365", dt, self.o365_base(dt, op, 3, "Exchange", u, **self.exo_common(u, ip, session, client=client),
                 AffectedItems=[{"Attachments": "", "Id": iid, "InternetMessageId": f"<{det_hex(self.uid('mid'), 24)}@namprd11.prod.outlook.com>", "ParentFolder": {"Id": fid, "Path": "\\Inbox"}, "Subject": subject}],
                 CrossMailboxOperation=False, Folder={"Id": fid, "Path": "\\Inbox"}))

    def o365_mailitems(self, dt, u, ip, session, owner=None, owner_sid=None, client="Client=OWA;Action=ViaProxy", app=APP_EXO, client_app=None, logon=0, count=1):
        owner_ = owner or u["email"]
        self.add("OFFICE_365", dt, self.o365_base(dt, "MailItemsAccessed", 50, "Exchange", u, **self.exo_common(u, ip, session, owner, owner_sid, client, app, client_app, logon),
                 OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}, {"Name": "IsThrottled", "Value": "False"}],
                 Folders=[{"FolderItems": [{"InternetMessageId": f"<{det_hex(self.uid('mid'), 24)}@namprd11.prod.outlook.com>", "SizeInBytes": self.rng.randrange(9000, 240000)} for _ in range(count)], "Id": "LgAAAAC" + det_hex(owner_ + "inbox", 20), "Path": "\\Inbox"}], OperationCount=count))

    def o365_send(self, dt, u, ip, session, subject, client="Client=OWA;Action=ViaProxy"):
        self.add("OFFICE_365", dt, self.o365_base(dt, "Send", 2, "Exchange", u, **self.exo_common(u, ip, session, client=client),
                 Item={"Id": "RgAAAAC" + det_hex(self.uid("item"), 24), "InternetMessageId": f"<{det_hex(self.uid('mid'), 24)}@namprd11.prod.outlook.com>", "ParentFolder": {"Id": "LgAAAAC" + det_hex(u["uid"] + "sent", 20), "Path": "\\Sent Items"}, "SizeInBytes": self.rng.randrange(18000, 90000), "Subject": subject}))

    def o365_sp(self, dt, op, u, ip, ua, session, site, folder=None, fname=None, managed=True, workload="SharePoint", query=None):
        site_url = f"https://{SP_HOST}/sites/{site}/"
        o = self.o365_base(dt, op, 6 if fname else 4, workload, u, UserKey=f"i:0h.f|membership|{u['email']}", ClientIP=ip, CorrelationId=self.uid("spcorr"), EventSource="SharePoint",
                           Site=det_uuid(f"sp_site:{site}"), UserAgent=ua, WebId=det_uuid(f"sp_web:{site}"), SiteUrl=site_url,
                           AppAccessContext={"AADSessionId": session, "CorrelationId": self.uid("aac"), "UniqueTokenId": det_hex(session + ua, 22)})
        if fname:
            ext = fname.rsplit(".", 1)[1]
            o.update(ItemType="File", ObjectId=f"{site_url}{folder}/{fname}", ListId=det_uuid(f"sp_list:{site}:{folder.split('/')[0]}"), ListItemUniqueId=det_uuid(f"sp_item:{site}:{folder}:{fname}"),
                     SourceFileExtension=ext, SourceFileName=fname, SourceRelativeUrl=folder, DeviceDisplayName=u["primary_workstation"] if managed else ip, IsManagedDevice=managed, HighPriorityMediaProcessing=False)
        else:
            o.update(ItemType="Site", ObjectId=site_url.rstrip("/"), SearchQueryText=query, ScenarioName="SPHomeWeb", QuerySource="SearchBox")
        self.add("OFFICE_365", dt, o)

    # ------------------------------------------------------------------ message trace and Defender
    def trace(self, dt, sender, rcpt, subject, from_ip, status="Delivered", size=None):
        self.n += 1
        self.add("OFFICE_365_MESSAGETRACE", dt, {"Organization": TENANT_NAME, "MessageId": f"<{det_hex(self.uid('mt'), 24)}@{sender.split('@')[1]}>", "Received": t_7(dt), "SenderAddress": sender, "RecipientAddress": rcpt,
                 "Subject": subject, "Status": status, "ToIP": None, "FromIP": from_ip, "Size": size or self.rng.randrange(14000, 190000), "MessageTraceId": self.uid("mtid"),
                 "StartDate": t_z(dt - timedelta(minutes=5)), "EndDate": t_z(dt + timedelta(minutes=5)), "Index": 20000 + self.n})

    def mde(self, dt, category, u, ws, props):
        acct = {"InitiatingProcessAccountSid": u["ad_sid"], "InitiatingProcessAccountDomain": "CYMBAL", "InitiatingProcessAccountName": u["ad_samaccountname"], "InitiatingProcessAccountUpn": u["email"],
                "InitiatingProcessAccountObjectId": entra_id(u["uid"]), "InitiatingProcessIntegrityLevel": "Medium", "InitiatingProcessTokenElevation": "TokenElevationTypeLimited"}
        p = dict(props); p.update(acct)
        p.update({"DeviceId": det_hex("mde_device:" + ws["hostname"], 40), "AppGuardContainerId": "", "MachineGroup": "Cymbal HQ Workstations", "Timestamp": t_7z(dt), "DeviceName": ws["fqdn"], "ReportId": 400000 + self.n})
        self.n += 1
        self.add("MICROSOFT_DEFENDER_ENDPOINT", dt, {"time": t_7z(dt + timedelta(seconds=40)), "tenantId": TENANT_ID, "operationName": "Publish", "category": f"AdvancedHunting-{category}", "properties": p})

    def mde_net(self, dt, u, ws, proc, cmd, url, rip, parent="explorer.exe"):
        folder = {"msedge.exe": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "OUTLOOK.EXE": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "ms-teams.exe": "C:\\Program Files\\WindowsApps\\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\\ms-teams.exe", "OneDrive.exe": "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe"}[proc]
        self.mde(dt, "DeviceNetworkEvents", u, ws, {"RemotePort": 443, "RemoteIP": rip, "Protocol": "TcpV4", "LocalIP": ws["ip"], "LocalPort": self.rng.randrange(49200, 65000), "RemoteUrl": url, "LocalIPType": "Private", "RemoteIPType": "Public",
                 "AdditionalFields": "{}", "ActionType": "ConnectionSuccess", "InitiatingProcessFolderPath": folder, "InitiatingProcessFileSize": 4180480, "InitiatingProcessMD5": det_hex("md5:" + proc, 32), "InitiatingProcessSHA256": det_hex("sha256:" + proc, 64),
                 "InitiatingProcessSHA1": det_hex("sha1:" + proc, 40), "InitiatingProcessCreationTime": t_7z(dt - timedelta(minutes=3)), "InitiatingProcessId": 4000 + (int(det_hex(proc + ws["hostname"], 4), 16) % 9000), "InitiatingProcessFileName": proc,
                 "InitiatingProcessCommandLine": cmd, "InitiatingProcessParentCreationTime": t_7z(dt - timedelta(hours=2)), "InitiatingProcessParentId": 1488, "InitiatingProcessParentFileName": parent})

    # ------------------------------------------------------------------ story
    def baseline(self):
        r, U = self.rng, self.users
        subjects = ["Q4 headcount plan review", "Updated NDA template for vendor onboarding", "Benefits open enrollment reminder", "Board committee pre-read", "Outside counsel invoice for October", "Policy acknowledgement due Friday",
                    "Offer letter approval needed", "Litigation hold notice refresh", "Performance cycle calibration notes", "Records retention schedule update"]
        sp_files = [("PeopleLegal", "Shared Documents/Policies", "Employee_Handbook_2026.pdf"), ("PeopleLegal", "Shared Documents/Policies", "Code_of_Conduct_v7.docx"), ("PeopleLegal", "Shared Documents/Templates", "Mutual_NDA_Template.docx"),
                    ("PeopleLegal", "Shared Documents/Templates", "Offer_Letter_Template.docx"), ("PeopleLegal", "Shared Documents/HR", "Open_Enrollment_FAQ.pdf"), ("PeopleLegal", "Shared Documents/Board", "Q4_Committee_Calendar.xlsx")]
        for uid in COHORT:
            u = U[uid]
            ip, sess = self.wsip(u), self.session(u)
            start = r.randrange(-85, -20)
            self.signin(self.at(start), u, ip, "US", "Minneapolis" if u["office"] == "US-MSP" else "New York", APP_OFFICEHOME, "OfficeHome", mfa="push")
            self.o365_login(self.at(start, 20), u, ip, app=APP_OFFICEHOME)
            for k in range(4):
                m = start + 5 + r.randrange(0, 150)
                app, name = r.choice([(APP_EXO, "Office 365 Exchange Online"), (APP_SPO, "Office 365 SharePoint Online"), ("1fec8e78-bce4-4aaf-abb1-a8453115061f", "Microsoft Teams")])
                self.signin(self.at(m), u, ip, "US", "Minneapolis" if u["office"] == "US-MSP" else "New York", app, name, interactive=False)
                if k < 2: self.o365_login(self.at(m, 9), u, ip, app=app)
            for _ in range(7):
                site, folder, fname = r.choice(sp_files)
                self.o365_sp(self.at(start + 6 + r.randrange(0, 150)), r.choice(["FileAccessed", "FileAccessed", "FilePreviewed", "FileModified"]), u, ip, UA_EDGE, sess, site, folder, fname)
            for _ in range(3):
                self.o365_mailitems(self.at(start + 4 + r.randrange(0, 150)), u, ip, sess, client="Client=OutlookService;Outlook-Android/2.0;", count=r.randrange(1, 4))
            self.o365_send(self.at(start + 10 + r.randrange(0, 140)), u, ip, sess, r.choice(subjects))
            for _ in range(3):
                sender = r.choice([U[x]["email"] for x in COHORT if x != uid] + ["notifications@altostrat.com", "billing@altostrat.com", "newsletter@example.org"])
                self.trace(self.at(start + r.randrange(0, 160)), sender, u["email"], r.choice(subjects), "10.100.20.25" if sender.endswith("cymbalgroup.com") else "198.51.100.11")
        # Directory housekeeping by IT
        adm = U[IT_ADMIN]
        for k, uid in enumerate(["sasha.f", "taylor.h", "tristan.j", "alex.b"]):
            self.audit(self.at(-70 + k * 31), "Update user", "UserManagement", "Core Directory", adm, self.wsip(adm), self.t_user(U[uid], [{"displayName": "Department", "oldValue": "[\"People and Legal\"]", "newValue": "[\"People & Legal\"]"}, {"displayName": "Included Updated Properties", "oldValue": None, "newValue": "\"Department\""}]))
            self.audit(self.at(-68 + k * 31), "Add member to group", "GroupManagement", "Core Directory", adm, self.wsip(adm), self.t_user(U[uid], [{"displayName": "Group.DisplayName", "oldValue": None, "newValue": "\"SG-PeopleLegal-SharePoint-Members\""}]), optype="Assign")
        # Ordinary deletes in the victim mailbox and a colleague's
        for k, (uid, subj) in enumerate([(self.victim["uid"], "Lunch and learn: records retention"), ("tal.g", "Your weekly digest"), ("alex.b", "Reminder: update your security questions for the benefits portal")]):
            u = U[uid]
            self.o365_delete(self.at(-40 + k * 12), "MoveToDeletedItems", u, self.wsip(u), self.session(u), subj)
        # Victim workstation background
        v, vws = self.victim, self.victim_ws
        for k in range(14):
            proc, cmd, url, rip = r.choice([("OUTLOOK.EXE", "\"OUTLOOK.EXE\"", "outlook.office365.com", "52.96.165.18"), ("ms-teams.exe", "\"ms-teams.exe\" msteams:system-initiated", "teams.microsoft.com", "52.113.194.132"),
                                           ("msedge.exe", "\"msedge.exe\" --profile-directory=Default", f"{SP_HOST}", "13.107.136.10"), ("OneDrive.exe", "\"OneDrive.exe\" /background", "cymbalgroup-my.sharepoint.com", "13.107.138.10")])
            self.mde_net(self.at(-80 + k * 11 + r.randrange(0, 5)), v, vws, proc, cmd, url, rip)

    def lookalikes(self):
        U, r = self.users, self.rng
        # 1. Travelling colleague: foreign sign-in on the managed laptop, no risk raised, no MFA change.
        trav = U["tal.g" if self.victim["uid"] != "tal.g" else "tristan.j"]
        tip = TRAVEL_IP[self.idx]
        self.signin(self.at(-15), trav, tip, "GB", "London", APP_OFFICEHOME, "OfficeHome", mfa="push")
        self.o365_login(self.at(-15, 25), trav, tip, app=APP_OFFICEHOME)
        self.signin(self.at(-9), trav, tip, "GB", "London", APP_EXO, "Office 365 Exchange Online", interactive=False)
        self.signin(self.at(31), trav, tip, "GB", "London", APP_SPO, "Office 365 SharePoint Online", interactive=False)
        self.o365_sp(self.at(33), "FileAccessed", trav, tip, UA_EDGE, self.session(trav), "PeopleLegal", "Shared Documents/Templates", "Mutual_NDA_Template.docx")
        # 2. Sanctioned admin consent by IT.
        adm = U[IT_ADMIN]
        sp_id, app_id, name = det_uuid("oauth_sp:sanctioned-clm"), det_uuid("oauth_app:sanctioned-clm"), "Cymbal Contract Lifecycle Connector"
        cons = [("ConsentContext.IsAdminConsent", "True"), ("ConsentContext.IsAppOnly", "False"), ("ConsentContext.OnBehalfOfAll", "True"), ("ConsentContext.Tags", "WindowsAzureActiveDirectoryIntegratedApp"),
                ("ConsentAction.Permissions", f"[] => [[Id: {det_hex('grant-clm', 22)}, ClientId: {sp_id}, PrincipalId: , ResourceId: {det_uuid('sp:graph')}, ConsentType: AllPrincipals, Scope: Sites.Read.All User.Read, CreatedDateTime: , LastModifiedDateTime ]];")]
        self.audit(self.at(22), "Consent to application", "ApplicationManagement", "Core Directory", adm, self.wsip(adm), self.t_sp(sp_id, name, app_id, [{"displayName": k, "oldValue": None, "newValue": json.dumps(v)} for k, v in cons]), optype="Assign")
        # 3. Ordinary inbox rules: one files newsletters, one forwards to a colleague inside the company.
        a, b = U["sasha.f"], U["taylor.h"]
        self.o365_exo_admin(self.at(-28), "New-InboxRule", a, self.wsip(a), self.session(a), "Newsletters", [("From", "newsletter@example.org"), ("MoveToFolder", "Newsletters"), ("StopProcessingRules", "True")])
        self.o365_exo_admin(self.at(12), "New-InboxRule", b, self.wsip(b), self.session(b), "Cover while on leave", [("SubjectOrBodyContainsWords", "contract review"), ("ForwardTo", U["tristan.j"]["email"]), ("StopProcessingRules", "False")])
        # 4. Sync burst: 42 downloads, two file types, one session, managed device.
        y = U["yuri.k"]
        for k in range(42):
            fname = f"Case_File_{2026000 + k}.{'pdf' if k % 3 else 'docx'}"
            self.o365_sp(self.at(40, k * 5), "FileDownloaded", y, self.wsip(y), UA_ONEDRIVE, self.session(y), "PeopleLegal", "Shared Documents/HR/Closed Cases 2025", fname)

    def attack(self):
        v, vws, r, U = self.victim, self.victim_ws, self.rng, self.users
        S, ips, proj = self.stolen_session, self.ips, PROJECT[self.idx]
        # Stage 1: phish, click, proxied sign-in, token replay.
        lure = f"{proj} data room: document shared with you"
        self.trace(self.at(0), f"sharepoint-noreply@{self.phish_host.split('.', 1)[1]}", v["email"], lure, PHISH_HOST_IP[self.idx], size=38211)
        self.o365_mailitems(self.at(5, 10), v, vws["ip"], self.session(v), client="Client=MSExchangeRPC")
        url = f"https://{self.phish_host}/sites/dataroom/_layouts/15/guestaccess.aspx?share={det_hex(self.salt + 'share', 20)}"
        self.mde(self.at(6), "DeviceProcessEvents", v, vws, {"ProcessIntegrityLevel": "Medium", "AccountSid": v["ad_sid"], "LogonId": 1489201, "AccountName": v["ad_samaccountname"], "AccountDomain": "CYMBAL", "AccountUpn": v["email"], "AccountObjectId": entra_id(v["uid"]),
                 "ProcessTokenElevation": "TokenElevationTypeLimited", "ProcessCreationTime": t_7z(self.at(6)), "ProcessId": 11824, "FileName": "msedge.exe", "ProcessCommandLine": f"\"msedge.exe\" --single-argument {url}",
                 "FolderPath": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "FileSize": 4180480, "MD5": det_hex("md5:msedge.exe", 32), "SHA256": det_hex("sha256:msedge.exe", 64), "SHA1": det_hex("sha1:msedge.exe", 40), "AdditionalFields": None,
                 "InitiatingProcessFolderPath": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "InitiatingProcessFileSize": 44152320, "InitiatingProcessMD5": det_hex("md5:OUTLOOK.EXE", 32), "InitiatingProcessSHA256": det_hex("sha256:OUTLOOK.EXE", 64),
                 "InitiatingProcessSHA1": det_hex("sha1:OUTLOOK.EXE", 40), "InitiatingProcessLogonId": 1489201, "InitiatingProcessCreationTime": t_7z(self.at(-95)), "InitiatingProcessId": 7716, "InitiatingProcessFileName": "OUTLOOK.EXE",
                 "InitiatingProcessCommandLine": "\"OUTLOOK.EXE\"", "InitiatingProcessParentCreationTime": t_7z(self.at(-100)), "InitiatingProcessParentId": 1488, "InitiatingProcessParentFileName": "explorer.exe", "ActionType": "ProcessCreated"})
        for k in range(4):
            self.mde_net(self.at(6, 3 + k * 9), v, vws, "msedge.exe", f"\"msedge.exe\" --single-argument {url}", f"https://{self.phish_host}", PHISH_HOST_IP[self.idx], parent="OUTLOOK.EXE")
        ip, cc, city = ips["aitm"]
        self.signin(self.at(7), v, ip, cc, city, APP_OFFICEHOME, "OfficeHome", mfa="push", managed=False)
        self.o365_login(self.at(7, 22), v, ip, session=S, app=APP_OFFICEHOME, managed=False)
        ip, cc, city = ips["replay"]
        self.signin(self.at(9), v, ip, cc, city, APP_EXO, "Office 365 Exchange Online", ua=UA_AXIOS, interactive=False, risk=["anomalousToken"], managed=False, level="high")
        self.o365_login(self.at(9, 12), v, ip, ua=UA_AXIOS, session=S, app=APP_EXO, managed=False)
        self.o365_mailitems(self.at(10), v, ip, S, client="Client=REST;Client=RESTSystem;;", count=6)
        ip, cc, city = ips["hop"]
        self.signin(self.at(12), v, ip, cc, city, APP_SPO, "Office 365 SharePoint Online", ua=UA_AXIOS, interactive=False, risk=["mcasImpossibleTravel"], managed=False, level="medium")
        self.o365_login(self.at(12, 15), v, ip, ua=UA_AXIOS, session=S, app=APP_SPO, managed=False)
        # Stage 2: attacker registers an authenticator.
        ip, cc, city = ips["mfa"]
        self.signin(self.at(14), v, ip, cc, city, APP_MYSIGNINS, "My Signins", ua=UA_AXIOS, interactive=False, managed=False)
        self.o365_login(self.at(14, 10), v, ip, ua=UA_AXIOS, session=S, app=APP_MYSIGNINS, managed=False)
        self.audit(self.at(15), "User registered security info", "UserManagement", "Authentication Methods", v, ip, self.t_user(v), reason="User registered Authenticator App with Notification and Code", optype="Add", ua=UA_AXIOS)
        self.audit(self.at(15, 2), "Update user", "UserManagement", "Core Directory", v, ip, self.t_user(v, [{"displayName": "StrongAuthenticationMethod", "oldValue": "[{\"MethodType\":6,\"Default\":true}]", "newValue": "[{\"MethodType\":6,\"Default\":true},{\"MethodType\":7,\"Default\":false}]"},
                   {"displayName": "Included Updated Properties", "oldValue": None, "newValue": "\"StrongAuthenticationMethod\""}, {"displayName": "TargetId.UserType", "oldValue": None, "newValue": "\"Member\""}]), ua=UA_AXIOS)
        self.trace(self.at(15, 30), "msonlineservicesteam@microsoftonline.com", v["email"], "A new security method was added to your account", "198.51.100.12", size=21904)
        # Stage 3: hide in the mailbox. All mailbox and SharePoint work comes from the replay address.
        ip = ips["replay"][0]
        self.o365_exo_admin(self.at(19), "New-InboxRule", v, ip, S, "..", [("SubjectOrBodyContainsWords", "security;password;suspicious;phish;hacked;verify"), ("MoveToFolder", "RSS Feeds"), ("MarkAsRead", "True"), ("StopProcessingRules", "True")])
        self.o365_exo_admin(self.at(20), "New-InboxRule", v, ip, S, ".", [("SubjectOrBodyContainsWords", f"{proj};acquisition;term sheet;settlement;privileged"), ("ForwardTo", EXFIL_MAILBOX[self.idx]), ("StopProcessingRules", "True")])
        self.o365_delete(self.at(21), "HardDelete", v, ip, S, "A new security method was added to your account", client="Client=REST;Client=RESTSystem;;")
        self.o365_delete(self.at(21, 20), "HardDelete", v, ip, S, lure, client="Client=REST;Client=RESTSystem;;")
        # Stage 4: collection.
        for k, q in enumerate([f"Project {proj}", "term sheet", "settlement agreement", "credit card", "payroll export"]):
            self.o365_sp(self.at(25, k * 22), "SearchQueryPerformed", v, ip, UA_AXIOS, S, "PeopleLegal", managed=False, query=q)
        stems = [(f"Shared Documents/MA/Project {proj}", [f"Project_{proj}_Term_Sheet_v{n}.docx" for n in range(1, 7)] + [f"Project_{proj}_Valuation_Model_v{n}.xlsx" for n in range(1, 6)] + [f"Project_{proj}_Board_Briefing_{n}.pptx" for n in range(1, 5)] + [f"Project_{proj}_Signed_NDA_{n}.pdf" for n in range(1, 8)]),
                 ("Shared Documents/Litigation", [f"Settlement_Agreement_Matter_{4400 + n}.pdf" for n in range(10)] + [f"Privileged_Counsel_Memo_{n}.docx" for n in range(1, 9)]),
                 ("Shared Documents/HR/Compensation", [f"Executive_Compensation_FY26_{n}.xlsx" for n in range(1, 7)] + [f"Payroll_Export_2026_{n:02d}.xlsx" for n in range(1, 11)] + [f"Corporate_Card_Holders_{n}.xlsx" for n in range(1, 4)] + [f"Separation_Agreement_{n}.pdf" for n in range(1, 6)])]
        files = [(folder, f) for folder, fl in stems for f in fl]
        self.exfil_files = len(files)
        for k, (folder, f) in enumerate(files):
            self.o365_sp(self.at(30, int(k * 3.4)), "FileDownloaded", v, ip, UA_AXIOS, S, "PeopleLegal", folder, f, managed=False)
        # Stage 5: OAuth consent for durable access, Graph mail reads, internal phishing.
        graph_sp = det_uuid("sp:graph")
        # "Add service principal" is left out: the prebuilt AZURE_AD_AUDIT parser rejects it (SERVICE_MODIFICATION without target.application).
        scope = "Mail.Read Mail.ReadWrite Mail.Send Files.Read.All offline_access"
        self.audit(self.at(38, 2), "Add delegated permission grant", "ApplicationManagement", "Core Directory", v, ip, [{"id": graph_sp, "displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "DelegatedPermissionGrant.Scope", "oldValue": "\"\"", "newValue": json.dumps(scope)}, {"displayName": "DelegatedPermissionGrant.ConsentType", "oldValue": "\"\"", "newValue": "\"Principal\""}, {"displayName": "ServicePrincipal.ObjectID", "oldValue": None, "newValue": json.dumps(self.app_sp_id)}], "administrativeUnits": []}], optype="Add", ua=UA_AXIOS)
        cons = [("ConsentContext.IsAdminConsent", "False"), ("ConsentContext.IsAppOnly", "False"), ("ConsentContext.OnBehalfOfAll", "False"), ("ConsentContext.Tags", "WindowsAzureActiveDirectoryIntegratedApp"),
                ("ConsentAction.Permissions", f"[] => [[Id: {det_hex(self.salt + 'grant', 22)}, ClientId: {self.app_sp_id}, PrincipalId: {entra_id(v['uid'])}, ResourceId: {graph_sp}, ConsentType: Principal, Scope: {scope}, CreatedDateTime: , LastModifiedDateTime ]];")]
        self.audit(self.at(38, 4), "Consent to application", "ApplicationManagement", "Core Directory", v, ip, self.t_sp(self.app_sp_id, self.app_name, self.app_id, [{"displayName": k, "oldValue": None, "newValue": json.dumps(val)} for k, val in cons]), optype="Assign", ua=UA_AXIOS)
        gs = det_uuid(f"aad_session:graph:{self.salt}")
        shared = [("legal@cymbalgroup.com", "S-1-5-21-3104829101-1940281102-884120501-2101"), ("hr-cases@cymbalgroup.com", "S-1-5-21-3104829101-1940281102-884120501-2102")]
        for k in range(5):
            self.o365_mailitems(self.at(41, k * 16), v, ip, gs, client="Client=REST;Client=RESTSystem;;", app=APP_GRAPH, client_app=self.app_id, count=r.randrange(8, 30))
        for k in range(6):
            owner, sid = shared[k % 2]
            self.o365_mailitems(self.at(43, k * 14), v, ip, gs, owner=owner, owner_sid=sid, client="Client=REST;Client=RESTSystem;;", app=APP_GRAPH, client_app=self.app_id, logon=2, count=r.randrange(8, 30))
        phish2 = f"Action needed: review {proj} retention acknowledgement"
        for k, uid in enumerate([x for x in COHORT if x != v["uid"]]):
            self.o365_send(self.at(50, k * 7), v, ip, S, phish2, client="Client=REST;Client=RESTSystem;;")
            self.trace(self.at(50, k * 7 + 2), v["email"], U[uid]["email"], phish2, "10.100.20.25")
        for k, subj in enumerate([f"RE: Project {proj} term sheet redline", "FW: privileged settlement position"]):
            self.trace(self.at(58 + k * 9), "outside.counsel@altostrat.com", v["email"], subj, "198.51.100.11")
            self.trace(self.at(58 + k * 9, 4), v["email"], EXFIL_MAILBOX[self.idx], "FW: " + subj, "10.100.20.25")

    # ------------------------------------------------------------------ output
    def write(self):
        out_dir = os.path.join(PROTO_DIR, "dist", "use_cases", USE_CASE, self.name)
        ev_dir, ent_dir, rules_dir = (os.path.join(out_dir, d) for d in ("EVENTS", "ENTITIES", "rules"))
        for d in (ev_dir, ent_dir, rules_dir): os.makedirs(d, exist_ok=True)
        counts = {}
        for lt, items in self.ev.items():
            items.sort(key=lambda x: x[0])
            with open(os.path.join(ev_dir, f"{lt}.log"), "w", encoding="utf-8") as f:
                f.write("\n".join(line for _, line in items) + "\n")
            counts[lt] = len(items)
        # Entity context: reuse the existing HQ snapshot for the cohort, the IT admin and their laptops.
        uids = set(COHORT) | {IT_ADMIN}
        emails = {self.users[u]["email"] for u in uids}
        hosts = {self.users[u]["primary_workstation"] for u in uids}
        udm_out = []
        with open(os.path.join(PROTO_DIR, "dist", "entity_context", "udm_entity_snapshot.jsonl"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                ent = json.loads(line).get("entity", {})
                if "user" in ent and (set(ent["user"].get("email_addresses", [])) & emails or ent["user"].get("userid") in uids): udm_out.append(line)
                elif "asset" in ent and ent["asset"].get("hostname") in hosts: udm_out.append(line)
        with open(os.path.join(ent_dir, "UDM_ENTITY_CONTEXT.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(udm_out) + "\n")
        # Active Directory context for the same users and laptops, in the format the other HQ use cases replay.
        import compile_use_case_oauth_supply_chain as ctx
        bu_cfg = self.reg["business_units"]["cymbal-hq"]
        ad_lines = []
        for u_id in sorted(uids):
            u = self.users[u_id]
            ad_lines.append(json.dumps(ctx.build_ad_user_record(u, self.users, bu_cfg), separators=(",", ":")))
            ad_lines.append(json.dumps(ctx.build_ad_computer_record(self.ws[u["primary_workstation"]], "-".join(u["ad_sid"].split("-")[:-1]), bu_cfg), separators=(",", ":")))
        with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(ad_lines) + "\n")
        counts["WINDOWS_AD"] = len(ad_lines)
        rules = build_yaral_rules()
        for rname, rtext in rules.items():
            with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
                f.write(rtext)
        v = self.victim
        manifest = {"use_case": USE_CASE, "cycle": self.name, "salt": self.salt, "business_unit": "cymbal-hq", "soar_environment": "Cymbal Group HQ", "siem_namespace": "cymbal-hq",
                    "entra_tenant": TENANT_NAME, "entra_tenant_id": TENANT_ID, "scenario_start_utc": t_z(self.t0),
                    "victim": {"uid": v["uid"], "email": v["email"], "title": v["title"], "entra_object_id": entra_id(v["uid"]), "workstation": self.victim_ws["hostname"], "ip": self.victim_ws["ip"]},
                    "attacker_ips": {k: {"ip": a, "log_country": c, "log_city": city} for k, (a, c, city) in self.ips.items()},
                    "phishing_host": self.phish_host, "phishing_host_ip": PHISH_HOST_IP[self.idx], "stolen_session_id": self.stolen_session,
                    "external_forward_mailbox": EXFIL_MAILBOX[self.idx], "oauth_app_name": self.app_name, "oauth_app_id": self.app_id, "oauth_service_principal_id": self.app_sp_id,
                    "exfil_file_count": self.exfil_files, "benign_lookalikes": ["travelling colleague sign-in from GB", "sanctioned admin consent by IT", "newsletter inbox rule", "internal forwarding inbox rule", "42-file sync burst"],
                    "counts": dict(counts, UDM_ENTITY_CONTEXT=len(udm_out), rules=len(rules))}
        with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest


def _meta(description, severity, tactic, technique, tactic_names):
    return f"""  meta:
    author = "Google Cloud Security (Cymbal Group Prototype)"
    description = "{description}"
    severity = "{severity}"
    priority = "{severity}"
    tactic = "{tactic}"
    technique = "{technique}"
    mitre_attack_tactic = "{tactic_names}"
    mitre_attack_technique = "{technique}"
    soar_environment = "Cymbal Group HQ"
    siem_namespace = "cymbal-hq"
"""


def build_yaral_rules() -> dict[str, str]:
    fwd = 'strings.coalesce($fwd.security_result.rule_labels["ForwardTo"], $fwd.security_result.rule_labels["RedirectTo"], $fwd.security_result.rule_labels["ForwardAsAttachmentTo"], $fwd.security_result.rule_labels["ForwardingSmtpAddress"])'
    r1 = "rule demoverse_m365_token_theft_followed_by_mfa_registration {\n" + _meta(
        "Detects a successful Entra ID sign-in that Identity Protection flagged for an anomalous token, followed within 30 minutes by a new MFA method registered on the same account. The pattern is typical of session token theft through an adversary-in-the-middle phishing page.",
        "High", "TA0006, TA0003", "T1539, T1550.004, T1556.006", "Credential Access, Persistence") + """
  events:
    $signin.metadata.log_type = "AZURE_AD"
    $signin.metadata.event_type = "USER_LOGIN"
    $signin.security_result.action = "ALLOW"
    $signin.security_result.detection_fields["riskEventTypes_0"] = /anomalousToken/ nocase
    $signin.target.user.product_object_id = $user_object_id

    $mfa.metadata.log_type = "AZURE_AD_AUDIT"
    $mfa.metadata.product_event_type = "User registered security info"
    $mfa.security_result.action = "ALLOW"
    $mfa.target.user.product_object_id = $user_object_id
    $signin.metadata.event_timestamp.seconds <= $mfa.metadata.event_timestamp.seconds

  match:
    $user_object_id over 30m

  outcome:
    $risk_score = max(85)
    $victim_email = array_distinct($signin.target.user.email_addresses)
    $token_replay_ips = array_distinct($signin.principal.ip)
    $mfa_registration_ips = array_distinct($mfa.principal.ip)
    $mfa_method = array_distinct($mfa.security_result.description)

  condition:
    $signin and $mfa
}
"""
    r2 = "rule demoverse_m365_inbox_rule_concealment_and_external_forwarding {\n" + _meta(
        "Detects a mailbox that gains both a concealment inbox rule, which moves or deletes mail, and an inbox rule that forwards mail outside Cymbal Group within 30 minutes. Attackers pair these after an account takeover to hide warnings and siphon mail.",
        "High", "TA0005, TA0009", "T1564.008, T1114.003", "Stealth, Collection") + f"""
  events:
    $hide.metadata.log_type = "OFFICE_365"
    $hide.metadata.product_event_type = /^(New|Set)-InboxRule$/
    (
      $hide.security_result.rule_labels["MoveToFolder"] = /^(RSS|Conversation History|Archive|Junk|Deleted)/ nocase or
      $hide.security_result.rule_labels["DeleteMessage"] = "True"
    )
    $hide.principal.user.userid = $mailbox_user

    $fwd.metadata.log_type = "OFFICE_365"
    $fwd.metadata.product_event_type = /^(New|Set)-InboxRule$/
    re.regex({fwd}, `@`)
    not re.regex({fwd}, `(?i)@(cymbalgroup\\.com|cymbal\\.dev)`)
    $fwd.principal.user.userid = $mailbox_user

  match:
    $mailbox_user over 30m

  outcome:
    $risk_score = max(80)
    $forwarding_target = array_distinct({fwd})
    $hiding_folder = array_distinct($hide.security_result.rule_labels["MoveToFolder"])
    $source_ips = array_distinct($fwd.principal.ip)

  condition:
    $hide and $fwd
}}
"""
    r3 = "rule demoverse_m365_account_takeover_to_sharepoint_exfil {\n" + _meta(
        "Composite detection for a Microsoft 365 account takeover. Ties an anomalous token sign-in, a new MFA method, and a bulk SharePoint download of 25 or more files to one user within 45 minutes.",
        "Critical", "TA0006, TA0003, TA0009", "T1539, T1556.006, T1213.002", "Credential Access, Persistence, Collection") + """
  events:
    $signin.metadata.log_type = "AZURE_AD"
    $signin.metadata.event_type = "USER_LOGIN"
    $signin.security_result.action = "ALLOW"
    $signin.security_result.detection_fields["riskEventTypes_0"] = /anomalousToken/ nocase
    $signin.target.user.email_addresses = $victim_email

    $mfa.metadata.log_type = "AZURE_AD_AUDIT"
    $mfa.metadata.product_event_type = "User registered security info"
    $mfa.security_result.action = "ALLOW"
    $mfa.target.user.userid = $victim_email
    $signin.metadata.event_timestamp.seconds <= $mfa.metadata.event_timestamp.seconds

    $dl.metadata.log_type = "OFFICE_365"
    $dl.metadata.product_event_type = "FileDownloaded"
    $dl.target.application = "SharePoint"
    $dl.principal.user.userid = $victim_email
    $signin.metadata.event_timestamp.seconds <= $dl.metadata.event_timestamp.seconds

  match:
    $victim_email over 45m

  outcome:
    $risk_score = max(95)
    $downloaded_file_count = count_distinct($dl.target.url)
    $download_ips = array_distinct($dl.principal.ip)
    $token_replay_ips = array_distinct($signin.principal.ip)
    $mfa_method = array_distinct($mfa.security_result.description)

  condition:
    $signin and $mfa and $dl and $downloaded_file_count >= 25
}
"""
    return {"demoverse_m365_token_theft_followed_by_mfa_registration.yaral": r1,
            "demoverse_m365_inbox_rule_concealment_and_external_forwarding.yaral": r2,
            "demoverse_m365_account_takeover_to_sharepoint_exfil.yaral": r3}


def compile_cycle(reg, cycle_idx, base_dt):
    c = Cycle(reg, cycle_idx, base_dt)
    c.baseline()
    c.lookalikes()
    c.attack()
    return c.write()


def main() -> None:
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    m1 = compile_cycle(reg, 1, datetime(2026, 11, 10, 15, 0, 0, tzinfo=timezone.utc))
    m2 = compile_cycle(reg, 2, datetime(2026, 11, 16, 15, 0, 0, tzinfo=timezone.utc))
    print(json.dumps({"cycle_01": m1, "cycle_02": m2}, indent=2))


if __name__ == "__main__":
    main()
