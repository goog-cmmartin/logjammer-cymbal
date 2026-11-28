#!/usr/bin/env python3
"""Compiles Use Case 28 (SAAS_DATA_THEFT_SALESFORCE_SLACK) in Cymbal Group HQ.

A vishing call gets a partnerships user to approve access. The attacker rides
the Okta session from an anonymising address into Salesforce, authorises a data
loader style connected app, bulk exports core objects through the API, then
signs in to Slack and downloads files in bulk. No endpoint is touched. 2026
Risk 5, with Risks 6 and 2 as secondary fits.

Log shapes follow the LogJammer guides for OKTA, SALESFORCE and SLACK_AUDIT.
The Salesforce and Slack mappings were confirmed by ingesting labelled test
lines into your-gcp-project-id (scratch/saas_uc/ingest_test.py and readback.py). Benign
look-alikes sit below the thresholds of the custom rules.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import random

PROTO_DIR = "."
USE_CASE = "SAAS_DATA_THEFT_SALESFORCE_SLACK"
TEAM = ["kalani.p", "kim.r", "kiran.s", "lee.t", "lucian.v", "luka.w", "mahan.z", "noam.a", "nur.b", "quinn.c"]
VICTIMS = {1: "lucian.v", 2: "luka.w"}
INTEGRATION_USER = {"email": "svc-revenue-sync@cymbalgroup.com", "sf_id": "0055f00000SVCREVSY", "name": "Revenue Sync Integration"}
OFFICE_EGRESS = {"UK-LON": ("198.51.100.42", "London", "England", "United Kingdom", 51.5095, -0.0955), "SG-SIN": ("198.51.100.43", "Singapore", "", "Singapore", 1.2897, 103.8501), "US-MSP": ("198.51.100.11", "Minneapolis", "Minnesota", "United States", 44.98, -93.26)}
HOTEL = ("198.51.100.88", "Lisbon", "Lisbon", "Portugal", 38.7167, -9.1333)
INTEGRATION_IP = "198.51.100.12"
# Countries are what your-gcp-project-id geo enrichment returned for each address on 2026-11-16. Both are Tor exit addresses.
ATTACKER = {1: ("185.220.101.52", "Tehran", "Tehran", "Iran", 35.6944, 51.4215), 2: ("185.220.101.47", "Tehran", "Tehran", "Iran", 35.6944, 51.4215)}
UA_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
UA_ATT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
UA_SLACK = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Slack/4.41.105 Chrome/130.0.6723.118 Electron/33.2.0 Safari/537.36 Sonic Slack_SSB/4.41.105"
SF_ORG, SF_HOST = "00D5f000000CYMB", "cymbalgroup.my.salesforce.com"
APPS = {"Salesforce": "0oa5f1salesforce1d8", "Slack": "0oa5f1slack00001d8", "Okta Dashboard": "0oa1iq0uhh5Zs8eJm1d8"}
OBJECTS = ["Account", "Contact", "Opportunity", "Case", "Lead"]
PUBLIC_CHANNELS = ["partnerships-deals", "partnerships-contracts", "customer-escalations", "pricing-approvals", "legal-requests", "sales-enablement", "finance-billing", "it-helpdesk"]


def det_hex(seed, n): return hashlib.sha256(seed.encode()).hexdigest()[:n]
def det_uuid(seed):
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"
def iso(dt): return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
def sf_id(uid): return "0055f00000" + det_hex("sf_user:" + uid, 8).upper()
def slack_id(uid): return "U0" + det_hex("slack_user:" + uid, 9).upper()


class Cycle:
    def __init__(self, reg, idx, t0):
        self.reg, self.idx, self.t0 = reg, idx, t0
        self.name = f"cycle_{idx:02d}"
        self.salt = hashlib.sha256(f"{USE_CASE}:{self.name}".encode()).hexdigest()[:6].upper()
        self.rng = random.Random(f"{USE_CASE}:{self.name}")
        self.users = reg["users"]
        self.victim = self.users[VICTIMS[idx]]
        self.ev = {"OKTA": [], "SALESFORCE": [], "SLACK_AUDIT": []}
        self.n = 0
        self.att = ATTACKER[idx]
        self.app_name = f"Data Loader Sync {self.salt[:3]}"
        self.app_id = "0H45f00000" + det_hex("sf_app:" + self.salt, 8).upper()

    def at(self, minutes, seconds=0): return self.t0 + timedelta(minutes=minutes, seconds=seconds, milliseconds=self.rng.randrange(0, 999))
    def seq(self):
        self.n += 1
        return self.n
    def net(self, u): return OFFICE_EGRESS[u["office"]]
    def add(self, lt, dt, o): self.ev[lt].append((dt, json.dumps(o, separators=(",", ":"))))

    # ------------------------------------------------------------------ Okta
    def okta(self, dt, event_type, legacy, message, u, net, ua, targets, result="SUCCESS", reason=None, proxy=False, behaviors=None, uri="/api/v1/authn", session=None, dthash=None, extra_debug=None, severity="INFO", os_name="Windows 10", browser="CHROME", as_org="colt technology services group limited", as_num=8220):
        ip, city, state, country, lat, lon = net
        geo = {"city": city, "state": state, "country": country, "postalCode": "", "geolocation": {"lat": lat, "lon": lon}}
        debug = {"requestId": det_hex(f"req:{self.salt}:{self.seq()}", 27), "dtHash": dthash or det_hex(f"dt:{u['uid']}:{ip}", 64), "requestUri": uri, "threatSuspected": "false", "url": uri + "?"}
        if behaviors:
            debug["behaviors"] = "{" + ", ".join(f"{k}={v}" for k, v in behaviors.items()) + " }"
        if extra_debug: debug.update(extra_debug)
        self.add("OKTA", dt, {
            "actor": {"alternateId": u["email"], "detail": None, "displayName": u["display_name"], "id": u["okta_id"], "type": "User"},
            "client": {"userAgent": {"rawUserAgent": ua, "os": os_name, "browser": browser}, "zone": "null", "device": "Computer", "id": None, "ipAddress": ip, "geographicalContext": geo},
            "device": None,
            "authenticationContext": {"authenticationProvider": None, "credentialProvider": None, "credentialType": None, "issuer": None, "interface": None, "authenticationStep": 0, "externalSessionId": session or ("idx" + det_hex(f"sess:{u['uid']}:{ip}", 22))},
            "displayMessage": message, "eventType": event_type, "outcome": {"result": result, "reason": reason}, "published": iso(dt),
            "securityContext": {"asNumber": as_num, "asOrg": as_org, "isp": as_org, "domain": "." if proxy else "colt.net", "isProxy": proxy},
            "severity": severity, "debugContext": {"debugData": debug}, "legacyEventType": legacy,
            "transaction": {"type": "WEB", "id": debug["requestId"], "detail": {}}, "uuid": det_uuid(f"okta:{self.salt}:{self.n}"), "version": "0",
            "request": {"ipChain": [{"ip": ip, "geographicalContext": geo, "version": "V4", "source": None}]}, "target": targets})

    def t_user(self, u): return [{"id": u["okta_id"], "type": "User", "alternateId": u["email"], "displayName": u["display_name"], "detailEntry": None}]
    def t_app(self, app, u): return [{"id": APPS[app], "type": "AppInstance", "alternateId": app, "displayName": app, "detailEntry": {"signOnModeType": "SAML_2_0"}}, {"id": "0ua" + u["okta_id"][3:], "type": "AppUser", "alternateId": u["email"], "displayName": u["display_name"], "detailEntry": None}]
    NORMAL = {"New Geo-Location": "NEGATIVE", "New Device": "NEGATIVE", "New IP": "NEGATIVE", "New State": "NEGATIVE", "New Country": "NEGATIVE", "Velocity": "NEGATIVE", "New City": "NEGATIVE"}

    def okta_login(self, dt, u, net, ua, behaviors=None, proxy=False, **kw):
        b = dict(self.NORMAL, **(behaviors or {}))
        self.okta(dt, "user.session.start", "core.user_auth.login_success", "User login to Okta", u, net, ua, self.t_user(u), behaviors=b, proxy=proxy, **kw)
        self.okta(dt + timedelta(seconds=1), "policy.evaluate_sign_on", "policy.evaluate_sign_on", "Evaluation of sign-on policy", u, net, ua, self.t_user(u), behaviors=b, proxy=proxy, result="ALLOW", **kw)
        self.okta(dt + timedelta(seconds=9), "user.authentication.auth_via_mfa", "core.user.factor.attempt_success", "Authentication of user via MFA", u, net, ua, self.t_user(u), behaviors=b, proxy=proxy, uri="/idp/idx/challenge/answer", **kw)

    def okta_sso(self, dt, u, net, ua, app, proxy=False, **kw):
        self.okta(dt, "user.authentication.sso", "app.auth.sso", "User single sign on to app", u, net, ua, self.t_app(app, u), proxy=proxy, uri="/app/" + app.lower().replace(" ", "_") + "/sso/saml", extra_debug={"initiationType": "IDP_INITIATED", "signOnMode": "SAML 2.0"}, **kw)

    # ------------------------------------------------------------------ Salesforce
    def sf_att(self, t): return {"type": t, "url": f"/services/data/v58.0/sobjects/{t}/{det_hex(f'sfrec:{self.salt}:{self.seq()}', 18)}"}

    def sf_login(self, dt, email, sid, ip, ua_browser="Chrome 130", platform="Windows 10", ltype="SAML Sfdc Initiated SSO", country="GB", app="Browser"):
        self.add("SALESFORCE", dt, {"attributes": self.sf_att("LoginHistory"), "ApiType": None, "ApiVersion": "N/A", "Application": app, "AuthenticationServiceId": "0SO5f000000CYMB", "Browser": ua_browser, "CipherSuite": "TLS_AES_256_GCM_SHA384", "ClientVersion": "N/A", "CountryIso": country,
                                   "Id": "0Ya" + det_hex(f"lh:{self.salt}:{self.n}", 15), "LoginGeoId": "04F" + det_hex(ip, 15), "LoginTime": iso(dt), "LoginType": ltype, "LoginUrl": SF_HOST, "OptionsIsGet": False, "OptionsIsPost": True, "Platform": platform,
                                   "SourceIp": ip, "Status": "Success", "TlsProtocol": "TLS 1.3", "UserId": sid, "Username": email})

    def sf_api(self, dt, email, sid, ip, ua, app, app_id, entity, query, rows, operation="Query", api="REST"):
        self.add("SALESFORCE", dt, {"attributes": self.sf_att("ApiEvent"), "AdditionalInfo": "{}", "ApiType": api, "ApiVersion": 58.0, "Application": app, "Client": None, "ConnectedAppId": app_id, "CreatedDate": iso(dt + timedelta(seconds=1)), "ElapsedTime": self.rng.randrange(80, 2400),
                                   "EvaluationTime": 0.0, "EventDate": iso(dt), "EventIdentifier": det_uuid(f"sfapi:{self.salt}:{self.n}"), "Id": det_hex(f"sfapiid:{self.salt}:{self.n}", 18), "LoginHistoryId": "0Ya" + det_hex(email + ip, 15), "LoginKey": det_hex("lk:" + email + ip, 16),
                                   "Operation": operation, "Platform": "Unknown", "PolicyId": None, "PolicyOutcome": None, "QueriedEntities": entity, "Query": query, "Records": json.dumps({"totalSize": rows, "done": rows < 2000}), "RelatedEventIdentifier": None,
                                   "RowsProcessed": float(rows), "RowsReturned": float(rows), "SessionKey": det_hex("sk:" + email + ip, 16), "SessionLevel": "STANDARD", "SourceIp": ip, "UserAgent": ua, "UserId": sid, "Username": email})

    def sf_page(self, dt, email, sid, ip, entity, url):
        self.add("SALESFORCE", dt, {"attributes": self.sf_att("LightningUriEvent"), "AppName": "one:one", "ConnectionType": "CABLE", "CreatedDate": iso(dt + timedelta(seconds=1)), "DeviceModel": "", "DevicePlatform": "DESKTOP", "DeviceSessionId": det_hex("dev:" + email, 20),
                                   "Duration": float(self.rng.randrange(300, 2400)), "EffectivePageTime": float(self.rng.randrange(200, 1800)), "EventDate": iso(dt), "EventIdentifier": det_uuid(f"sfuri:{self.salt}:{self.n}"), "Id": det_hex(f"sfuriid:{self.salt}:{self.n}", 18),
                                   "LoginKey": det_hex("lk:" + email + ip, 16), "Operation": "Read", "OsName": "WINDOWS", "OsVersion": "10", "PageStartTime": iso(dt), "PageUrl": url, "QueriedEntities": entity, "RecordId": None,
                                   "SessionKey": det_hex("sk:" + email + ip, 16), "SessionLevel": "STANDARD", "SourceIp": ip, "UserId": sid, "UserType": "Standard", "Username": email})

    def sf_setup(self, dt, email, sid, name, action, section, display):
        self.add("SALESFORCE", dt, {"attributes": self.sf_att("SetupAuditTrail"), "Action": action, "CreatedBy": {"attributes": {"type": "User", "url": f"/services/data/v58.0/sobjects/User/{sid}"}, "Email": email, "FederationIdentifier": email.split("@")[0], "Name": name},
                                   "CreatedByContext": None, "CreatedById": sid, "CreatedByIssuer": None, "CreatedDate": iso(dt), "DelegateUser": None, "Display": display, "Id": "0Ym" + det_hex(f"sat:{self.salt}:{self.n}", 15), "ResponsibleNamespacePrefix": None, "Section": section})

    # ------------------------------------------------------------------ Slack
    def slack(self, dt, action, u, ip, ua, entity, details=None):
        o = {"id": det_uuid(f"slack:{self.salt}:{self.seq()}"), "date_create": int(dt.timestamp()), "action": action,
             "actor": {"type": "user", "user": {"id": slack_id(u["uid"]), "name": u["display_name"], "email": u["email"], "team": "T0CYMBALHQ"}}, "entity": entity,
             "context": {"location": {"type": "workspace", "id": "T0CYMBALHQ", "name": "Cymbal Group", "domain": "cymbalgroup"}, "ua": ua, "ip_address": ip, "session_id": int(det_hex(f"sl:{u['uid']}:{ip}", 12), 16)}}
        if details: o["details"] = details
        self.add("SLACK_AUDIT", dt, o)

    def e_user(self, u): return {"type": "user", "user": {"id": slack_id(u["uid"]), "name": u["display_name"], "email": u["email"], "team": "T0CYMBALHQ"}}
    def e_file(self, name, ftype="application/pdf"): return {"type": "file", "file": {"id": "F0" + det_hex("slfile:" + name, 9).upper(), "name": name, "filetype": ftype, "title": name.rsplit(".", 1)[0].replace("_", " ")}}
    def e_chan(self, name, privacy="public"): return {"type": "channel", "channel": {"id": "C0" + det_hex("slchan:" + name, 9).upper(), "privacy": privacy, "name": name, "is_shared": False, "is_org_shared": False}}

    # ------------------------------------------------------------------ story
    def baseline(self):
        r, U = self.rng, self.users
        for uid in TEAM:
            u = U[uid]
            net, ip, sid = self.net(u), self.net(u)[0], sf_id(uid)
            start = r.randrange(-80, -25)
            self.okta_login(self.at(start), u, net, UA_WIN)
            self.okta_sso(self.at(start, 30), u, net, UA_WIN, "Salesforce")
            self.okta_sso(self.at(start, 50), u, net, UA_WIN, "Slack")
            self.sf_login(self.at(start, 33), u["email"], sid, ip, country="SG" if u["office"] == "SG-SIN" else "GB")
            for _ in range(8):
                ent = r.choice(OBJECTS)
                self.sf_page(self.at(start + 2 + r.randrange(0, 150), r.randrange(0, 60)), u["email"], sid, ip, ent, f"/lightning/o/{ent}/list")
            for _ in range(2):
                ent = r.choice(OBJECTS[:3])
                self.sf_api(self.at(start + 2 + r.randrange(0, 150), r.randrange(0, 60)), u["email"], sid, ip, UA_WIN, "Salesforce for Outlook", "0H45f00000OUTLOOK1", ent, f"SELECT Id, Name FROM {ent} WHERE OwnerId = '{sid}' LIMIT 50", r.randrange(3, 50))
            self.slack(self.at(start, 55), "user_login", u, ip, UA_SLACK, self.e_user(u))
            for _ in range(3):
                self.slack(self.at(start + 3 + r.randrange(0, 150), r.randrange(0, 60)), "file_downloaded", u, ip, UA_SLACK, self.e_file(r.choice(["Q4_pipeline_review.pdf", "Partner_onboarding_checklist.docx", "Pricing_sheet_2026.xlsx", "Kickoff_agenda.pdf", "Renewal_forecast.xlsx"])))
            for _ in range(2):
                self.slack(self.at(start + 3 + r.randrange(0, 150), r.randrange(0, 60)), "file_shared", u, ip, UA_SLACK, self.e_file(r.choice(["Meeting_notes.docx", "Account_plan.pptx", "Mutual_NDA.pdf"])))

    def lookalikes(self):
        r, U = self.rng, self.users
        # 1. Sanctioned nightly integration: high API volume across the same objects, from the integration address.
        i = INTEGRATION_USER
        self.sf_login(self.at(-20), i["email"], i["sf_id"], INTEGRATION_IP, ua_browser="Unknown", platform="Unknown", ltype="Remote Access 2.0", country="US", app="Cymbal Revenue Sync")
        for k in range(40):
            ent = OBJECTS[k % 5]
            self.sf_api(self.at(-19, k * 20), i["email"], i["sf_id"], INTEGRATION_IP, "CymbalRevenueSync/3.2 (Java 17)", "Cymbal Revenue Sync", "0H45f00000REVSYNC1", ent, f"SELECT Id, LastModifiedDate FROM {ent} WHERE SystemModstamp > YESTERDAY", r.randrange(200, 2000), operation="QueryMore" if k % 3 else "Query", api="Bulk API 2.0")
        # 2. A travelling user signs in from a hotel network with a normal MFA challenge.
        t = U["lee.t"]
        self.okta_login(self.at(-10), t, HOTEL, UA_WIN, behaviors={"New Geo-Location": "POSITIVE", "New IP": "POSITIVE", "New City": "POSITIVE", "New Country": "POSITIVE"}, as_org="nos comunicacoes s.a.", as_num=2860)
        self.okta_sso(self.at(-9), t, HOTEL, UA_WIN, "Salesforce", as_org="nos comunicacoes s.a.", as_num=2860)
        self.sf_login(self.at(-9, 5), t["email"], sf_id("lee.t"), HOTEL[0], country="PT")
        for k in range(5):
            self.sf_page(self.at(-8 + k * 4), t["email"], sf_id("lee.t"), HOTEL[0], "Opportunity", "/lightning/o/Opportunity/list")
        # 3. A manager exports one report.
        m = U["quinn.c"]
        mip = self.net(m)[0]
        self.sf_page(self.at(5), m["email"], sf_id("quinn.c"), mip, "Opportunity", "/lightning/r/Report/00O5f000004PIPE/view")
        self.sf_api(self.at(5, 30), m["email"], sf_id("quinn.c"), mip, UA_WIN, "Browser", "", "Opportunity", "Report: Q4 Pipeline by Stage", 412, operation="ReportExport", api="Report")
        # 4. A new joiner is added to a dozen public channels.
        j = U["noam.a"]
        for k, ch in enumerate(PUBLIC_CHANNELS + ["general", "announcements", "social-singapore", "partnerships-apac"]):
            self.slack(self.at(-45, k * 6), "user_channel_join", j, self.net(j)[0], UA_SLACK, self.e_chan(ch), {"type": "INVITED", "is_workflow": False})

    def attack(self):
        r, v = self.rng, self.victim
        home, hip, sid = self.net(v), self.net(v)[0], sf_id(v["uid"])
        A, aip = self.att, self.att[0]
        tor = {"as_org": "stiftung erneuerbare freiheit", "as_num": 60729}
        # Stage 1: vishing. Repeated push prompts, one approved, then a device code approval.
        for k in range(2):
            self.okta(self.at(0, k * 40), "system.push.send_factor_verify_push", "core.user.factor.send_push", "A push was sent to a user for verification", v, home, UA_WIN, self.t_user(v), uri="/idp/idx/challenge")
            self.okta(self.at(0, 15 + k * 40), "user.mfa.okta_verify.deny_push", "core.user.factor.deny_push", "User rejected Okta push verify", v, home, UA_WIN, self.t_user(v), result="FAILURE", reason="User rejected Okta push verify", uri="/idp/idx/challenge", severity="WARN")
        self.okta(self.at(2), "system.push.send_factor_verify_push", "core.user.factor.send_push", "A push was sent to a user for verification", v, home, UA_WIN, self.t_user(v), uri="/idp/idx/challenge")
        self.okta_login(self.at(2, 20), v, home, UA_WIN)
        # Stage 2: the attacker's session from a Tor exit address, minutes after the user's own. Same device token hash, different browser and OS.
        stolen = det_hex(f"dt:{v['uid']}:{hip}", 64)
        flags = {"New Geo-Location": "POSITIVE", "New Device": "POSITIVE", "New IP": "POSITIVE", "New State": "POSITIVE", "New Country": "POSITIVE", "Velocity": "POSITIVE", "New City": "POSITIVE"}
        self.okta_login(self.at(4), v, A, UA_ATT, behaviors=flags, proxy=True, dthash=stolen, os_name="Linux", browser="CHROME", session="idx" + det_hex("stolen:" + self.salt, 22), **tor)
        self.okta(self.at(4, 20), "security.session.detect_client_roaming", "security.session.detect_client_roaming", "Session roaming detected", v, A, UA_ATT, self.t_user(v), proxy=True, dthash=stolen, os_name="Linux", uri="/app/UserHome", severity="WARN", **tor)
        self.okta_sso(self.at(5), v, A, UA_ATT, "Salesforce", proxy=True, dthash=stolen, os_name="Linux", **tor)
        # Stage 3: connected app authorised in Salesforce.
        self.sf_login(self.at(5, 10), v["email"], sid, aip, ua_browser="Chrome 128", platform="Linux", country="IR")
        self.sf_setup(self.at(7), v["email"], sid, v["display_name"], "connectedAppOAuthAuthorize", "Connected Apps", f"Authorized connected app {self.app_name} for user {v['display_name']} with scopes api, refresh_token, full")
        self.sf_login(self.at(7, 30), v["email"], sid, aip, ua_browser="Unknown", platform="Unknown", ltype="Remote Access 2.0", country="IR", app=self.app_name)
        # Stage 4: bulk API export of core objects.
        self.rows = 0
        k = 0
        for ent in OBJECTS:
            fields = {"Account": "Id, Name, BillingAddress, Phone, AnnualRevenue, OwnerId", "Contact": "Id, FirstName, LastName, Email, Phone, MobilePhone, AccountId", "Opportunity": "Id, Name, Amount, StageName, CloseDate, AccountId", "Case": "Id, Subject, Description, ContactEmail, AccountId", "Lead": "Id, Name, Company, Email, Phone, Status"}[ent]
            for batch in range(12):
                rows = 2000 if batch < 11 else r.randrange(300, 1900)
                self.rows += rows
                self.sf_api(self.at(9, k * 11), v["email"], sid, aip, "python-requests/2.32.3", self.app_name, self.app_id, ent, f"SELECT {fields} FROM {ent}", rows, operation="Query" if batch == 0 else "QueryMore", api="Bulk API 2.0")
                k += 1
        # Stage 5: Slack sign-in from the same address, channel joins, and bulk file downloads.
        self.okta_sso(self.at(22), v, A, UA_ATT, "Slack", proxy=True, dthash=stolen, os_name="Linux", **tor)
        self.slack(self.at(22, 10), "user_login", v, aip, UA_ATT, self.e_user(v))
        for n, ch in enumerate(PUBLIC_CHANNELS):
            self.slack(self.at(23, n * 8), "user_channel_join", v, aip, UA_ATT, self.e_chan(ch), {"type": "JOINED", "is_workflow": False})
        files = [f"{stem}_{n:02d}.{ext}" for stem, ext in [("Master_Services_Agreement", "pdf"), ("Partner_pricing_exception", "xlsx"), ("Customer_escalation_summary", "docx"), ("Contract_redline", "docx"), ("API_credentials_handover", "txt"), ("Renewal_terms", "pdf"), ("Invoice_dispute", "pdf")] for n in range(1, 11)]
        self.files = len(files)
        for n, f in enumerate(files):
            self.slack(self.at(25, n * 6), "file_downloaded", v, aip, UA_ATT, self.e_file(f, "application/octet-stream"))
        self.slack(self.at(33), "file_public_link_created", v, aip, UA_ATT, self.e_file("API_credentials_handover_03.txt", "text/plain"))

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
        import compile_use_case_oauth_supply_chain as ctx
        bu_cfg = self.reg["business_units"]["cymbal-hq"]
        ad_lines = []
        for uid in TEAM:
            u = self.users[uid]
            ad_lines.append(json.dumps(ctx.build_ad_user_record(u, self.users, bu_cfg), separators=(",", ":")))
        with open(os.path.join(ent_dir, "WINDOWS_AD.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(ad_lines) + "\n")
        counts["WINDOWS_AD"] = len(ad_lines)
        rules = build_yaral_rules()
        for rname, rtext in rules.items():
            with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f:
                f.write(rtext)
        v = self.victim
        manifest = {"use_case": USE_CASE, "cycle": self.name, "salt": self.salt, "business_unit": "cymbal-hq", "soar_environment": "Cymbal Group HQ", "siem_namespace": "cymbal-hq", "scenario_start_utc": self.t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "victim": {"uid": v["uid"], "email": v["email"], "title": v["title"], "okta_id": v["okta_id"], "salesforce_user_id": sf_id(v["uid"]), "slack_user_id": slack_id(v["uid"]), "usual_address": self.net(v)[0]},
                    "attacker_address": {"ip": self.att[0], "country": self.att[3], "note": "Tor exit address"}, "connected_app": {"name": self.app_name, "id": self.app_id},
                    "salesforce_objects_exported": OBJECTS, "salesforce_rows_exported": self.rows, "slack_files_downloaded": self.files,
                    "benign_lookalikes": ["sanctioned nightly integration with high API volume", "travelling user signing in from a hotel network", "manager exporting one report", "new joiner added to a dozen channels"],
                    "counts": dict(counts, rules=len(rules))}
        with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest


def build_yaral_rules() -> dict[str, str]:
    path = os.path.join(PROTO_DIR, "saas_data_theft_rules.py")
    if not os.path.exists(path):
        return {}
    ns = {}
    exec(open(path, encoding="utf-8").read(), ns)
    return ns["RULES"]


def compile_cycle(reg, idx, t0):
    c = Cycle(reg, idx, t0)
    c.baseline()
    c.lookalikes()
    c.attack()
    return c.write()


def main() -> None:
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f:
        reg = json.load(f)
    m1 = compile_cycle(reg, 1, datetime(2026, 11, 13, 10, 0, 0, tzinfo=timezone.utc))
    m2 = compile_cycle(reg, 2, datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc))
    print(json.dumps({"cycle_01": m1["counts"], "cycle_02": m2["counts"], "rows": m1["salesforce_rows_exported"], "files": m1["slack_files_downloaded"]}))


if __name__ == "__main__":
    main()
