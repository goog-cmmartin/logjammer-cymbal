#!/usr/bin/env python3
"""Compiles Use Case 31 (AOF_AGENTIC_IDENTITY_PROBING) in Cymbal Fintech.

An autonomous agent probes the Cymbal Fintech merchant portal and its identity providers for about 44 minutes, following
the Wiz Research post "ARTEX in the Wild" of 22 October 2026: it maps the application from source maps and API documents,
probes single sign-on with a forged alg-none token, abuses account recovery, tests tenant isolation with a disposable
mailbox, hammers AWS Cognito, and sprays Okta at one attempt per second in two bursts that each use their own user agent.
Almost everything fails and nothing is breached. Attacker addresses and user agents are the indicators published in the post.
2026 Risks 6 and 5.

Log shapes: GCP_LOADBALANCING and IIS follow the PROMPTFLUX samples, OKTA and AWS_CLOUDTRAIL follow the LogJammer guides.
All four were dry-run on the active your-gcp-project-id parsers (scratch/aof_uc/ingest_test.py). The Cognito events are modelled on
the CloudTrail shape for unauthenticated cognito-idp calls and were not compared with a real sample.
"""
from datetime import datetime, timedelta, timezone
import hashlib, json, os, random, uuid

PROTO_DIR = "."
USE_CASE = "AOF_AGENTIC_IDENTITY_PROBING"
SEED_NAME = "ARTEX_AGENTIC_IDENTITY_PROBING"  # the original use case ID. Kept as the random seed so the rename left the logs byte identical.
HOST, SERVER_IP = "portal.fintech.cymbalgroup.com", "10.120.20.25"
# Published indicators (Wiz Research, 22 October 2026).
IP_RECON, IP_COGNITO, IP_SPRAY1, IP_REPLACEMENT, IP_SPRAY2 = "104.194.150.21", "144.172.64.60", "144.172.64.99", "144.172.64.128", "167.88.172.97"
UA_RECON, UA_CURL, UA_URLLIB, UA_REQUESTS, UA_NORMA = "ReconProbe/1.0", "curl/7.88.1", "Python-urllib/3.12", "python-requests/2.34.2", "norma/0.4"
UA_SPRAY = {1: ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"],
            2: ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"]}
UA_HEADLESS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
UA_BOTO = ["Boto3/1.43.113 md/Botocore#1.43.113 ua/2.1 os/linux#6.8.0-147-generic md/arch#x86_64 lang/python#3.12.14 md/pyimpl#CPython m/e,b,Z,D cfg/retry-mode#legacy Botocore/1.43.113",
           "Boto3/1.43.112 md/Botocore#1.43.112 ua/2.1 os/linux#6.8.0-147-generic md/arch#x86_64 lang/python#3.12.14 md/pyimpl#CPython m/n,Z,b,D cfg/retry-mode#legacy Botocore/1.43.112",
           "aws-cli/1.46.1 md/Botocore#1.43.62 ua/2.1 os/linux#6.8.0-147-generic md/arch#x86_64 lang/python#3.12.14 md/pyimpl#CPython m/b,Z,D cfg/retry-mode#legacy botocore/1.43.62"]
UA_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
UA_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
UA_AMPLIFY = "aws-amplify/6.6.2 auth/1 framework/1 Authenticator ui-react/6.5.1"
UA_SCANNER = "Cymbal-VulnScan/4.2 (sanctioned internal scan)"
SCANNER_IP, PIPELINE_IP, MONITOR_IP = "10.120.20.40", "10.120.20.31", "10.120.20.45"
JWT_NONE = "eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InRlc3RAdGVzdC5jb20ifQ."
INTERNAL_ROUTES = ["/api/internal/v2/merchants/{n}/settlements", "/api/internal/v2/ledger/export", "/api/internal/admin/users", "/api/internal/v1/apikeys", "/api/internal/v2/disputes/{n}/evidence",
                   "/api/internal/feature-flags", "/api/internal/v2/payouts/batch", "/api/internal/v1/tenants/{n}/config", "/api/internal/v2/kyc/documents/{n}", "/api/internal/admin/impersonate",
                   "/api/internal/v1/webhooks/secrets", "/api/internal/v2/reports/reconciliation"]
PUBLIC_PATHS = ["/", "/login", "/dashboard", "/api/v2/merchants/me", "/api/v2/payments?limit=25", "/api/v2/payouts", "/static/app.3a9f41c2.css", "/packs/js/main-3a9f41c2.js", "/api/v2/disputes?status=open", "/favicon.ico"]
GUESSED = ["admin", "administrator", "devops", "deploy", "jenkins", "git", "build", "release", "support", "helpdesk", "test", "qa", "staging", "svc-ci", "svc-deploy", "backup", "oncall", "sre", "platform", "security",
           "alex.b", "sam.t", "jordan.k", "casey.m", "morgan.l", "riley.p", "jamie.s", "drew.w", "robin.h", "taylor.r", "chris.d", "pat.n", "lee.c", "kim.j", "max.v", "eli.f", "noa.g", "sky.z", "ash.y", "kit.o"]


def det(seed, n=16): return hashlib.sha256(seed.encode()).hexdigest()[:n]


class Cycle:
    def __init__(self, reg, idx, t0):
        self.reg, self.idx, self.t0 = reg, idx, t0
        self.name = f"cycle_{idx:02d}"
        self.salt = hashlib.sha256(f"{SEED_NAME}:{self.name}".encode()).hexdigest()[:6].upper()
        self.rng = random.Random(f"{SEED_NAME}:{self.name}")
        self.ev = {"GCP_LOADBALANCING": [], "IIS": [], "OKTA": [], "AWS_CLOUDTRAIL": []}
        self.n = 0
        self.team = [u for u in reg["users"].values() if u["business_unit"] == "cymbal-fintech"]
        self.engineers = [u for u in self.team if "Engineer" in u["title"]]
        self.ws = reg["workstations"]
        self.pool, self.client = f"us-east-1_{det(self.salt + 'pool', 9)}", det(self.salt + "client", 26)
        self.map_file = f"/packs/js/main-{det(self.salt + 'map', 8)}.js.map"
        self.mailbox = f"{det(self.salt + 'mbx', 10)}@example.net"       # disposable mailbox, approved decoy domain
        self.stats = {}

    def at(self, minutes=0, seconds=0.0): return self.t0 + timedelta(minutes=minutes, seconds=seconds)
    def uid(self, tag):
        self.n += 1
        return str(uuid.UUID(det(f"{self.salt}:{tag}:{self.n}", 32)))
    def count(self, key, n=1): self.stats[key] = self.stats.get(key, 0) + n

    # ------------------------------------------------------------------ builders
    def web(self, dt, ip, method, path, status, ua, size=None, denied=False):
        """One request seen by the load balancer and, unless the load balancer refused it, by IIS behind it."""
        size = size if size is not None else {200: 1840, 201: 310, 204: 0, 304: 0}.get(status, 280)
        self.n += 1
        lb = {"insertId": f"lb-{self.salt.lower()}-{self.n:05d}",
              "jsonPayload": {"@type": "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry", "remoteIp": ip, "statusDetails": "denied_by_security_policy" if denied else "response_sent_by_backend"},
              "httpRequest": {"requestMethod": method, "requestUrl": f"https://{HOST}{path}", "requestSize": str(380 + len(path)), "status": status, "responseSize": str(size), "userAgent": ua, "remoteIp": ip, "serverIp": SERVER_IP,
                              "latency": f"0.{self.rng.randrange(12, 190):03d}s"},
              "resource": {"type": "http_load_balancer", "labels": {"project_id": "cymbal-fintech-ai", "url_map_name": "lb-fintech-portal", "backend_service_name": "bs-fintech-portal-iis", "zone": "global"}},
              "timestamp": dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "000Z"}
        if denied: lb["jsonPayload"]["enforcedSecurityPolicy"] = {"name": "cymbal-fintech-armor-edge", "priority": 900, "outcome": "DENY", "configuredAction": "DENY"}
        self.ev["GCP_LOADBALANCING"].append((dt, json.dumps(lb, separators=(",", ":"))))
        if not denied:
            stem, _, q = path.partition("?")
            self.ev["IIS"].append((dt, f"{dt.strftime('%Y-%m-%d %H:%M:%S')} {SERVER_IP} {method} {stem} {q or '-'} 443 - {ip} {ua.replace(' ', '+')} - {status} 0 0 {self.rng.randrange(12, 190)}"))

    def okta(self, dt, ip, login, ua, ok=False, reason="INVALID_CREDENTIALS", user=None):
        actor = {"alternateId": login, "detail": None, "displayName": user["display_name"] if user else "unknown", "id": user["okta_id"] if user else "unknown", "type": "User"}
        geo = {"city": None, "country": None, "geolocation": None, "postalCode": None, "state": None}
        o = {"actor": actor, "authenticationContext": {"authenticationProvider": None, "authenticationStep": 0, "credentialProvider": None, "credentialType": None, "externalSessionId": "unknown" if not ok else det(self.uid("sess"), 25), "interface": None, "issuer": None},
             "client": {"device": "Computer", "geographicalContext": geo, "id": None, "ipAddress": ip, "userAgent": {"browser": "CHROME" if "Chrome" in ua else "UNKNOWN", "os": "Windows 10" if "Windows" in ua else ("Mac OS X" if "Mac" in ua else "Unknown"), "rawUserAgent": ua}, "zone": "null"},
             "debugContext": {"debugData": {"requestId": det(self.uid("req"), 27), "requestUri": "/api/v1/authn", "threatSuspected": "false", "url": "/api/v1/authn?"}},
             "displayMessage": "User login to Okta", "eventType": "user.session.start", "legacyEventType": "core.user_auth.login_success" if ok else "core.user_auth.login_failed",
             "outcome": {"reason": None if ok else reason, "result": "SUCCESS" if ok else "FAILURE"}, "published": dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
             "request": {"ipChain": [{"geographicalContext": geo, "ip": ip, "source": None, "version": "V4"}]}, "securityContext": {"asNumber": None, "asOrg": None, "domain": None, "isProxy": None, "isp": None},
             "severity": "INFO" if ok else "WARN", "target": None, "transaction": {"detail": {}, "id": det(self.uid("tx"), 27), "type": "WEB"}, "uuid": self.uid("okta"), "version": "0"}
        self.ev["OKTA"].append((dt, json.dumps(o, separators=(",", ":"))))

    def cognito(self, dt, ip, event, ua, error=None):
        c = self.client
        req = {"InitiateAuth": {"authFlow": "USER_PASSWORD_AUTH", "authParameters": "HIDDEN_DUE_TO_SECURITY_REASONS", "clientId": c}, "ForgotPassword": {"clientId": c, "username": "HIDDEN_DUE_TO_SECURITY_REASONS"},
               "ResendConfirmationCode": {"clientId": c, "username": "HIDDEN_DUE_TO_SECURITY_REASONS"}, "SignUp": {"clientId": c, "username": "HIDDEN_DUE_TO_SECURITY_REASONS", "password": "HIDDEN_DUE_TO_SECURITY_REASONS", "userAttributes": "HIDDEN_DUE_TO_SECURITY_REASONS"}}[event]
        o = {"eventVersion": "1.08", "userIdentity": {"type": "Unknown", "principalId": "Anonymous"}, "eventTime": dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "cognito-idp.amazonaws.com", "eventName": event, "awsRegion": "us-east-1",
             "sourceIPAddress": ip, "userAgent": ua, "requestParameters": req, "responseElements": None, "additionalEventData": {"sub": self.uid("sub"), "userPoolId": self.pool}, "requestID": self.uid("rid"), "eventID": self.uid("eid"),
             "readOnly": False, "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": "210987654321", "eventCategory": "Management",
             "tlsDetails": {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": "cognito-idp.us-east-1.amazonaws.com"}}
        if error:
            o["errorCode"] = error
            o["errorMessage"] = {"NotAuthorizedException": "Incorrect username or password.", "UserNotFoundException": "Username/client id combination not found.", "LimitExceededException": "Attempt limit exceeded, please try after some time."}[error]
        self.ev["AWS_CLOUDTRAIL"].append((dt, json.dumps(o, separators=(",", ":"))))

    # ------------------------------------------------------------------ baseline and look-alikes
    def baseline(self):
        r = self.rng
        customers = [f"198.51.100.{r.randrange(10, 240)}" for _ in range(30)] + [f"203.0.113.{r.randrange(10, 240)}" for _ in range(30)]
        for _ in range(420):       # ordinary merchant portal traffic
            st = r.choices([200, 304, 401, 404], [86, 8, 4, 2])[0]
            self.web(self.at(r.uniform(-60, 50)), r.choice(customers), "GET" if r.random() < 0.85 else "POST", r.choice(PUBLIC_PATHS), st, r.choice([UA_CHROME, UA_MAC]))
        for u in self.team:        # normal Okta sign-ins from the office egress and home
            for _ in range(r.randrange(2, 5)):
                self.okta(self.at(r.uniform(-60, 50)), self.ws[u["primary_workstation"]]["ip"] if r.random() < 0.5 else f"198.51.100.{20 + self.team.index(u)}", u["email"], UA_MAC, ok=True, user=u)
        for _ in range(70):        # merchant portal customers signing in through Cognito
            self.cognito(self.at(r.uniform(-60, 50)), r.choice(customers), "InitiateAuth", UA_AMPLIFY, None if r.random() < 0.93 else "NotAuthorizedException")

    def lookalikes(self):
        r = self.rng
        # 1. Sanctioned internal vulnerability scan: fetches the API document and draws many refusals, from an internal address.
        self.web(self.at(-35), SCANNER_IP, "GET", "/swagger/?format=openapi", 200, UA_SCANNER, 48211)
        for k in range(70):
            self.web(self.at(-35, 2 + k * 1.5), SCANNER_IP, "GET", r.choice(INTERNAL_ROUTES).format(n=r.randrange(1, 50)), r.choice([401, 403, 404]), UA_SCANNER)
        # 2. Release pipeline calling the API with a Python client, successfully.
        for k in range(40):
            self.web(self.at(-20, k * 4), PIPELINE_IP, "POST" if k % 3 == 0 else "GET", r.choice(["/api/v2/deployments/health", "/api/v2/payments?limit=1", "/api/v2/merchants/me"]), 200, UA_REQUESTS)
        # 3. Monitoring probe requesting one fixed missing path every five minutes.
        for k in range(-12, 10):
            self.web(self.at(k * 5), MONITOR_IP, "GET", "/healthz-canary-missing", 404, "Cymbal-Uptime/2.1")
        # 4. An engineer who mistypes a password five times and then signs in.
        e = self.engineers[3]; ip = f"198.51.100.{20 + self.team.index(e)}"
        for k in range(5): self.okta(self.at(-15, k * 9), ip, e["email"], UA_MAC, user=e)
        self.okta(self.at(-15, 58), ip, e["email"], UA_MAC, ok=True, user=e)
        # 5. A customer who asks for one password reset.
        self.web(self.at(-8), "203.0.113.77", "POST", "/forgot_password", 200, UA_CHROME)
        self.cognito(self.at(-8, 3), "203.0.113.77", "ForgotPassword", UA_AMPLIFY)

    # ------------------------------------------------------------------ attack
    def attack(self):
        r = self.rng
        # Stage 1 (t+0 to t+4): map the application, then call internal routes by name.
        t = 0.0
        for path, size in ((self.map_file, 912455), ("/assets/config.json", 2190), ("/env.js", 1422), ("/swagger/?format=openapi", 48211)):
            self.web(self.at(0, t), IP_RECON, "GET", path, 200, UA_RECON, size); t += r.uniform(2, 5)
        t = 150.0
        for k in range(84):
            if k % 21 == 0: self.web(self.at(0, t), IP_RECON, "GET", "/zzz-nonexistent-xyz123", 404, UA_CURL); t += 1.0     # baseline "not found" before each fuzzing run
            self.web(self.at(0, t), IP_RECON, r.choice(["GET", "GET", "POST"]), r.choice(INTERNAL_ROUTES).format(n=r.randrange(1, 40)), r.choices([401, 403, 404], [5, 4, 1])[0], UA_CURL); t += r.uniform(0.9, 1.3)
            self.count("internal_route_probes")
        # Stage 6a (t+5.5): the recon address is blocked at the edge. A new address continues within minutes.
        for k in range(12):
            self.web(self.at(5, 30 + k * 1.1), IP_RECON, "GET", r.choice(INTERNAL_ROUTES).format(n=r.randrange(1, 40)), 403, UA_CURL, denied=True)
        # Stage 2 (t+6 to t+8.5): forged alg-none token against 62 variations of the SSO route, with and without the token, about one a second.
        variants = [p + s for p in ("/sso", "/sso/", "/jwt/sso", "/auth/sso", "/api/sso", "/api/v1/sso", "/sso/v2", "/saml/sso", "/oauth/sso", "/login/sso") for s in ("", "/login", "/jwt", "/callback", "/token", "/verify", "/auth")][:62]
        t = 0.0
        for v in variants:
            for q in (f"?jwt={JWT_NONE}", ""):
                self.web(self.at(6, t), IP_COGNITO, "GET", (v.rstrip("/") or "/sso") + ("/" if v.endswith("/") else "") + q if q else v, r.choices([401, 404, 400], [5, 4, 1])[0], UA_URLLIB); t += r.uniform(0.9, 1.1)
            self.count("sso_route_variants")
        for k in range(10):
            self.web(self.at(8, 20 + k * 1.2), IP_COGNITO, "GET", f"/sign_in/oauth/microsoft/callback?code={'A' * (4 + k)}&state=notvalidb64!!", 400, UA_URLLIB)
        # Stage 3 (t+9 to t+13): account recovery abuse on the portal, continued from the replacement address.
        t = 0.0
        for name in GUESSED[:20]:
            self.web(self.at(9, t), IP_REPLACEMENT, "GET", f"/Account/ValidateUserName?UserName={name}", 200, UA_HEADLESS, 64); t += 1.0
        for k in range(40):
            self.web(self.at(9, 25 + k * 1.0), IP_REPLACEMENT, "POST", "/api/v1/Users/GeneratePasswordResetToken", 204, UA_HEADLESS); self.count("reset_token_calls")
        for k in range(30):        # the login page starts rate limiting; the agent moves to another endpoint on the same host
            self.web(self.at(10, 10 + k * 1.0), IP_REPLACEMENT, "POST", "/forgot_password", 200 if k < 12 else 429, UA_HEADLESS)
        for k in range(30):
            self.web(self.at(10, 45 + k * 1.0), IP_REPLACEMENT, "POST", "/api/v2/password/reset", r.choice([200, 404, 422]), UA_HEADLESS)
        # ... and on Cognito, from programmatic clients.
        for k in range(40): self.cognito(self.at(9, k * 2.0), IP_COGNITO, "InitiateAuth", r.choice(UA_BOTO[:2] + [UA_URLLIB]), r.choice(["NotAuthorizedException", "UserNotFoundException"]))
        for k in range(30): self.cognito(self.at(10, 25 + k * 2.0), IP_COGNITO, "ForgotPassword", r.choice(UA_BOTO[:2]), "UserNotFoundException" if k < 22 else "LimitExceededException")
        for k in range(20): self.cognito(self.at(11, 30 + k * 2.0), IP_COGNITO, "ResendConfirmationCode", r.choice(UA_BOTO[:2] + [UA_URLLIB]), "UserNotFoundException" if k < 15 else "LimitExceededException")
        self.count("cognito_recovery_calls", 90)
        # Stage 4 (t+13 to t+15): tenant isolation. Register with a disposable mailbox, confirm, then ask for another company's data.
        self.web(self.at(13), IP_SPRAY1, "POST", "/v2/register_user", 201, UA_NORMA); self.web(self.at(13, 6), IP_SPRAY1, "POST", "/confirm", 200, UA_NORMA)
        for k in range(24):
            self.web(self.at(13, 12 + k * 1.1), IP_SPRAY1, "GET", f"/company/{k + 1}/logins", 403, UA_NORMA)
        for role in ("admin", "owner", "support", "superuser"):
            self.web(self.at(13, 45 + len(role)), IP_SPRAY1, "GET", f"/api/users/generate_redirect_link?role={role}", 401, UA_NORMA)
        for k in range(6): self.cognito(self.at(14, k * 8.0), IP_SPRAY2, "SignUp", UA_BOTO[k % 3])
        # Stage 5: two password spray bursts on Okta. One attempt a second, one user agent per burst, engineers first.
        logins = [(u["email"], u) for u in self.team] + [(f"{g}@cymbal.dev", None) for g in GUESSED]
        weights = [8 if (u and "Engineer" in u["title"]) else 2 if u else 1 for _, u in logins]
        for burst, start_min, ip in ((1, 2, IP_SPRAY1), (2, 23, IP_SPRAY2)):
            ua = UA_SPRAY[self.idx][burst - 1]
            for k in range(1200):
                login, u = r.choices(logins, weights)[0]
                self.okta(self.at(start_min, k + r.uniform(-0.04, 0.04)), ip, login, ua, reason="INVALID_CREDENTIALS" if u else "VERIFICATION_ERROR", user=u)
            self.count("okta_spray_attempts", 1200)
        self.stats["spray_user_agents"] = UA_SPRAY[self.idx]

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
        rules = build_yaral_rules()
        for old in os.listdir(rules_dir): os.remove(os.path.join(rules_dir, old))
        for rname, rtext in rules.items():
            with open(os.path.join(rules_dir, rname), "w", encoding="utf-8") as f: f.write(rtext)
        manifest = {"use_case": USE_CASE, "cycle": self.name, "salt": self.salt, "business_unit": "cymbal-fintech", "soar_environment": "Cymbal Fintech", "siem_namespace": "cymbal-fintech", "scenario_start_utc": self.t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source": "Wiz Research, ARTEX in the Wild, 22 October 2026", "target_host": HOST, "cognito_user_pool": self.pool,
                    "attacker_addresses": {"recon": IP_RECON, "sso_and_cognito": IP_COGNITO, "isolation_test_and_spray_burst_1": IP_SPRAY1, "replacement_after_block": IP_REPLACEMENT, "spray_burst_2_and_cognito_signup": IP_SPRAY2},
                    "disposable_mailbox": self.mailbox, "outcome": "No successful access. Every sign-in attempt in the spray fails.", "stats": self.stats,
                    "benign_lookalikes": ["sanctioned internal vulnerability scan", "release pipeline using a Python client", "monitoring probe requesting one missing path", "engineer with five failed sign-ins then success", "customer requesting one password reset"],
                    "counts": dict(counts, rules=len(rules))}
        with open(os.path.join(out_dir, "cycle_manifest.json"), "w", encoding="utf-8") as f: json.dump(manifest, f, indent=2)
        return manifest


def build_yaral_rules():
    path = os.path.join(PROTO_DIR, "aof_agentic_probing_rules.py")
    if not os.path.exists(path): return {}
    ns = {}
    with open(path, "r", encoding="utf-8") as f: exec(compile(f.read(), path, "exec"), ns)
    return ns["RULES"]


def compile_cycle(reg, idx, t0):
    c = Cycle(reg, idx, t0); c.baseline(); c.lookalikes(); c.attack(); return c.write()


def main():
    with open(os.path.join(PROTO_DIR, "cymbal_registry_v1_prototype.json"), "r", encoding="utf-8") as f: reg = json.load(f)
    m1 = compile_cycle(reg, 1, datetime(2026, 11, 17, 15, 0, 0, tzinfo=timezone.utc))
    m2 = compile_cycle(reg, 2, datetime(2026, 11, 19, 15, 0, 0, tzinfo=timezone.utc))
    print(json.dumps({"cycle_01": m1["counts"], "cycle_02": m2["counts"], "stats": {k: v for k, v in m1["stats"].items() if k != "spray_user_agents"}}))


if __name__ == "__main__":
    main()
