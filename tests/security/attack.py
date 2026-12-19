#!/usr/bin/env python3
"""Attacks on KeycloakSurveyAndAdminAccess against the test stand of tests/integration (run it with KEEP=1).

Every attack prints PASS (refused as it should be) or FAIL; the exit code is 1 when anything fails.
Run: tests/security/run.sh  (brings the stand up when it is not running, then this script).

Two providers are used:
 - the Keycloak of the stand, for the flow itself (state, code, session);
 - a fake provider inside the web container (evil_idp.php on 127.0.0.1:18181) that hands the plugin broken
   ID tokens: the plugin must refuse each of them. The browser never talks to it: the test reads state and
   nonce from the redirect and comes back to the callback itself.
The plugin settings are restored at the end.
"""
import base64
import html as htmllib
import http.cookiejar
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "..", "integration", "docker-compose.yml")]
ORIGIN = "http://localhost:%s" % os.environ.get("KSA_PORT", "8099")
BASE = ORIGIN + "/index.php"
ADMIN, PASSWORD = "admin", os.environ.get("KSA_ADMIN_PASSWORD", "Ksa-test-2026")
NAME = "KeycloakSurveyAndAdminAccess"
KC_ISSUER = "http://keycloak:18080/realms/test"
EVIL = "http://127.0.0.1:18181"
CALLBACK = "/plugins/direct?plugin=%s&function=callback" % NAME
results = []

_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _getaddrinfo("127.0.0.1" if host == "keycloak" else host, *a, **k)


# ---------------------------------------------------------------- helpers

def section(title):
    print("\n== " + title, flush=True)


def check(ok, what, detail=None):
    results.append(bool(ok))
    print(("PASS  " if ok else "FAIL  ") + what + ("" if ok or detail is None else "\n      " + str(detail)[:1500]),
          flush=True)


def sh(args, stdin=None):
    r = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("%s\n%s%s" % (" ".join(args), r.stdout, r.stderr))
    return r.stdout


def sql(query):
    out = sh(COMPOSE + ["exec", "-T", "db", "mysql", "-ulimesurvey", "-plimesurvey", "-N", "-B",
                        "--raw", "--default-character-set=utf8mb4", "limesurvey"], stdin=query)
    return [[None if v == "NULL" else v for v in line.split("\t")] for line in out.splitlines()]


def scalar(query):
    rows = sql(query)
    return rows[0][0] if rows else None


def q(value):
    """SQL string literal."""
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.follow = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.nofollow = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def get(self, url, data=None, headers=None, follow=True):
        if url.startswith("/"):
            url = BASE + url
        req = urllib.request.Request(url, data=data, headers=headers or {})
        try:
            r = (self.follow if follow else self.nofollow).open(req, timeout=120)
            return r.status, r.geturl(), r.read().decode("utf-8", "replace"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode("utf-8", "replace"), e.headers

    def post(self, url, fields, follow=True):
        return self.get(url, urllib.parse.urlencode(fields).encode(),
                        {"Content-Type": "application/x-www-form-urlencoded"}, follow)

    def cookie(self, name):
        return next((c.value for c in self.jar if c.name == name), None)

    def keycloak_login(self, page, user, password, follow=True):
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
        if not m:
            raise RuntimeError("no Keycloak login form:\n" + page[:800])
        return self.post(htmllib.unescape(m.group(1)), {"username": user, "password": password, "credentialId": ""},
                         follow)


def csrf(page):
    m = re.search(r'name="YII_CSRF_TOKEN"[^>]*value="([^"]+)"', page) or \
        re.search(r'value="([^"]+)"[^>]*name="YII_CSRF_TOKEN"', page)
    return m.group(1) if m else ""


def rpc(method, *params):
    body = json.dumps({"method": method, "params": list(params), "id": 1}).encode()
    req = urllib.request.Request(BASE + "/admin/remotecontrol", body, {"Content-Type": "application/json"})
    data = json.loads(urllib.request.urlopen(req, timeout=300).read().decode())
    if data.get("error"):
        raise RuntimeError("%s: %s" % (method, data["error"]))
    return data["result"]


def plugin_id():
    return int(scalar("SELECT id FROM lime_plugins WHERE name = '%s'" % NAME))


def set_global(key, value):
    pid = plugin_id()
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = %s;\n"
        "INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, NULL, NULL, %s, %s);"
        % (pid, q(key), pid, q(key), q(json.dumps(value))))


def set_survey(sid, key, value):
    pid = plugin_id()
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model = 'Survey' AND model_id = %d AND `key` = %s;\n"
        "INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, 'Survey', %d, %s, %s);"
        % (pid, sid, q(key), pid, sid, q(key), q(json.dumps(value))))


def make_survey(title, questions, hidden=()):
    """questions: list of (code, type: S short / T long). Returns (sid, {code: form field})."""
    sid = int(rpc("add_survey", KEY, 0, title, "en", "A"))
    rpc("set_survey_properties", KEY, sid, {"anonymized": "N", "datestamp": "Y"})
    gid = int(rpc("add_group", KEY, sid, "Group", ""))
    cols = {r[0] for r in sql("SHOW COLUMNS FROM lime_questions")}
    fields = {}
    for order, (code, qt) in enumerate(questions, 1):
        row = {"parent_qid": 0, "sid": sid, "gid": gid, "type": qt, "title": code, "other": "N", "mandatory": "N",
               "encrypted": "N", "question_order": order, "scale_id": 0, "same_default": 0, "relevance": "1",
               "question_theme_name": "longfreetext" if qt == "T" else "shortfreetext", "same_script": 0,
               "modulename": ""}
        row = {k: v for k, v in row.items() if k in cols}
        qid = int(scalar("INSERT INTO lime_questions (%s) VALUES (%s); SELECT LAST_INSERT_ID();" % (
            ", ".join("`%s`" % k for k in row), ", ".join(q(v) for v in row.values()))))
        sql("INSERT INTO lime_question_l10ns (qid, question, help, language) VALUES (%d, %s, '', 'en');"
            % (qid, q("%s: question %s" % (title, code))))
        if code in hidden:
            sql("INSERT INTO lime_question_attributes (qid, attribute, value) VALUES (%d, 'hidden', '1');" % qid)
        fields[code] = "Q%d" % qid
    res = rpc("activate_survey", KEY, sid)
    if not (isinstance(res, dict) and res.get("status") == "OK"):
        raise RuntimeError("survey %s not activated: %s" % (title, res))
    set_survey(sid, "mode", 1)
    return sid, fields


def hidden_fields(page):
    fields = {}
    for tag in re.findall(r"<input[^>]*>", page):
        name = re.search(r"""name=(["'])(.+?)\1""", tag)
        if name and re.search(r"""type=["']hidden["']""", tag):
            value = re.search(r"""value=(["'])(.*?)\1""", tag)
            fields[htmllib.unescape(name.group(2))] = htmllib.unescape(value.group(2)) if value else ""
    return fields


def submit(browser, page_url, page, answers):
    m = re.search(r'<form[^>]*id="limesurvey"[^>]*action="([^"]*)"', page)
    if not m:
        raise RuntimeError("no survey form:\n" + page[:1500])
    fields = hidden_fields(page)
    fields.update(answers)
    fields["move"] = "movesubmit"
    return browser.post(urllib.parse.urljoin(page_url, htmllib.unescape(m.group(1)) or page_url), fields)


def query_of(url):
    return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(url).query).items()}


def evil(scenario):
    sh(COMPOSE + ["exec", "-T", "web", "sh", "-c", "cat > /tmp/evil.json"], stdin=json.dumps(scenario))


def start(browser, path):
    """Opens a page that should send the browser to the provider; returns the parameters of that redirect."""
    status, _, _, headers = browser.get(path, follow=False)
    location = headers.get("Location", "") or ""
    return status, location, query_of(location)


def good_claims(nonce_value, **over):
    now = int(time.time())
    claims = {"iss": EVIL, "aud": CLIENT_ID, "azp": CLIENT_ID, "sub": "evil-sub-1", "exp": now + 300, "iat": now,
              "nonce": nonce_value, "preferred_username": "mallory", "name": "Mallory Evil", "email": "mallory@evil.example",
              "email_verified": True, "realm_access": {"roles": ["survey-takers"]}}
    for k, v in over.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = v
    return claims


def survey_with_evil(sid, scenario_for_nonce, extra_path=""):
    """New browser: opens the survey, the fake provider answers with scenario_for_nonce(nonce). Returns the
    final (status, url, body) after the callback and the browser."""
    b = Browser()
    status, location, params = start(b, "/%d?lang=en%s" % (sid, extra_path))
    if not location.startswith(EVIL + "/auth"):
        raise RuntimeError("survey %d did not redirect to the fake provider: %s %s" % (sid, status, location))
    evil(scenario_for_nonce(params["nonce"]))
    s, u, body, _ = b.get(CALLBACK + "&" + urllib.parse.urlencode({"state": params["state"], "code": "evil-code"}))
    return s, u, body, b


def unlock():
    """Refused sign-ins count as failed logins of this IP: LimeSurvey locks it out after a few."""
    sql("DELETE FROM lime_failed_login_attempts;")


def admin_with_evil(claims_for_nonce):
    unlock()
    b = Browser()
    status, location, params = start(b, "/plugins/direct?plugin=%s&function=admin" % NAME)
    if not location.startswith(EVIL + "/auth"):
        raise RuntimeError("admin sign-in did not redirect to the fake provider: %s %s" % (status, location))
    evil({"status": 200, "json": {"access_token": "x"}, "id_claims": claims_for_nonce(params["nonce"])})
    s, u, body, _ = b.get(CALLBACK + "&" + urllib.parse.urlencode({"state": params["state"], "code": "evil-code"}))
    return "authentication/sa/logout" in body, body, b


def in_admin(body):
    return "authentication/sa/logout" in body


# ---------------------------------------------------------------- set-up

section("Stand")
try:
    status = urllib.request.urlopen(BASE + "/admin/authentication/sa/login", timeout=10).status
except Exception as e:  # noqa: BLE001
    print("The stand is not running (%s). Start it: KEEP=1 tests/integration/run.sh" % e)
    sys.exit(2)
unlock()
KEY = rpc("get_session_key", ADMIN, PASSWORD)
PID = plugin_id()
SAVED = sql("SELECT `key`, value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL" % PID)
CLIENT_ID = json.loads(dict((r[0], r[1]) for r in SAVED)["clientId"])
print("plugin id %d, client %s, %d global settings saved for restoring" % (PID, CLIENT_ID, len(SAVED)))
collation = scalar("SELECT COLLATION_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='limesurvey' "
                   "AND TABLE_NAME='lime_users' AND COLUMN_NAME='users_name'")
print("lime_users.users_name collation: %s" % collation)


def restore():
    unlock()
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL;" % PID)
    for key, value in SAVED:
        sql("INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, NULL, NULL, %s, %s);"
            % (PID, q(key), q(value)))
    subprocess.run(COMPOSE + ["exec", "-T", "web", "sh", "-c", "pkill -f 'php -S 127.0.0.1:18181' || true"],
                   capture_output=True)


try:
    # Surveys of this run
    S_KC, F_KC = make_survey("atk-keycloak", [("Q1", "T")])
    S_ROLE, F_ROLE = make_survey("atk-role", [("Q1", "T")])
    set_survey(S_ROLE, "allow", "realm_access.roles = survey-takers")
    print("surveys: keycloak-flow %d, role %d" % (S_KC, S_ROLE))

    # ------------------------------------------------------------ flow: state, code, session (real Keycloak)
    section("Flow: state, code, session (stand Keycloak)")
    b = Browser()
    st, body_url, body, _ = b.get(CALLBACK)
    check(st == 400 and "Your comment" not in body, "callback without state: 400", st)
    st, _, body, _ = b.get(CALLBACK + "&state=forged&code=x")
    check(st == 400, "callback with a forged state: 400", st)

    victim = Browser()
    _, loc, params = start(victim, "/%d?lang=en" % S_KC)
    check(loc.startswith(KC_ISSUER + "/protocol/openid-connect/auth"), "survey sends a stranger to Keycloak", loc)
    session_before = victim.cookie("LS-KSATEST")
    _, _, page, _ = victim.get(loc)
    st, _, _, hdr = victim.keycloak_login(page, "alice", "alice-pw", follow=False)
    callback_url = hdr.get("Location", "")
    check(callback_url.startswith(BASE + "/plugins/direct"), "Keycloak sends back to the callback", callback_url)

    attacker = Browser()
    st, url, body, _ = attacker.get(callback_url)
    check(url.startswith(KC_ISSUER) and "kc-form-login" in body and "atk-keycloak" not in body,
          "login CSRF: the victim's callback (code + state) in another browser only opens the sign-in form", (st, url))
    st, url, body, _ = attacker.get("/%d?lang=en" % S_KC)
    check(url.startswith(KC_ISSUER) and "atk-keycloak" not in body, "and that browser is not signed in afterwards", url)

    st, _, body, _ = victim.get(callback_url)
    check(st == 200 and "atk-keycloak: question Q1" in body, "the victim's own callback works (control)", st)
    check(victim.cookie("LS-KSATEST") != session_before, "session fixation: the session id changes after the sign-in")
    alive = [c for c in victim.jar if c.name == NAME]
    check(alive and alive[0].has_nonstandard_attr("HttpOnly"), "browser-session cookie is HttpOnly",
          [(c.name, c._rest) for c in alive])

    st, _, body, hdr = victim.get(callback_url, follow=False)
    fresh = query_of(hdr.get("Location", "") or "")
    check(hdr.get("Location", "").startswith(KC_ISSUER) and fresh.get("state") not in (None, params["state"]),
          "state replay: the same callback a second time is not used, a new sign-in starts", (st, hdr.get("Location")))

    random_part, note = params["state"].split(".")
    other = start(Browser(), "/%d?lang=en" % S_KC)[2]["state"].split(".")
    swapped = note[:40] + ("A" if note[40] != "A" else "B") + note[41:]
    for title, state in (("changed", random_part + "." + swapped), ("cut off", random_part + "." + note[:30]),
                         ("of another sign-in", random_part + "." + other[1]), ("only the note", "." + note),
                         ("a list", None)):
        query = "&state[]=x&code[]=y" if state is None else "&" + urllib.parse.urlencode({"state": state, "code": "x"})
        st, _, body, hdr = Browser().get(CALLBACK + query, follow=False)
        check(st == 400 and not hdr.get("Location"), "note in the state %s: 400, no sign-in is started" % title, st)
    check(str(S_KC) not in params["state"] and b"lang" not in base64.urlsafe_b64decode(note + "=="),
          "the state does not show the survey address")

    for agent in ("Mattermost-Bot/1.1", "Mozilla/4.0 (ms-office; MSOffice 16)"):
        st, url, body, _ = Browser().get("/%d?lang=en" % S_KC, headers={"User-Agent": agent})
        check("atk-keycloak" not in body and "question Q1" not in body,
              "User-Agent %s does not open the survey without a sign-in" % agent, (st, url))

    replay = Browser()
    _, loc2, params2 = start(replay, "/%d?lang=en" % S_KC)
    if "state" in params2:
        old_code = query_of(callback_url)["code"]
        st, _, body, _ = replay.get(CALLBACK + "&" + urllib.parse.urlencode({"state": params2["state"], "code": old_code}))
        check("did not succeed" in body and "atk-keycloak: question Q1" not in body,
              "code replay: a used code with a fresh state is refused by the provider", st)
    else:
        check(False, "code replay: could not start a second sign-in", loc2)

    st, _, body, hdr = Browser().get("/plugins/direct?plugin=%s&function=logout&sid=//evil.example" % NAME, follow=False)
    loc = hdr.get("Location", "")
    plr = query_of(loc).get("post_logout_redirect_uri", loc)
    check(plr.startswith(BASE + "/") and "evil.example" not in loc, "logout: sid cannot point the way back elsewhere", loc)

    # ------------------------------------------------------------ fake provider
    section("Broken answers of the provider (fake provider in the web container)")
    sh(COMPOSE + ["cp", os.path.join(HERE, "evil_idp.php"), "web:/tmp/evil_idp.php"])
    subprocess.Popen(COMPOSE + ["exec", "-d", "-T", "web", "php", "-S", "127.0.0.1:18181", "/tmp/evil_idp.php"]).wait()
    time.sleep(1)
    set_global("issuer", EVIL)
    S_EVIL, F_EVIL = make_survey("atk-evil", [("Q1", "T"), ("kcName", "S"), ("kcEmail", "S")], hidden=("kcEmail",))
    S_EVROLE, _ = make_survey("atk-evil-role", [("Q1", "T")])
    set_survey(S_EVROLE, "allow", "realm_access.roles = survey-takers")
    print("surveys: evil %d, evil-role %d" % (S_EVIL, S_EVROLE))

    def token(claims, **extra):
        return lambda nonce: {"status": 200, "json": dict({"access_token": "x"}, **extra), "id_claims": claims(nonce)}

    st, url, body, _ = survey_with_evil(S_EVIL, token(lambda n: good_claims(n)))
    check("atk-evil: question Q1" in body, "a correct token from the fake provider lets in (control)", body[:300])
    last = json.loads(sh(COMPOSE + ["exec", "-T", "web", "cat", "/tmp/evil-last-request.json"]))
    check(last["auth"] == "present" and last["post"].get("code_verifier") and last["post"].get("grant_type") ==
          "authorization_code", "the token request carries client authentication and the PKCE verifier")

    now = int(time.time())
    broken = [
        ("issuer of another realm", token(lambda n: good_claims(n, iss=EVIL + "/realms/other"))),
        ("issuer with a trailing slash", token(lambda n: good_claims(n, iss=EVIL + "/"))),
        ("no issuer", token(lambda n: good_claims(n, iss=None))),
        ("audience of another client", token(lambda n: good_claims(n, aud="other-client", azp="other-client"))),
        ("several audiences, azp another client", token(lambda n: good_claims(n, aud=[CLIENT_ID, "other"], azp="other"))),
        ("no audience", token(lambda n: good_claims(n, aud=None))),
        ("expired", token(lambda n: good_claims(n, exp=now - 600))),
        ("no exp", token(lambda n: good_claims(n, exp=None))),
        ("exp as text", token(lambda n: good_claims(n, exp="never"))),
        ("nonce of another sign-in", token(lambda n: good_claims("forged-nonce"))),
        ("no nonce", token(lambda n: good_claims(n, nonce=None))),
        ("nonce as a list", token(lambda n: good_claims(n, nonce=[n]))),
        ("no sub", token(lambda n: good_claims(n, sub=None))),
        ("empty sub", token(lambda n: good_claims(n, sub=""))),
        ("sub as an object", token(lambda n: good_claims(n, sub={"a": 1}))),
        ("id_token not a JWT", lambda n: {"status": 200, "json": {"access_token": "x"}, "id_token": "garbage"}),
        ("id_token with a broken payload", lambda n: {"status": 200, "json": {}, "id_token": "eyJhbGciOiJub25lIn0.!!!.x"}),
        ("id_token as a list", lambda n: {"status": 200, "json": {}, "id_token": ["a.b.c"]}),
        ("no id_token", lambda n: {"status": 200, "json": {"access_token": "x"}}),
        ("token endpoint error 400", lambda n: {"status": 400, "json": {"error": "invalid_grant"}}),
        ("token endpoint 200 with HTML", lambda n: {"status": 200, "id_token": None, "json": []}),
    ]
    for title, scenario in broken:
        st, url, body, _ = survey_with_evil(S_EVIL, scenario)
        check("atk-evil: question Q1" not in body and "did not succeed" in body,
              "refused: %s" % title, "status %s %s" % (st, body[:300]))

    st, url, body, _ = survey_with_evil(S_EVIL, token(lambda n: good_claims(n, sub="evil-at-list"), access_token=["x"]))
    check("atk-evil: question Q1" in body and "PHP warning" not in body,
          "access_token that is not a string: ignored, no PHP error (sign-in by the ID token)", body[:300])

    b = Browser()
    _, loc, params = start(b, "/%d?lang=en" % S_EVIL)
    st, _, body, _ = b.get(CALLBACK + "&" + urllib.parse.urlencode({
        "state": params["state"], "error": "access_denied", "error_description": "<script>alert(1)</script>"}))
    check("<script>alert(1)</script>" not in body and "atk-evil: question Q1" not in body,
          "error from the provider: not signed in, error_description not shown raw")

    st, url, body, person = survey_with_evil(S_EVROLE, token(lambda n: good_claims(n, realm_access={"roles": []},
                                                                                       sub="evil-logout")))
    link = re.search(r'href="([^"]*function=logout[^"]*)"', body)
    check(link and "t=" in htmllib.unescape(link.group(1)), "access denied page: the sign-out link carries a token",
          link.group(0) if link else body[:300])
    for title, extra in (("without token", ""), ("with a forged token", "&t=forged")):
        st, _, _, hdr = person.get("/plugins/direct?plugin=%s&function=logout&sid=%d%s" % (NAME, S_EVROLE, extra),
                                   follow=False)
        st2, _, _, hdr2 = person.get("/%d?lang=en" % S_EVROLE, follow=False)
        check(not hdr.get("Location", "").startswith(EVIL) and not hdr2.get("Location", "").startswith(EVIL),
              "logout from another site (%s): the person stays signed in" % title, (hdr.get("Location"), hdr2.get("Location")))

    # ------------------------------------------------------------ rules and the log
    section("Deny rules and the log against tricky values")
    S_DENY, _ = make_survey("atk-deny", [("Q1", "T")])
    set_survey(S_DENY, "deny", "name = *OU=Bots*")
    st, url, body, _ = survey_with_evil(S_DENY, token(lambda n: good_claims(n, name="Mallory", sub="evil-deny-0")))
    check("atk-deny: question Q1" in body, "a person outside the Deny rule gets in (control)", body[:300])
    for title, name in (("as it is", "CN=x,OU=Bots,DC=x"), ("with a line break", "CN=x\n,OU=Bots,DC=x\ny"),
                        ("with a line break at the end", "CN=x,OU=Bots,DC=x\n"), ("in lower case", "cn=x,ou=bots,dc=x"),
                        ("long", "x" * 200000 + "OU=Bots" + "y" * 200000)):
        st, url, body, _ = survey_with_evil(S_DENY, token(lambda n, v=name: good_claims(n, name=v, sub="evil-deny")))
        check("atk-deny: question Q1" not in body and "Access denied" in body, "Deny matches the value %s" % title, body[:300])

    forged = "FORGED-" + str(now)
    survey_with_evil(S_EVROLE, token(lambda n: good_claims(
        n, preferred_username="x\n2026/01/01 00:00:00 [error] %s\r%s" % (forged, forged), realm_access={"roles": []}, sub="evil-log")))
    log = sh(COMPOSE + ["exec", "-T", "web", "sh", "-c", "cat tmp/runtime/plugin.log* 2>/dev/null || true"])
    lines = [line for line in re.split(r"[\r\n]", log) if forged in line]
    check(lines and not any(line.startswith(("2026/01/01", "FORGED")) for line in lines),
          "a line break in the login does not write a line of its own into the log", lines or "nothing in the log")

    # ------------------------------------------------------------ output of claims
    section("Values from the token in the pages")
    xss = '<img src=x onerror=alert(1)>"\'><svg onload=alert(2)>'
    st, url, body, _ = survey_with_evil(S_EVROLE, token(lambda n: good_claims(
        n, preferred_username=xss, name=xss, realm_access={"roles": []}, sub="evil-xss")))
    check("Access denied" in body and "<img src=x" not in body and "<svg onload" not in body,
          "refused survey: name from the token shown as text", body[:400])

    st, url, body, _ = survey_with_evil(S_EVIL, token(lambda n: good_claims(n, name=xss, sub="evil-xss2")))
    tag = re.search(r'<input[^>]*id="answer%s"[^>]*>' % F_EVIL["kcName"], body)
    check(tag and "<img src=x" not in body and "<svg onload" not in body,
          "kcName field: value from the token escaped", tag.group(0) if tag else body[:400])

    tricky = "A$0B\\0C${1}D"
    st, url, body, _ = survey_with_evil(S_EVIL, token(lambda n: good_claims(n, name=tricky, sub="evil-dollar")))
    tag = re.search(r'<input[^>]*id="answer%s"[^>]*>' % F_EVIL["kcName"], body)
    found = re.search(r'value="([^"]*)"', tag.group(0)) if tag else None
    value = htmllib.unescape(found.group(1)) if found else (tag.group(0) if tag else None)
    check(value == tricky, "kcName field: $0 / \\0 in the name are shown as they are (not as regex references)",
          "shown %r, expected %r" % (value, tricky))

    # ------------------------------------------------------------ kc* fields cannot be spoofed
    section("kc* fields cannot be set by the respondent")
    spoof = "spoof@evil.example"
    st, url, body, b = survey_with_evil(
        S_EVIL, token(lambda n: good_claims(n, sub="evil-prefill", email="real@example.org")),
        "&kcEmail=%s&%s=%s&kcName=Spoofed" % (spoof, F_EVIL["kcEmail"], spoof))
    st2, _, body2, _ = submit(b, url, body, {F_EVIL["Q1"]: "x", F_EVIL["kcEmail"]: spoof, F_EVIL["kcName"]: "Spoofed"})
    row = sql("SELECT `%s`, `%s` FROM lime_responses_%d ORDER BY id DESC LIMIT 1" % (F_EVIL["kcEmail"], F_EVIL["kcName"], S_EVIL))
    check(row and row[0][0] == "real@example.org" and row[0][1] == "Mallory Evil",
          "prefill from the address and the POST cannot change hidden kcEmail and kcName", row)

    # ------------------------------------------------------------ admin panel
    section("Admin panel")
    for key, value in (("adminLogin", 1), ("adminAllow", "realm_access.roles = survey-takers"), ("adminDeny", ""),
                       ("adminCreateUsers", 0)):
        set_global(key, value)
    users = {r[1].lower(): r for r in sql("SELECT uid, users_name, email FROM lime_users")}
    print("LimeSurvey users: %s" % ", ".join(sorted(users)))

    unlock()
    a = Browser()
    _, _, page, _ = a.get("/admin/authentication/sa/login?direct=1")
    st, _, body, _ = a.post("/admin/authentication/sa/login", {
        "YII_CSRF_TOKEN": csrf(page), "authMethod": NAME, "user": "alice", "password": "",
        "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
    check(not in_admin(body), "login form posted with authMethod of the plugin, without a sign-in: refused")

    ok, body, _ = admin_with_evil(lambda n: good_claims(n, preferred_username="ADMIN", email="x@evil.example",
                                                         sub="evil-admin"))
    check(not ok, "login ADMIN (first administrator, other case): refused")

    target = next((u for u in ("alice", "bob", "carol") if u in users), None)
    if target:
        variants = {
            "accented": target[0].replace("a", "á").replace("o", "ó").replace("c", "ç") + target[1:] if target[0] in "aoc"
            else "".join({"a": "á", "o": "ó", "e": "é", "i": "í"}.get(ch, ch) for ch in target),
            "fullwidth": "".join(chr(ord(ch) + 0xFEE0) for ch in target),
        }
        for title, login in variants.items():
            ok, body, _ = admin_with_evil(lambda n, login=login: good_claims(
                n, preferred_username=login, email="lookalike@evil.example", email_verified=False,
                sub="evil-look-" + title))
            check(not ok, "login %r (%s) is not the LimeSurvey user %r" % (login, title, target))

        email = users[target][2]
        for verified in ("false", "no", 0, None):
            ok, body, _ = admin_with_evil(lambda n, v=verified: good_claims(
                n, preferred_username="unknown-%s" % v, email=email, email_verified=v, sub="evil-mail-%s" % v))
            check(not ok, "e-mail of %r with email_verified=%r: not used to find the user" % (target, verified))
    else:
        check(False, "no LimeSurvey user alice/bob/carol to impersonate (run the integration tests first)", users)

    ok, body, _ = admin_with_evil(lambda n: good_claims(n, preferred_username="mallory2", name=xss, sub="evil-noadm",
                                                         realm_access={"roles": []}))
    check(not ok and "<img src=x" not in body and "<svg onload" not in body,
          "refused admin sign-in: name from the token shown as text")

    if target:
        uid = users[target][0]
        old = scalar("SELECT user_status FROM lime_users WHERE uid = %s" % uid)
        sql("UPDATE lime_users SET user_status = 0 WHERE uid = %s" % uid)
        ok, body, _ = admin_with_evil(lambda n: good_claims(n, preferred_username=target, sub="evil-disabled"))
        sql("UPDATE lime_users SET user_status = %s WHERE uid = %s" % (old if old is not None else 1, uid))
        check(not ok, "user disabled in LimeSurvey: refused")

    ok, body, b = admin_with_evil(lambda n: good_claims(n, preferred_username="mallory-new", sub="evil-ok"))
    set_global("adminLogin", 0)
    st, _, body, _ = Browser().get("/admin/authentication/sa/login")
    b2 = Browser()
    _, loc, params = start(b2, "/%d?lang=en" % S_EVIL)
    evil({"status": 200, "json": {}, "id_claims": good_claims(params["nonce"], sub="evil-mix")})
    b2.get(CALLBACK + "&" + urllib.parse.urlencode({"state": params["state"], "code": "c"}))
    st, _, body, _ = b2.get("/admin/authentication/sa/login")
    check(not in_admin(body), "a survey sign-in does not open the admin panel")
    set_global("adminLogin", 1)

    # ------------------------------------------------------------ plugin settings page
    section("Plugin settings page")
    # Whoever may open the settings but does not know the secret must not be able to send it to a server of their own
    set_global("issuer", KC_ISSUER)
    boss = Browser()
    _, _, page, _ = boss.get("/admin/authentication/sa/login?direct=1")
    boss.post("/admin/authentication/sa/login", {
        "YII_CSRF_TOKEN": csrf(page), "authMethod": "Authdb", "user": ADMIN, "password": PASSWORD,
        "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
    configure = "/admin/pluginmanager/sa/configure/id/%d" % PID
    _, _, page, _ = boss.get(configure)
    check("Client secret" in page, "the administrator opens the settings (control)", page[:300])
    for title, value in (("another server", EVIL), ("another server, spaces around", "  %s  " % EVIL)):
        _, _, page, _ = boss.get(configure)
        boss.post(configure, {"YII_CSRF_TOKEN": csrf(page), "issuer": value, "clientSecret": "", "save": "save"})
        stored = scalar("SELECT value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = 'issuer'" % PID)
        check(json.loads(stored) == KC_ISSUER, "issuer changed to %s without the client secret: refused" % title, stored)

    st, url, body, _ = Browser().get("/admin/pluginmanager/sa/configure/id/%d" % PID)
    check("Client secret" not in body and ("authentication/sa/login" in url or st in (401, 403)),
          "anonymous visitor: no plugin settings", (st, url))

finally:
    restore()

section("Result")
failed = results.count(False)
print("%d attacks, %d refused, %d FAILED" % (len(results), results.count(True), failed))
sys.exit(1 if failed else 0)
