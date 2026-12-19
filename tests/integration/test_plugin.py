#!/usr/bin/env python3
"""Integration scenarios for KeycloakSurveyAndAdminAccess (run by run.sh; standard library only).

The containers come from docker-compose.yml: LimeSurvey is installed, the plugin is not, Keycloak has
the realm "test" (realm-test.json): alice has the role survey-takers and is in the directory folder
Personnel (claim ldap_dn), bob has no role and is a contractor (folder Company guests), eve has no role and an apostrophe in her name (Keycloak does not allow < > in names).
Steps go in order and share state; the first failure stops the run.
"""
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
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "docker-compose.yml")]
BASE = "http://localhost:%s/index.php" % os.environ.get("KSA_PORT", "8099")
ZIP = os.environ["KSA_ZIP"]
ADMIN, PASSWORD = "admin", os.environ.get("KSA_ADMIN_PASSWORD", "Ksa-test-2026")
NAME = "KeycloakSurveyAndAdminAccess"
ISSUER = "http://keycloak:18080/realms/test"
passed = 0

# The test script is the "browser": "keycloak" is the published port on this machine
_getaddrinfo = socket.getaddrinfo


def _resolve(host, *args, **kwargs):
    return _getaddrinfo("127.0.0.1" if host == "keycloak" else host, *args, **kwargs)


socket.getaddrinfo = _resolve


# ---------------------------------------------------------------- helpers

def step(title):
    print("\n== " + title, flush=True)


def check(cond, what, detail=None):
    global passed
    if not cond:
        print("FAIL  " + what + ("" if detail is None else "\n      " + str(detail)[:3000]))
        sys.exit(1)
    passed += 1
    print("ok    " + what)


def sh(args, stdin=None):
    r = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("%s\n%s%s" % (" ".join(args), r.stdout, r.stderr))
    return r.stdout


def sql(query):
    """Runs SQL in the test database, returns rows as lists of strings (NULL -> None)."""
    out = sh(COMPOSE + ["exec", "-T", "db", "mysql", "-ulimesurvey", "-plimesurvey", "-N", "-B", "limesurvey"],
             stdin=query)
    return [[None if v == "NULL" else v for v in line.split("\t")] for line in out.splitlines()]


def scalar(query):
    rows = sql(query)
    return rows[0][0] if rows else None


def web_sh(command):
    return sh(COMPOSE + ["exec", "-T", "-u", "www-data", "web", "sh", "-c", command])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    """Cookie jar + optional redirects; one instance per person."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.follow = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.nofollow = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def get(self, url, data=None, headers=None, follow=True):
        """Returns (status, final url, body, headers)."""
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

    def keycloak_login(self, login_page, user, password):
        """Fills the Keycloak login form shown in login_page; returns the page LimeSurvey shows after it."""
        m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', login_page)
        if not m:
            raise RuntimeError("no Keycloak login form:\n" + login_page[:1500])
        return self.post(htmllib.unescape(m.group(1)), {"username": user, "password": password, "credentialId": ""})

    def open_survey(self, sid, user, password, extra=""):
        """Opens the survey; signs in at Keycloak when asked. Returns (status, final url, body)."""
        status, url, body, _ = self.get("/%d?lang=en%s" % (sid, extra))
        if url.startswith("http://keycloak:18080/"):
            status, url, body, _ = self.keycloak_login(body, user, password)
        return status, url, body


def csrf(html):
    m = re.search(r'name="YII_CSRF_TOKEN"[^>]*value="([^"]+)"', html) or \
        re.search(r'value="([^"]+)"[^>]*name="YII_CSRF_TOKEN"', html)
    if not m:
        raise RuntimeError("no CSRF token on the page")
    return m.group(1)


admin = Browser()


def admin_login():
    _, _, html, _ = admin.get("/admin/authentication/sa/login")
    _, _, body, _ = admin.post("/admin/authentication/sa/login", {
        "YII_CSRF_TOKEN": csrf(html), "authMethod": "Authdb", "user": ADMIN, "password": PASSWORD,
        "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
    return "authentication/sa/logout" in body


def post_multipart(browser, path, fields, file_field, filename, content):
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (boundary, k, v)).encode())
    parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
                  'Content-Type: application/zip\r\n\r\n' % (boundary, file_field, filename)).encode())
    parts.append(content + b"\r\n")
    parts.append(("--%s--\r\n" % boundary).encode())
    return browser.get(path, b"".join(parts), {"Content-Type": "multipart/form-data; boundary=" + boundary})


def rpc(method, *params):
    body = json.dumps({"method": method, "params": list(params), "id": 1}).encode()
    req = urllib.request.Request(BASE + "/admin/remotecontrol", body, {"Content-Type": "application/json"})
    data = json.loads(urllib.request.urlopen(req, timeout=300).read().decode())
    if data.get("error"):
        raise RuntimeError("%s: %s" % (method, data["error"]))
    return data["result"]


def plugin_id():
    return int(scalar("SELECT id FROM lime_plugins WHERE name = '%s'" % NAME))


def set_survey_setting(sid, key, value):
    pid = plugin_id()
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model = 'Survey' AND model_id = %d AND `key` = '%s';\n"
        "INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, 'Survey', %d, '%s', '%s');"
        % (pid, sid, key, pid, sid, key, json.dumps(value).replace("\\", "\\\\").replace("'", "''")))


def set_plugin(key, value):
    pid = plugin_id()
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = '%s';\n"
        "INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, NULL, NULL, '%s', '%s');"
        % (pid, key, pid, key, json.dumps(value)))


def make_survey(title, anonymized, qtype="T", code="Q1", more=()):
    """One group, one optional free text question (and more (code, type) questions); all on one page.
    Returns (sid, form field of the first question[, {code: form field} of the others])."""
    sid = int(rpc("add_survey", KEY, 0, title, "en", "A"))
    res = rpc("set_survey_properties", KEY, sid, {"anonymized": "Y" if anonymized else "N", "datestamp": "Y"})
    check(all(v is True for v in res.values()), "%s: properties set" % title, res)
    gid = int(rpc("add_group", KEY, sid, "Group", ""))
    cols = {r[0] for r in sql("SHOW COLUMNS FROM lime_questions")}
    fields = {}
    for order, (qcode, qt) in enumerate(((code, qtype),) + tuple(more), 1):
        q = {"parent_qid": 0, "sid": sid, "gid": gid, "type": qt, "title": qcode, "other": "N", "mandatory": "N",
             "encrypted": "N", "question_order": order, "scale_id": 0, "same_default": 0, "relevance": "1",
             "question_theme_name": "longfreetext" if qt == "T" else "shortfreetext", "same_script": 0, "modulename": ""}
        q = {k: v for k, v in q.items() if k in cols}
        qid = int(scalar("INSERT INTO lime_questions (%s) VALUES (%s); SELECT LAST_INSERT_ID();" % (
            ", ".join("`%s`" % k for k in q), ", ".join("'%s'" % v for v in q.values()))))
        text = "Your comment, %s?" % title if order == 1 else "Question %s" % qcode
        sql("INSERT INTO lime_question_l10ns (qid, question, help, language) VALUES (%d, '%s', '', 'en');" % (qid, text))
        fields[qcode] = "Q%d" % qid  # LimeSurvey 7: response column and form field of a simple question
    res = rpc("activate_survey", KEY, sid)
    check(isinstance(res, dict) and res.get("status") == "OK", "%s: activated (%d)" % (title, sid), res)
    if more:
        return sid, fields[code], fields
    return sid, fields[code]


def submit(browser, page_url, body, field, answer, more=None):
    """Submits the one-page survey shown in body (more: other form fields => answers)."""
    m = re.search(r'<form[^>]*id="limesurvey"[^>]*action="([^"]*)"', body)
    if not m:
        raise RuntimeError("no survey form:\n" + body[:2000])
    fields = {}
    for tag in re.findall(r"<input[^>]*>", body):
        # LimeSurvey writes some hidden fields (fieldnames, relevance*) with single quotes
        name = re.search(r"""name=(["'])(.+?)\1""", tag)
        if name and re.search(r"""type=["']hidden["']""", tag):
            value = re.search(r"""value=(["'])(.*?)\1""", tag)
            fields[htmllib.unescape(name.group(2))] = htmllib.unescape(value.group(2)) if value else ""
    check("fieldnames" in fields, "form has the list of fields (fieldnames)", sorted(fields))
    fields[field] = answer
    fields.update(more or {})
    fields["move"] = "movesubmit"
    action = htmllib.unescape(m.group(1)) or page_url
    return browser.post(urllib.parse.urljoin(page_url, action), fields)


def token_in(url):
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("token", [None])[0] or \
        (re.search(r"/token/([0-9a-f]+)", url) or [None, None])[1]


def responses(sid):
    return sql("SELECT id, submitdate, %s FROM lime_responses_%d" % (
        "token" if "token" in {r[0] for r in sql("SHOW COLUMNS FROM lime_responses_%d" % sid)} else "NULL", sid))


def no_php_errors(body):
    return not re.search(r"(PHP (Warning|Notice|Error)|CException|Stack trace|Fatal error)", body)


# ---------------------------------------------------------------- scenarios

step("Keycloak is up")
for _ in range(90):
    try:
        urllib.request.urlopen(ISSUER + "/.well-known/openid-configuration", timeout=5)
        break
    except Exception:
        time.sleep(2)
status, _, body, _ = Browser().get(ISSUER + "/.well-known/openid-configuration")
check(status == 200 and json.loads(body)["issuer"] == ISSUER, "realm test answers with issuer " + ISSUER)

step("Admin login, plugin from the release zip")
check(admin_login(), "logged in to the admin interface")
_, _, html, _ = admin.get("/admin/pluginmanager/sa/index")
with open(ZIP, "rb") as f:
    status, url, body, _ = post_multipart(admin, "/admin/pluginmanager/sa/upload", {"YII_CSRF_TOKEN": csrf(html)},
                                          "the_file", os.path.basename(ZIP), f.read())
check("uploadConfirm" in url and NAME in body, "zip accepted", url)
admin.post("/admin/pluginmanager/sa/installUploadedPlugin", {"YII_CSRF_TOKEN": csrf(body), "isUpdate": "false"})
row = sql("SELECT id, active, load_error FROM lime_plugins WHERE name = '%s'" % NAME)
check(row and row[0][2] in (None, "0"), "plugin installed, no load error", row)
check(web_sh("ls /var/www/html/upload/plugins/%s" % NAME).split() ==
      sorted(["CHANGELOG.md", "KeycloakSurveyAndAdminAccess.php", "LICENSE.txt", "README.md", "config.xml", "locale", "src"]),
      "only runtime files are installed")
_, _, html, _ = admin.get("/admin/pluginmanager/sa/index")
admin.post("/admin/pluginmanager/sa/activate", {"YII_CSRF_TOKEN": csrf(html), "pluginId": str(plugin_id())})
check(scalar("SELECT active FROM lime_plugins WHERE name = '%s'" % NAME) == "1", "plugin activated")

step("Plugin settings")
configure = "/admin/pluginmanager/sa/configure/id/%d" % plugin_id()
status, _, body, _ = admin.get(configure)
check(status == 200 and "The provider is not configured" in body and no_php_errors(body), "page says: not configured")
fields = {"YII_CSRF_TOKEN": csrf(body), "issuer": ISSUER + "/", "clientId": "limesurvey-respondents",
          "clientSecret": "test-client-secret", "scopes": "openid profile email phone", "maxAuthAge": "12"}
admin.post(configure, fields)
status, _, body, _ = admin.get(configure)
check("The provider answers." in body, "provider answers after saving", re.findall(r"text-(?:danger|success)\">[^<]*", body))
check("test-client-secret" not in body, "secret is not sent back to the browser")
check("/index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&amp;function=callback" in body, "redirect URI shown")
stored = scalar("SELECT value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = 'clientSecret'"
                % plugin_id())
check(stored and "test-client-secret" not in stored, "secret is stored encrypted")
fields.update({"YII_CSRF_TOKEN": csrf(body), "clientSecret": ""})
admin.post(configure, fields)
check(scalar("SELECT value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = 'clientSecret'"
             % plugin_id()) == stored, "saving with an empty secret keeps the secret")
check(scalar("SELECT value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = 'issuer'"
             % plugin_id()).endswith('test"'), "trailing slash of the issuer removed")
status, _, body, _ = admin.get(configure)
check("User-Agent: ms-office" in body, "requests not to send to Keycloak: the usual rules are filled in")
check('id="ksa-checks"' in body and "What to fix" in body and no_php_errors(body), "plugin page starts with What to fix")
check("the protected surveys open to everybody" in body, "What to fix: note that a switched off plugin opens the surveys")

step("Settings that are refused, and who changed what")


def stored_setting(key):
    """The JSON as it is stored (the mysql client doubles backslashes)."""
    value = scalar("SELECT value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = '%s'" % (plugin_id(), key))
    return value.replace("\\\\", "\\") if value else value


def plugin_log():
    return web_sh("cat tmp/runtime/plugin.log 2>/dev/null || true")


def audit_rows():
    return sql("SELECT uid, entity, entityid, action, fields, oldvalues, newvalues FROM lime_auditlog_log WHERE `action` = 'update' ORDER BY id")


# LimeSurvey's own plugin: installed with LimeSurvey, switched off; its table appears when it is switched on
sql("CREATE TABLE lime_auditlog_log (id int AUTO_INCREMENT PRIMARY KEY, created datetime, uid varchar(255), entity varchar(255), "
    "entityid varchar(255), `action` varchar(255), fields text, oldvalues text, newvalues text);\n"
    "INSERT INTO lime_plugins (name, plugin_type, active, version) SELECT 'AuditLog', 'core', 0, '1.0' FROM DUAL "
    "WHERE NOT EXISTS (SELECT 1 FROM lime_plugins WHERE name = 'AuditLog');\n"
    "UPDATE lime_plugins SET active = 1 WHERE name = 'AuditLog';")
OTHER = "http://keycloak:18080/realms/other"
fields.update({"YII_CSRF_TOKEN": csrf(admin.get(configure)[2]), "issuer": OTHER, "clientSecret": ""})
_, _, body, _ = admin.post(configure, fields)
check(json.loads(stored_setting("issuer")) == ISSUER, "another provider without the client secret: refused", stored_setting("issuer"))
check("enter the client secret again" in body, "and the page says why")
fields.update({"YII_CSRF_TOKEN": csrf(admin.get(configure)[2]), "issuer": ""})
admin.post(configure, fields)
check(json.loads(stored_setting("issuer")) == ISSUER, "clearing the address first does not help either")
fields.update({"YII_CSRF_TOKEN": csrf(admin.get(configure)[2]), "issuer": OTHER, "clientSecret": "test-client-secret"})
admin.post(configure, fields)
check(json.loads(stored_setting("issuer")) == OTHER, "with the secret the address changes")
fields.update({"YII_CSRF_TOKEN": csrf(admin.get(configure)[2]), "issuer": ISSUER})
admin.post(configure, fields)
fields["clientSecret"] = ""
check(json.loads(stored_setting("issuer")) == ISSUER, "and back")
_, _, body, _ = admin.post(configure, dict(fields, YII_CSRF_TOKEN=csrf(admin.get(configure)[2]), noRedirect="User-Agent: Mozilla"))
check("match ordinary browsers: User-Agent: Mozilla" in body, "a rule that matches every browser is refused", re.findall("not changed.{80}", body))
check("Mozilla" not in (stored_setting("noRedirect") or ""), "and not saved")
rows = audit_rows()
check(rows and rows[-1][0] == "1" and rows[-1][1] == "plugin " + NAME and "issuer" in rows[-1][4], "AuditLog: who changed the issuer", rows[-1:])
log = plugin_log()
check('Plugin settings changed by user 1 "admin"' in log and 'issuer: "%s" -> "%s"' % (ISSUER, OTHER) in log, "log: who changed what", log[-600:])
check("test-client-secret" not in log and "test-client-secret" not in str(rows), "the secret itself is in neither")
before = len(audit_rows())
admin.post(configure, dict(fields, YII_CSRF_TOKEN=csrf(admin.get(configure)[2])))
check(len(audit_rows()) == before, "saving without changes writes nothing")

step("Surveys")
sql("DELETE FROM lime_settings_global WHERE stg_name = 'RPCInterface';\n"
    "INSERT INTO lime_settings_global (stg_name, stg_value) VALUES ('RPCInterface', 'json');")
KEY = rpc("get_session_key", ADMIN, PASSWORD)
S_OPEN, F_OPEN = make_survey("open", True)
S_GATE, F_GATE = make_survey("gate", True)
S_ROLE, F_ROLE = make_survey("role", True)
S_DN, F_DN = make_survey("staff", True)
S_NOT, F_NOT = make_survey("notalice", True)
S_BAD, F_BAD = make_survey("badrule", True)
KC = (("kcName", "S"), ("kcLogin", "S"), ("kcMiddle", "S"), ("kcPhone", "S"), ("kcemail", "S"), ("kcFamily", "T"), ("kcGiven", "S"))
S_KC, F_KC, KCF = make_survey("fields", True, "T", "Q1", KC)
S_SET, _ = make_survey("settings", True)
S_COPY, F_COPY = make_survey("copy", False, "S", "kcEmail")  # like a copy of a protected survey: sign-in not set
sql("INSERT INTO lime_question_attributes (qid, attribute, value, language) VALUES (%s, 'hidden', '1', '');" % KCF["kcGiven"][1:])
for sid in (S_GATE, S_ROLE, S_DN, S_NOT, S_BAD, S_KC):
    set_survey_setting(sid, "mode", 1)
set_survey_setting(S_ROLE, "allow", "realm_access.roles = survey-takers\nrealm_access.roles = managers")
set_survey_setting(S_DN, "allow", "# staff only\nldap_dn = *,OU=Personnel,OU=Users,*")
set_survey_setting(S_DN, "deny", "ldap_dn = *,OU=Bots,*")
set_survey_setting(S_NOT, "deny", "preferred_username = ALICE\npreferred_username = carol")
set_survey_setting(S_BAD, "allow", "roles contain survey-takers")
set_survey_setting(S_OPEN, "mode", 0)
set_survey_setting(S_NOT, "mode", 1)

step("Survey settings show the plugin")
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_DN)
if status != 200 or NAME not in body:
    status, _, body, _ = admin.get("/admin/survey/sa/rendersidemenulink/subaction/plugins/surveyid/%d" % S_DN)
check(status == 200 and "Who can take this survey" in body and "Only people signed in with Keycloak" in body and no_php_errors(body),
      "survey settings: on/off and notes", status)
check("How to write the conditions" in body and "Allowed (this survey): ldap_dn = *,OU=Personnel,OU=Users,*." in body
      and "Denied (this survey): ldap_dn = *,OU=Bots,*." in body, "conditions explained, summary shown",
      (re.findall(r".{60}ldap_dn.{80}", body)[:4], "How to write" in body))
check("Nothing about the person is stored" in body, "no kc* questions: nothing stored")
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_BAD)
check("Condition not understood, so nobody gets in: roles contain survey-takers" in body, "a broken condition is shown")

_, _, html, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_SET)
prefix = "plugin[%s]" % NAME
before = len(audit_rows())
admin.post("/admin/database/index/updatesurveylocalesettings", {
    "YII_CSRF_TOKEN": csrf(html), "sid": str(S_SET), "surveyid": str(S_SET), "action": "updatesurveylocalesettings", "language": "en",
    prefix + "[mode]": "1", prefix + "[allow]": "", prefix + "[deny]": "preferred_username = nobody\r\n# second line"})
check(sql("SELECT value FROM lime_plugin_settings WHERE model = 'Survey' AND model_id = %d AND `key` = 'mode'" % S_SET) == [["1"]],
      "survey settings saved from the page")
rows = audit_rows()
check(len(rows) == before + 1 and rows[-1][1:5] == ["survey", str(S_SET), "update", "mode,deny"], "AuditLog: survey settings changed", rows[-1:])
check('Settings of survey %d changed by user 1 "admin": mode: "0" -> "1"; deny: "" -> "preferred_username = nobody # second line"' % S_SET
      in plugin_log(), "log: the same, in one line")

step("What to fix: surveys")
status, _, body, _ = admin.get(configure)
check(no_php_errors(body), "plugin page without PHP errors")
check('data-ksa-survey="%d"' % S_COPY in body and "Is it a copy of a protected survey?" in body,
      "the copy with kc* questions and without the sign-in is listed as an error")
check('data-ksa-survey="%d"' % S_BAD in body, "the survey with a broken condition is listed")
check('data-ksa-survey="%d"' % S_OPEN not in body, "an open survey without kc* questions is not listed")
check("Only &quot;Deny&quot; lines" in body and "Condition on &quot;preferred_username&quot;" in body,
      "notalice: only Deny lines, condition on a claim people may change")
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_KC)
check("&quot;Anonymized responses&quot; is on" in body and 'data-ksa-level="warning"' in body,
      "survey settings: anonymized responses with kc* questions")
check("kcName, kcLogin, kcMiddle, kcemail" in body and "types any value" in body,
      "survey settings: note on locked kc* fields without a value in the account")
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_COPY)
check("Is it a copy of a protected survey?" in body and 'data-ksa-level="error"' in body, "survey settings of the copy: the same error")

step("Only https addresses of the provider")
web_sh("sed -i \"s/'allowHttp' => true/'allowHttp' => false/\" application/config/config.php")
time.sleep(3)  # opcache looks at changed files every 2 seconds
try:
    status, _, body, _ = admin.get(configure)
    check("does not start with https://" in body and "The provider answers." not in body, "plugin page: plain http issuer refused",
          re.findall(r"text-(?:danger|success)\">[^<]*", body)[:3])
    status, url, body, _ = Browser().get("/%d?lang=en" % S_GATE)
    check(not url.startswith("http://keycloak") and "not available" in body and no_php_errors(body),
          "survey: no sign-in over plain http, an error instead", url)
finally:
    web_sh("sed -i \"s/'allowHttp' => false/'allowHttp' => true/\" application/config/config.php")
    time.sleep(3)
status, _, body, _ = admin.get(configure)
check("The provider answers." in body, "with allowHttp (test setup) the provider answers again")

step("Mode off: the survey opens without sign-in")
b = Browser()
status, url, body, _ = b.get("/%d?lang=en" % S_OPEN)
check(status == 200 and url.startswith(BASE) and "Your comment, open?" in body, "question shown", url)

step("Sign-in required")
alice = Browser()
status, url, body, headers = alice.get("/%d?lang=en" % S_GATE, follow=False)
location = headers.get("Location", "")
q = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
check(status == 302 and location.startswith(ISSUER + "/protocol/openid-connect/auth"), "redirect to Keycloak", location)
check(q.get("code_challenge_method") == ["S256"] and q.get("client_id") == ["limesurvey-respondents"]
      and q.get("scope") == ["openid profile email phone"] and len(q.get("state", [""])[0]) >= 40,
      "PKCE S256, client, scopes, state", q)
check(q["redirect_uri"][0] == BASE + "/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback",
      "redirect_uri is the plugin callback", q["redirect_uri"])
status, url, body = alice.open_survey(S_GATE, "alice", "alice-pw")
check(status == 200 and "Your comment, gate?" in body and "token" not in url, "after sign-in: back on the survey", url)
status, url, body, _ = submit(alice, url, body, F_GATE, "hello")
rows = responses(S_GATE)
check(len(rows) == 1 and rows[0][1] is not None and rows[0][2] is None, "response saved, no access code", rows)
check(scalar("SHOW TABLES LIKE 'lime_tokens_%d'" % S_GATE) is None, "no participant table made")
check(sql("SELECT `%s` FROM lime_responses_%d" % (F_GATE, S_GATE)) == [["hello"]], "the answer text is stored")
status, url, body, _ = alice.get("/%d?lang=en&newtest=Y" % S_GATE)
check(status == 200 and "Your comment, gate?" in body, "same session: no new sign-in, can answer again", url)

step("Outside check for monitoring: tools/check-protected.sh")
script = os.path.join(HERE, "..", "..", "tools", "check-protected.sh")
r = subprocess.run([script, BASE + "/%d" % S_GATE, ISSUER], capture_output=True, text=True)
check(r.returncode == 0 and r.stdout.startswith("ok"), "protected survey: exit 0", r.stdout + r.stderr)
r = subprocess.run([script, BASE + "/%d" % S_OPEN], capture_output=True, text=True)
check(r.returncode == 1 and r.stdout.startswith("FAIL"), "open survey: exit 1", r.stdout + r.stderr)
r = subprocess.run([script, BASE + "/%d" % S_GATE, "https://other.example.org/realms/x"], capture_output=True, text=True)
check(r.returncode == 1, "another provider expected: exit 1", r.stdout + r.stderr)

step("Callback with an unknown state")
status, _, body, _ = Browser().get("/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback&state=x&code=y")
check(status == 400 and "expired" in body, "400 with a message", status)

step("A callback without its browser session: the sign-in starts again, once")
REFUSED = "expired or was started in another browser"


def sent_to_keycloak(browser, path, headers=None):
    status, _, _, h = browser.get(path, headers=headers, follow=False)
    return h.get("Location", "") or ""


def back_from_keycloak(url, state):
    """The callback address as Keycloak would give it, with a code nobody can use."""
    return "/plugins/direct?plugin=%s&function=callback&%s" % (NAME, urllib.parse.urlencode({"state": state, "code": url}))


office = Browser()  # Word follows the link itself and hands the sign-in page over to the browser
location = sent_to_keycloak(office, "/%d?lang=en&newtest=Y" % S_GATE)
person = Browser()
_, url, body, _ = person.get(location)
status, url, body, _ = person.keycloak_login(body, "alice", "alice-pw")
check(status == 200 and "Your comment, gate?" in body and url.startswith(BASE) and "newtest=Y" in url,
      "sign-in page opened in another program: the person still lands in the survey", (status, url))
state = urllib.parse.parse_qs(urllib.parse.urlparse(sent_to_keycloak(Browser(), "/%d?lang=en" % S_GATE)).query)["state"][0]
stranger = Browser()
again = sent_to_keycloak(stranger, back_from_keycloak("x", state))
check(again.startswith(ISSUER + "/protocol/openid-connect/auth"), "first time: a new sign-in", again)
state2 = urllib.parse.parse_qs(urllib.parse.urlparse(again).query)["state"][0]
status, _, body, _ = Browser().get(back_from_keycloak("x", state2))
check(status == 400 and REFUSED in body, "second time (no cookies at all): a message, no loop", status)
expired = "/plugins/direct?plugin=%s&function=callback&%s" % (NAME, urllib.parse.urlencode({
    "state": state, "error": "temporarily_unavailable", "error_description": "authentication_expired"}))
check(sent_to_keycloak(Browser(), expired).startswith(ISSUER), "the sign-in page of Keycloak expired: a new sign-in")
status, _, body, _ = Browser().get(expired.replace("authentication_expired", "other"))
check(status == 400, "another error of the provider: a message", status)

step("Requests not to send to Keycloak")
for agent in ("Mozilla/4.0 (compatible; ms-office; MSOffice 16)", "mattermost-bot/1.1"):
    status, url, body, _ = Browser().get("/%d?lang=en" % S_GATE, headers={"User-Agent": agent})
    check(status == 200 and url.startswith(BASE) and "Sign in to take this survey" in body and "gate" not in body.split("<body")[1]
          and "noindex" in body, "%s: a page without anything from the survey" % agent, body[:400])

step("Keycloak is down")
sh(COMPOSE + ["stop", "-t", "1", "keycloak"])
try:
    status, url, body, _ = Browser().get("/%d?lang=en" % S_GATE)  # checked a moment ago: may still count as up
except Exception:
    pass
try:
    time.sleep(36)  # ALIVE_TTL 30 s + jumps of the clock; the metadata stays in the cache for an hour
    started = time.time()
    status, url, body, _ = Browser().get("/%d?lang=en" % S_GATE)
    check(url.startswith(BASE) and "not available" in body and "Your comment, gate?" not in body and no_php_errors(body),
          "survey: a message, not a dead address", url)
    check(time.time() - started < 12, "and quickly", time.time() - started)
    started = time.time()
    Browser().get("/%d?lang=en" % S_GATE)
    check(time.time() - started < 3, "the next person does not wait for the check", time.time() - started)
    status, url, body, _ = Browser().get("/%d?lang=en" % S_OPEN)
    check("Your comment, open?" in body, "surveys without the sign-in work")
    set_plugin("adminLogin", 2)
    status, url, body, _ = Browser().get("/admin/authentication/sa/login")
    check(url.startswith(BASE) and 'name="password"' in body and "not available" in body, "admin panel, Keycloak only: the usual form", url)
finally:
    set_plugin("adminLogin", 0)
    sh(COMPOSE + ["start", "keycloak"])
    for _ in range(90):
        try:
            urllib.request.urlopen(ISSUER + "/.well-known/openid-configuration", timeout=5)
            break
        except Exception:
            time.sleep(2)
time.sleep(36)
check(sent_to_keycloak(Browser(), "/%d?lang=en" % S_GATE).startswith(ISSUER), "Keycloak is back: surveys send there again")

step("Client secret in a file")
web_sh("umask 077; printf 'test-client-secret\\n' > /tmp/ksa.secret")
web_sh("sed -i \"s#'allowHttp' => true#'allowHttp' => true, 'clientSecretFile' => '/tmp/ksa.secret'#\" application/config/config.php")
time.sleep(5)
try:
    status, _, body, _ = admin.get(configure)
    check("Read from the file /tmp/ksa.secret" in body and "No client secret in the file" not in body, "page says where the secret is",
          re.findall("secret.{60}", body)[:5])
    admin.post(configure, dict(fields, YII_CSRF_TOKEN=csrf(body)))
    check(stored_setting("clientSecret") in ('""', None), "the copy in the database is removed", "a value is stored")
    status, url, body = Browser().open_survey(S_GATE, "alice", "alice-pw")
    check("Your comment, gate?" in body, "sign-in with the secret from the file", url)
    web_sh("chmod 644 /tmp/ksa.secret")
    check("Every user of the server can read" in admin.get(configure)[2], "What to fix: the file is readable by everybody")
    web_sh("rm /tmp/ksa.secret")
    status, _, body, _ = admin.get(configure)
    check("No client secret in the file /tmp/ksa.secret" in body, "What to fix: no file")
    status, url, body, _ = Browser().get("/%d?lang=en" % S_GATE)
    check("not available" in body and "Your comment, gate?" not in body, "no file: nobody gets in, no old secret", url)
finally:
    web_sh("sed -i \"s#, 'clientSecretFile' => '/tmp/ksa.secret'##\" application/config/config.php")
    time.sleep(5)
fields["clientSecret"] = "test-client-secret"
admin.post(configure, dict(fields, YII_CSRF_TOKEN=csrf(admin.get(configure)[2])))
fields["clientSecret"] = ""

step("Fields from Keycloak: kc* question codes")
def kc_input(body, code):
    return (re.search(r'<input[^>]*id="answer%s"[^>]*>' % KCF[code], body) or [""])[0]
alice4 = Browser()
status, url, body = alice4.open_survey(S_KC, "alice", "alice-pw")
expect = {"kcName": "Alice Tester", "kcLogin": "alice", "kcMiddle": "Ivanovna", "kcemail": "alice@example.org"}
for code, value in expect.items():
    tag = kc_input(body, code)
    check('value="%s"' % value in tag and "readonly" in tag, "%s shows %s, read-only" % (code, value), tag)
tag = kc_input(body, "kcPhone")
check('value="+7 900 000 00 01"' in tag and "readonly" not in tag, "kcPhone filled in, can be corrected", tag)
check("correct it if needed" in body, "kcPhone: hint that it can be corrected")
check(no_php_errors(body), "no PHP errors on the page")
forged = {KCF[c]: "forged" for c in expect}
status, url, body, _ = submit(alice4, url, body, F_KC, "comment", dict(forged, **{KCF["kcFamily"]: "free text",
                                                                              KCF["kcPhone"]: "+7 911 111 11 11"}))
row = sql("SELECT %s FROM lime_responses_%d WHERE submitdate IS NOT NULL" % (
    ", ".join("`%s`" % KCF[c] for c in list(expect) + ["kcFamily", "kcPhone"]), S_KC))
check(row == [list(expect.values()) + ["free text", "+7 911 111 11 11"]],
      "response has the values from Keycloak; corrected phone kept; long text kcFamily untouched", row)
check(sql("SELECT `%s` FROM lime_responses_%d WHERE submitdate IS NOT NULL" % (KCF["kcGiven"], S_KC)) == [["Alice"]],
      "hidden kcGiven (Always hide): stored in the response")
sql("UPDATE lime_questions SET preg = '/^7[0-9]{10}$/' WHERE qid = %s;" % KCF["kcPhone"][1:])
alice5 = Browser()
status, url, body = alice5.open_survey(S_KC, "alice", "alice-pw", "&newtest=Y")
check('value="79000000001"' in kc_input(body, "kcPhone"), "kcPhone with validation 7XXXXXXXXXX: digits only filled in",
      kc_input(body, "kcPhone"))
sql("UPDATE lime_questions SET preg = '/^[a-z]+$/' WHERE qid = %s;" % KCF["kcPhone"][1:])
alice5 = Browser()
status, url, body = alice5.open_survey(S_KC, "alice", "alice-pw", "&newtest=Y")
check('value="+7 900 000 00 01"' in kc_input(body, "kcPhone"), "validation that digits do not pass either: value as is",
      kc_input(body, "kcPhone"))
sql("UPDATE lime_questions SET preg = '' WHERE qid = %s;" % KCF["kcPhone"][1:])
bob4 = Browser()
status, url, body = bob4.open_survey(S_KC, "bob", "bob-pw")
check('value="bob"' in kc_input(body, "kcLogin"), "bob: own login")
check("readonly" not in kc_input(body, "kcMiddle") and "readonly" not in kc_input(body, "kcPhone"),
      "bob has no middle name and phone: ordinary fields", (kc_input(body, "kcMiddle"), kc_input(body, "kcPhone")))
status, url, body, _ = submit(bob4, url, body, F_KC, "", {KCF["kcMiddle"]: "Petrovich", KCF["kcPhone"]: "123"})
row = sql("SELECT `%s`, `%s`, `%s` FROM lime_responses_%d WHERE submitdate IS NOT NULL ORDER BY id DESC LIMIT 1" % (
    KCF["kcLogin"], KCF["kcMiddle"], KCF["kcPhone"], S_KC))
check(row == [["bob", "Petrovich", "123"]], "bob's typed values kept", row)
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_KC)
check("Filled in from Keycloak" in body and "kcPhone (phone, can be corrected)" in body and "kcemail (e-mail)" in body,
      "survey settings: list of the filled questions")
check("kcFamily" in body and "not a short free text question" in body, "survey settings: warning about kcFamily (long text)")
check("The response says who answered" in body, "survey settings: the response says who answered")

# The plugin asks Keycloak again after 15 s (CHECK_PAUSE); the spare seconds: the clock of a Docker VM may jump
CHECK_WAIT = 22

step("Sign-in follows the browser and the Keycloak session")
kc = Browser()
status, url, body = kc.open_survey(S_KC, "alice", "alice-pw", "&newtest=Y")
check("alice@example.org" in body, "alice signed in")
time.sleep(CHECK_WAIT)
status, url, body, headers = kc.get("/%d?lang=en&newtest=Y" % S_KC, follow=False)
check(status == 302 and "prompt=none" in headers.get("Location", ""), "new response: silent check at Keycloak", headers.get("Location"))
status, url, body, _ = kc.get("/%d?lang=en&newtest=Y" % S_KC)
check(url.startswith(BASE) and "alice@example.org" in body, "still signed in at Keycloak: no form", url)
time.sleep(CHECK_WAIT)
kc.jar.clear_session_cookies()  # the browser was closed: LimeSurvey's cookie stays, Keycloak's and the marker go
check(any(c.name.startswith("LS-") or "PHPSESSID" in c.name for c in kc.jar), "LimeSurvey session cookie survived", [c.name for c in kc.jar])
status, url, body, _ = kc.get("/%d?lang=en" % S_KC)
check(url.startswith("http://keycloak:18080/") and "kc-form-login" in body, "after the browser was closed: Keycloak login form", url)
status, url, body, _ = kc.keycloak_login(body, "bob", "bob-pw")
check("bob@example.org" in body and "alice@example.org" not in body, "next person (bob) gets his own e-mail", url)
time.sleep(CHECK_WAIT)
for c in list(kc.jar):
    if c.domain.startswith("keycloak"):
        kc.jar.clear(c.domain, c.path, c.name)  # signed out at Keycloak, browser still open
status, url, body, _ = kc.get("/%d?lang=en&newtest=Y" % S_KC)
check(url.startswith("http://keycloak:18080/") and "kc-form-login" in body, "signed out of Keycloak: form on the next response", url)

step("Restriction by role")
bob2 = Browser()
status, url, body = bob2.open_survey(S_ROLE, "bob", "bob-pw")
check("Access denied" in body and "bob" in body and "Your comment, role?" not in body and no_php_errors(body),
      "bob (no role): access denied page", url)
check("function=logout" in body, "link to sign in with another account")
link = htmllib.unescape(re.search(r'href="([^"]*function=logout[^"]*)"', body).group(1))
status, url, body, headers = bob2.get(urllib.parse.urljoin(BASE, link), follow=False)
check(status == 302 and headers.get("Location", "").startswith(ISSUER + "/protocol/openid-connect/logout")
      and "post_logout_redirect_uri" in headers["Location"], "it ends the Keycloak session", headers.get("Location"))
status, url, body, headers = bob2.get("/%d?lang=en" % S_ROLE, follow=False)
check(status == 302 and "/openid-connect/auth" in headers.get("Location", ""), "and LimeSurvey forgot bob")
status, url, body = Browser().open_survey(S_ROLE, "alice", "alice-pw")
check("Your comment, role?" in body, "alice (survey-takers) gets in")

step("Conditions: staff folder, exceptions, broken condition")
status, url, body = Browser().open_survey(S_DN, "alice", "alice-pw")
check("Your comment, staff?" in body, "alice (folder Personnel) gets in", url)
status, url, body = Browser().open_survey(S_DN, "bob", "bob-pw")
check("Access denied" in body and "Your comment, staff?" not in body, "bob (contractor, folder Company guests) does not")
status, url, body = Browser().open_survey(S_NOT, "alice", "alice-pw")
check("Access denied" in body, "alice in Deny (case does not matter): refused")
status, url, body = Browser().open_survey(S_NOT, "bob", "bob-pw")
check("Your comment, notalice?" in body, "bob not listed: gets in")
status, url, body = Browser().open_survey(S_BAD, "alice", "alice-pw")
check("Access denied" in body, "broken condition: nobody gets in")

step("Defaults in the plugin settings")
status, _, body, _ = admin.get(configure)
check("Scopes: what to write" in body and "How to set up the client in Keycloak" in body and "LDAP_ENTRY_DN" in body
      and "Who may take protected surveys" in body and "How to write the conditions" in body, "plugin page: help on scopes, Keycloak, conditions")
check("/index.php/plugins/direct*" in body, "plugin page: redirect URI for the client")
fields.update({"YII_CSRF_TOKEN": csrf(body), "clientSecret": "", "allow": "ldap_dn = *,OU=Personnel,*", "deny": "preferred_username = alice\r\n# nobody else"})
admin.post(configure, fields)
status, url, body = Browser().open_survey(S_GATE, "bob", "bob-pw")
check("Access denied" in body, "survey without own Allow: plugin Allow applies, bob (contractor) refused")
status, url, body = Browser().open_survey(S_DN, "alice", "alice-pw")
check("Access denied" in body, "plugin Deny is added to the survey's: alice refused")
status, url, body = Browser().open_survey(S_NOT, "bob", "bob-pw")
check("Access denied" in body, "survey with only own Deny keeps the plugin Allow: bob refused")
set_survey_setting(S_ROLE, "allow", "preferred_username = bob")
status, url, body = Browser().open_survey(S_ROLE, "bob", "bob-pw")
check("Your comment, role?" in body, "survey's own Allow replaces the plugin Allow: bob gets in")
status, _, body, _ = admin.get("/surveyAdministration/rendersidemenulink/subaction/plugins/surveyid/%d" % S_GATE)
check("Allowed (plugin settings): ldap_dn = *,OU=Personnel,*." in body and "Denied (plugin settings): preferred_username = alice." in body,
      "survey settings show the conditions from the plugin settings")
fields.update({"YII_CSRF_TOKEN": csrf(admin.get(configure)[2]), "allow": "", "deny": ""})
admin.post(configure, fields)

step("Sign-in to the admin panel")
ADMIN_START = "/plugins/direct?plugin=%s&function=admin" % NAME


def admin_kc(user, password):
    """Button "Sign in with Keycloak" → Keycloak → back; returns (browser, final url, body)."""
    b = Browser()
    status, url, body, _ = b.get(ADMIN_START)
    if url.startswith("http://keycloak:18080/"):
        status, url, body, _ = b.keycloak_login(body, user, password)
    return b, url, body


ADMIN_SET = {"adminLogin": "0", "adminAllow": "", "adminDeny": "", "adminCreateUsers": "1", "adminCreateSurveys": "1"}


def set_admin(**values):
    """Saves the admin settings; the form sends every field, so the earlier values go along."""
    ADMIN_SET.update(values)
    page = admin.get(configure)[2]
    data = dict(fields, YII_CSRF_TOKEN=csrf(page), clientSecret="")
    data.update(ADMIN_SET)
    admin.post(configure, data)


def ls_user(name):
    return sql("SELECT uid, users_name, full_name, email FROM lime_users WHERE LOWER(users_name) = '%s'" % name)


_, _, body, _ = Browser().get("/admin/authentication/sa/login")
check("keycloak-admin-login" not in body, "off by default: no button on the login form")
_, url, _ = admin_kc("alice", "alice-pw")
check("authentication/sa/login" in url and not url.startswith("http://keycloak"), "off: the start address goes back to the login form", url)
status, _, body, _ = admin.get(configure)
check("Sign-in to the admin panel" in body and "role-ldap-mapper" in body and "Valid post logout redirect URIs" in body,
      "plugin page: admin section with help")

set_admin(adminLogin="1", adminAllow="", adminDeny="", adminCreateUsers="1", adminCreateSurveys="1")
_, _, body, _ = Browser().get("/admin/authentication/sa/login")
check("keycloak-admin-login" in body and "Sign in with Keycloak" in body and 'name="password"' in body,
      "on: button above the login form, the form stays")
_, url, body = admin_kc("alice", "alice-pw")
check("no access to the admin panel" in body and "authentication/sa/logout" not in body, "empty Allow: nobody gets in")
sql("INSERT INTO lime_users (users_name, password, full_name, parent_id, lang, email, created, modified, user_status) "
    "VALUES ('carol', 'x', 'Carol Super', 1, 'auto', 'carol@example.org', NOW(), NOW(), 1);\n"
    "INSERT INTO lime_permissions (entity, entity_id, uid, permission, create_p, read_p, update_p, delete_p, import_p, export_p) "
    "SELECT 'global', 0, uid, 'superadmin', 0, 1, 0, 0, 0, 0 FROM lime_users WHERE users_name = 'carol';")
status, _, body, _ = admin.get(configure)
check("Admin panel: &quot;Allow&quot; is empty" in body, "What to fix: empty Allow for the admin panel")
check("users with all rights (superadmin)" in body and "carol" in body, "What to fix: superadmins who can sign in with Keycloak",
      re.findall(r"all rights.{0,200}", body))
sql("DELETE FROM lime_permissions WHERE uid = (SELECT uid FROM lime_users WHERE users_name = 'carol');\n"
    "DELETE FROM lime_users WHERE users_name = 'carol';")

set_admin(adminAllow="realm_access.roles = survey-takers")
alice_admin, url, body = admin_kc("alice", "alice-pw")
check("authentication/sa/logout" in body and no_php_errors(body), "alice (role survey-takers) is in the admin panel", url)
row = ls_user("alice")
check(row and row[0][2] == "Alice Tester" and row[0][3] == "alice@example.org", "user created with name and e-mail from Keycloak", row)
check(scalar("SELECT create_p FROM lime_permissions WHERE uid = %s AND entity = 'global' AND permission = 'surveys'" % row[0][0]) == "1",
      "created user may create surveys")
_, url, body = admin_kc("alice", "alice-pw")
check("authentication/sa/logout" in body and len(ls_user("alice")) == 1, "second sign-in: the same user")
_, url, body = admin_kc("bob", "bob-pw")
check("no access to the admin panel" in body and not ls_user("bob"), "bob (no role) refused, no user created")
_, url, body = admin_kc("eve", "eve-pw")
check("no access to the admin panel" in body and "Eve O&#039;Neil, you have" in body and "Eve O'Neil, you have" not in body,
      "refusal shows the name from the token as text, not HTML", re.findall(r".{60}no access to the admin panel", body))

status, url, _, headers = alice_admin.get("/admin/authentication/sa/logout", follow=False)
loc = headers.get("Location", "")
check(status in (301, 302, 303) and loc.startswith(ISSUER + "/protocol/openid-connect/logout") and "id_token_hint=" in loc
      and urllib.parse.quote("/admin/authentication/sa/login", safe="") in loc, "sign-out ends the Keycloak session too", loc)
_, _, body, _ = alice_admin.get("/admin/index")
check("authentication/sa/logout" not in body, "signed out of LimeSurvey")

set_admin(adminDeny="preferred_username = alice")
_, url, body = admin_kc("alice", "alice-pw")
check("no access to the admin panel" in body, "Deny for the admin panel: alice refused")

sql("INSERT INTO lime_users (users_name, password, full_name, parent_id, lang, email, created, modified, user_status) "
    "VALUES ('Bob', 'x', 'Bob Existing', 1, 'auto', 'bob.other@example.org', NOW(), NOW(), 1);")
set_admin(adminAllow="preferred_username = bob", adminDeny="", adminCreateUsers="0")
_, url, body = admin_kc("bob", "bob-pw")
check("authentication/sa/logout" in body and len(ls_user("bob")) == 1 and ls_user("bob")[0][2] == "Bob Existing",
      "existing user found by login, case ignored")
sql("DELETE FROM lime_users WHERE users_name = 'Bob';\nUPDATE lime_users SET email = 'bob@example.org' WHERE uid = 1;")
_, url, body = admin_kc("bob", "bob-pw")
check("signs in with the form only" in body, "found by e-mail, but the first administrator is never signed in this way")
sql("UPDATE lime_users SET email = 'admin@example.com' WHERE uid = 1;")
_, url, body = admin_kc("bob", "bob-pw")
check("You have no user in LimeSurvey" in body and not ls_user("bob"), "no user and creating is off: refused")
set_admin(adminAllow="realm_access.roles = survey-takers\nbroken line")
_, url, body = admin_kc("alice", "alice-pw")
check("no access to the admin panel" in body, "broken condition: nobody gets in")
step("Admin panel: Keycloak only")
LOGIN = "/admin/authentication/sa/login"
set_admin(adminLogin="2", adminAllow="realm_access.roles = survey-takers", adminDeny="", adminCreateUsers="1")
status, _, body, _ = admin.get(configure)
check("Keycloak only" in body and "direct" in body, "plugin page: the Keycloak only mode and the address of the form")
b = Browser()
status, url, body, _ = b.get(LOGIN)
check(url.startswith("http://keycloak:18080/") and 'id="kc-form-login"' in body, "the login page goes straight to Keycloak", url)
status, url, body, _ = b.keycloak_login(body, "alice", "alice-pw")
check("authentication/sa/logout" in body and no_php_errors(body), "alice is in the admin panel without the form", url)
status, url, _, headers = b.get("/admin/authentication/sa/logout", follow=False)
check(headers.get("Location", "").startswith(ISSUER + "/protocol/openid-connect/logout"), "sign-out still ends the Keycloak session")
b.get(headers.get("Location", ""))
status, url, body, _ = b.get(LOGIN)
check(url.startswith("http://keycloak:18080/"), "next visit after signing out goes to Keycloak again", url)

b = Browser()
status, url, body, _ = b.get(LOGIN)
status, url, body, _ = b.keycloak_login(body, "bob", "bob-pw")
check("no access to the admin panel" in body and not url.startswith("http://keycloak") and 'name="password"' in body,
      "refused: the form with the error is shown, no loop back to Keycloak", url)

b = Browser()
status, url, html, _ = b.get(LOGIN + "?direct=1")
check(not url.startswith("http://keycloak") and 'name="password"' in html and "keycloak-admin-login" in html,
      "?direct=1: the usual form with the button", url)
status, url, body, _ = b.get(LOGIN)
check(not url.startswith("http://keycloak") and 'name="password"' in body, "?direct=1 is remembered for a while (language switch, wrong password)", url)
_, url, body, _ = b.post(LOGIN, {
    "YII_CSRF_TOKEN": csrf(html), "authMethod": "Authdb", "user": ADMIN, "password": "wrong",
    "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
check(not url.startswith("http://keycloak") and 'name="password"' in body, "wrong password: back to the form, not to Keycloak", url)
_, url, body, _ = b.post(LOGIN, {
    "YII_CSRF_TOKEN": csrf(body), "authMethod": "Authdb", "user": ADMIN, "password": PASSWORD,
    "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
check("authentication/sa/logout" in body, "the local administrator signs in through ?direct=1")

set_admin(adminLogin="1")
status, url, body, _ = Browser().get(LOGIN)
check(not url.startswith("http://keycloak") and "keycloak-admin-login" in body, "back to the button: no redirect", url)
set_admin(adminLogin="0", adminAllow="", adminDeny="", adminCreateUsers="1")
check(admin_login(), "the usual form still works for the local administrator")

step("Uploads cannot bypass the sign-in")
status, _, _, _ = Browser().get("/uploader/index/mode/upload/sid/%d" % S_GATE, b"x=1",
                                {"Content-Type": "application/x-www-form-urlencoded", "X-Requested-With": "XMLHttpRequest"})
check(status in (401, 403, 400), "upload without sign-in refused", status)

step("Log of the plugin")
log = web_sh("cat tmp/runtime/plugin.log 2>/dev/null | tail -20 || true")
check("sign-in failed" not in log, "no failed sign-ins logged", log)

print("\n%d checks passed" % passed)
