#!/usr/bin/env python3
"""Updates of the plugin on the running stand (run by run.sh after the attacks): from the previous release through
"Upload & install" and by swapping the folders, with strangers on a protected survey meanwhile; files missing or
half-written. What matters: LimeSurvey must not switch the plugin off, that would open the protected surveys.

    KSA_ZIP=new.zip KSA_OLD_ZIP=old.zip python3 test_update.py
"""
import os
import re
import subprocess
import sys
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SECURITY = os.path.join(HERE, "..", "security")
with open(os.path.join(SECURITY, "attack.py"), encoding="utf-8") as f:
    # the helpers of attack.py, without its attacks
    exec(f.read().split("# ---------------------------------------------------------------- set-up")[0].replace(
        "os.path.dirname(os.path.abspath(__file__))", repr(SECURITY)))
# ruff: noqa: F821 (the names come from attack.py)

PLUGIN = "/var/www/html/upload/plugins/" + NAME
MAIN, TEXT = PLUGIN + "/" + NAME + ".php", PLUGIN + "/src/Text.php"
OPCACHE = 3  # PHP looks whether a file has changed every 2 seconds


def web(command):
    return sh(COMPOSE + ["exec", "-T", "-u", "www-data", "web", "sh", "-c", command])


def web_write(path, content):
    subprocess.run(COMPOSE + ["exec", "-T", "-u", "www-data", "web", "sh", "-c",
                              'mkdir -p "$(dirname "$1")" && cat > "$1"', "sh", path],
                   input=content, check=True, capture_output=True)


def put_folder(zip_path, folder):
    """Unpacks a release zip into a folder of the container."""
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith("/"):
                web_write(folder + name[len(NAME):], z.read(name))


def version_of(zip_path):
    with zipfile.ZipFile(zip_path) as z:
        return re.search(r"<version>([\d.]+)</version>", z.read(NAME + "/config.xml").decode()).group(1)


def state():
    """(active, load error, version)"""
    active, error, version = sql("SELECT active, load_error, version FROM lime_plugins WHERE name = '%s'" % NAME)[0]
    return active, error or "0", version


def settings():
    return sorted(sql("SELECT `key`, value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL" % PID))


def protected(path):
    _, location, _ = start(Browser(), path)
    return location.startswith(KC_ISSUER + "/")


class Visitors:
    """Strangers opening a protected survey again and again; counts where they get."""

    def __init__(self, path):
        self.path, self.stop, self.seen = path, False, {}
        self.threads = [threading.Thread(target=self.run) for _ in range(6)]

    def run(self):
        while not self.stop:
            status, location, _ = start(Browser(), self.path)
            what = "to Keycloak" if location.startswith(KC_ISSUER + "/") else {307: "sent again", 503: "asked to wait"}.get(status, status)
            self.seen[what] = self.seen.get(what, 0) + 1

    def __enter__(self):
        for t in self.threads:
            t.start()
        time.sleep(1)
        return self

    def __exit__(self, *exc):
        time.sleep(OPCACHE)
        self.stop = True
        for t in self.threads:
            t.join()
        print("      strangers: %s" % self.seen)


OLD_ZIP, NEW_ZIP = os.environ["KSA_OLD_ZIP"], os.environ["KSA_ZIP"]
OLD, NEW = version_of(OLD_ZIP), version_of(NEW_ZIP)
unlock()
KEY = rpc("get_session_key", ADMIN, PASSWORD)
PID = plugin_id()

section("Version %s" % OLD)
web("rm -rf %s" % PLUGIN)
put_folder(OLD_ZIP, PLUGIN)
sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL AND `key` = 'noRedirect';\n"
    "UPDATE lime_plugins SET version = '%s' WHERE id = %d" % (PID, OLD, PID))
time.sleep(OPCACHE)
before = settings()
SID, F = make_survey("update", [("Q1", "T"), ("kcName", "S")])
PAGE = "/%d?lang=en" % SID
alice = Browser()
_, _, page, _ = alice.get(PAGE)
_, alice_url, alice_page, _ = alice.keycloak_login(page, "alice", "alice-pw")
check("update: question Q1" in alice_page, "alice is signed in and has begun to answer", alice_url)
bob = Browser()
_, location, _ = start(bob, PAGE)
_, _, bob_form, _ = bob.get(location)
check('id="kc-form-login"' in bob_form, "bob is at the sign-in form of Keycloak")

section("Update from %s to %s through Upload & install" % (OLD, NEW))
boss = Browser()
_, _, page, _ = boss.get("/admin/authentication/sa/login")
boss.post("/admin/authentication/sa/login", {
    "YII_CSRF_TOKEN": csrf(page), "authMethod": "Authdb", "user": ADMIN, "password": PASSWORD,
    "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
_, _, page, _ = boss.get("/admin/pluginmanager/sa/index")
with open(NEW_ZIP, "rb") as f:
    form = (b'--ksa\r\nContent-Disposition: form-data; name="YII_CSRF_TOKEN"\r\n\r\n' + csrf(page).encode()
            + b'\r\n--ksa\r\nContent-Disposition: form-data; name="the_file"; filename="plugin.zip"\r\n'
              b'Content-Type: application/zip\r\n\r\n' + f.read() + b"\r\n--ksa--\r\n")
_, url, page, _ = boss.get("/admin/pluginmanager/sa/upload", form, {"Content-Type": "multipart/form-data; boundary=ksa"})
check("uploadConfirm" in url, "zip accepted", url)
with Visitors(PAGE) as visitors:
    boss.post("/admin/pluginmanager/sa/installUploadedPlugin", {"YII_CSRF_TOKEN": csrf(page), "isUpdate": "true"})
check(state() == ("1", "0", NEW), "the plugin is on, the version is new", state())
check(protected(PAGE), "strangers are sent to Keycloak")
check(before and settings() == before, "the settings are the same", (before, settings()))
status, url, _, _ = submit(alice, alice_url, alice_page, {F["Q1"]: "hello"})
rows = sql("SELECT `%s`, `%s` FROM lime_responses_%d" % (F["Q1"], F["kcName"], SID))
check(["hello", "Alice Tester"] in rows, "the answer begun before the update is saved", (status, url, rows))
_, url, page, _ = bob.keycloak_login(bob_form, "bob", "bob-pw")
check("update: question Q1" in page, "the sign-in begun before the update finishes", url)

section("Update by swapping the folders, as in README")
web("rm -rf /tmp/ksa-old")
put_folder(NEW_ZIP, PLUGIN + "-new")
with Visitors(PAGE) as visitors:
    web("mv {0} /tmp/ksa-old && mv {0}-new {0}".format(PLUGIN))
check(state() == ("1", "0", NEW) and protected(PAGE), "the plugin is on", state())

section("Files that are not there yet")
text = web("cat " + TEXT).encode()
for title, damage in (("missing", "rm " + TEXT), ("half-written", "head -c 900 {0} > /tmp/t && cat /tmp/t > {0}".format(TEXT)),
                      ("empty", ": > " + TEXT)):
    web("touch %s; %s" % (MAIN, damage))
    time.sleep(OPCACHE)
    timer = threading.Timer(3, web_write, (TEXT, text))
    timer.start()
    began = time.time()
    status, location, _ = start(Browser(), ORIGIN + "//index.php" + PAGE)
    timer.join()
    check(status == 307 and location == "/index.php" + PAGE and time.time() - began > 2,
          "a file is %s: the request waits and is sent again, on this site" % title, (status, location))
    time.sleep(OPCACHE)
    check(protected(PAGE) and state()[:2] == ("1", "0"), "then the sign-in as usual", state())

web("touch %s; rm %s" % (MAIN, TEXT))
time.sleep(OPCACHE)
status, _, page, headers = Browser().get(PAGE, follow=False)
check(status == 503 and headers.get("Retry-After") and "question" not in page, "the file does not come: 503, not the survey",
      (status, page[:200]))
check(state()[:2] == ("1", "0"), "LimeSurvey did not switch the plugin off", state())
if os.environ.get("KSA_SLOW"):
    time.sleep(125)
    Browser().get(PAGE, follow=False)
    check(state()[1] == "1", "the file is still not there after 2 minutes: LimeSurvey is told", state())
    sql("UPDATE lime_plugins SET load_error = 0, active = 1 WHERE id = %d" % PID)
web_write(TEXT, text)
time.sleep(OPCACHE)
check(protected(PAGE), "the file is back: the sign-in as usual")

section("Result")
failed = results.count(False)
print("%d checks of updates, %d FAILED" % (len(results), failed))
sys.exit(1 if failed else 0)
