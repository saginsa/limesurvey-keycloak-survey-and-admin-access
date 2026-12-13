#!/usr/bin/env python3
"""Helper of zap.sh for the stand of tests/integration.
  zap_session.py prepare <settings.json>  -> prints: survey id, admin Cookie header, alice Cookie header;
                                             saves the plugin settings to the file
  zap_session.py restore <settings.json>  -> puts the plugin settings back, deletes the file
"""
import json
import os
import subprocess
import sys

sys.argv, ACTION, FILE = [sys.argv[0]], sys.argv[1], sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "attack.py")).read()
# the helpers of attack.py, without its attacks
exec(src.split("# ---------------------------------------------------------------- set-up")[0].replace(
    'os.path.dirname(os.path.abspath(__file__))', repr(HERE)))

pid = plugin_id()  # noqa: F821 (from attack.py)
if ACTION == "prepare":
    rows = sql("SELECT `key`, value FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL" % pid)  # noqa: F821
    with open(FILE, "w") as f:
        json.dump(rows, f)
    os.chmod(FILE, 0o600)
    unlock()  # noqa: F821
    KEY = rpc("get_session_key", ADMIN, PASSWORD)  # noqa: F821
    sid, _ = make_survey("zap-protected", [("Q1", "T"), ("kcEmail", "S")])  # noqa: F821
    admin = Browser()  # noqa: F821
    _, _, page, _ = admin.get("/admin/authentication/sa/login")
    admin.post("/admin/authentication/sa/login", {
        "YII_CSRF_TOKEN": csrf(page), "authMethod": "Authdb", "user": ADMIN, "password": PASSWORD,  # noqa: F821
        "loginlang": "default", "action": "login", "width": "1600", "login_submit": "login"})
    alice = Browser()  # noqa: F821
    _, _, page, _ = alice.get("/%d?lang=en" % sid)
    alice.keycloak_login(page, "alice", "alice-pw")
    cookie = lambda b: "; ".join("%s=%s" % (c.name, c.value) for c in b.jar if c.domain.startswith("localhost"))
    print(sid)
    print(cookie(admin))
    print(cookie(alice))
else:
    rows = json.load(open(FILE))
    unlock()  # noqa: F821
    sql("DELETE FROM lime_plugin_settings WHERE plugin_id = %d AND model IS NULL;" % pid)  # noqa: F821
    for key, value in rows:
        sql("INSERT INTO lime_plugin_settings (plugin_id, model, model_id, `key`, value) VALUES (%d, NULL, NULL, %s, %s);"  # noqa: F821
            % (pid, q(key), q(value)))  # noqa: F821
    os.remove(FILE)
    print("plugin settings restored")
