#!/usr/bin/env python3
"""Fails when a ZAP report has a High or Medium alert that is not known and explained below.

    python3 zap_check.py zap-out/zap-report.json
"""
import json
import re
import sys

HEADERS = "response headers are those of LimeSurvey and the web server, the plugin sets none of them"
# name of the alert: (what "address parameter evidence" of every instance must match, why it is not a problem of the plugin)
KNOWN = {
    "Content Security Policy (CSP) Header Not Set": ("", HEADERS),
    "Missing Anti-clickjacking Header": ("", HEADERS),
    "PHP Version with Known Vulnerabilities": ("", "the PHP image of the stand"),
    "SQL Injection": (
        r"/\d+(\?\S*)? (relevance\w+|fieldnames) |&function=logout&\S* (sid|t) ",
        "ZAP compares two pages that differ by themselves. relevance* and fieldnames are LimeSurvey's own fields; "
        "the sign-out link (SignIn::logout) has no SQL: sid is cast to int for the way back (attack.py checks it), "
        "t is only compared with the one in the session. "
        "Request values in SQL are looked for by Psalm (tests/analysis)"),
    "Absence of Anti-CSRF Tokens": (r'/\d+(\?\S*)?  <form id="form-load"', "LimeSurvey's own form \"Load unfinished survey\""),
    "Buffer Overflow": (r"/\d+(\?\S*)? (sid|fieldnames|thisstep|LEMpostKey|relevance\w+) ", "LimeSurvey answers 500 to junk in its own fields"),
}
RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}

with open(sys.argv[1], encoding="utf-8") as f:
    alerts = [a for site in json.load(f).get("site", []) for a in site.get("alerts", [])]
if not alerts:
    sys.exit("the report is empty: the scan did not reach the plugin")
bad = 0
for a in sorted(alerts, key=lambda a: -int(a["riskcode"])):
    name, risk = a["name"], RISK[a["riskcode"]]
    where = ["%s %s %s" % (i.get("uri"), i.get("param", ""), i.get("evidence", "")) for i in a.get("instances", [])]
    pattern, why = KNOWN.get(name, (None, ""))
    known = pattern is not None and all(re.search(pattern, w) for w in where)
    if risk in ("High", "Medium") and not known:
        bad += 1
        print("NEW    %-6s %s" % (risk, name))
        for i in a.get("instances", [])[:5]:
            print("         %s %s  %s  %s" % (i.get("method"), i.get("uri"), i.get("param", ""), i.get("evidence", "")[:120]))
    else:
        print("known  %-6s %s%s" % (risk, name, " - " + why if known else ""))
print("%d alerts, %d new High/Medium" % (len(alerts), bad))
sys.exit(1 if bad else 0)
