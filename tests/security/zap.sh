#!/bin/sh
# OWASP ZAP scan (passive + active) of the plugin's pages on the stand of tests/integration (KEEP=1 run.sh first).
#   tests/security/zap.sh        -> report in tests/security/zap-out/zap-report.{md,html}
# Scanned: plugins/direct (callback, logout, admin), one protected survey with alice signed in, the plugin
# settings page with an admin session. The active scan posts junk into the settings form: the plugin settings
# are saved before and put back after. Stand only, never against a real LimeSurvey.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${KSA_PORT:-8099}
OUT="$HERE/zap-out"
mkdir -p "$OUT"
SAVED="$OUT/settings.json"
TARGET="http://stand:$PORT"
PID=$(docker compose -f "$HERE/../integration/docker-compose.yml" exec -T db mysql -ulimesurvey -plimesurvey -N -B limesurvey \
  -e "SELECT id FROM lime_plugins WHERE name='KeycloakSurveyAndAdminAccess'" 2>/dev/null)

python3 "$HERE/zap_session.py" prepare "$SAVED" > "$OUT/session.txt"
SID=$(sed -n 1p "$OUT/session.txt"); ADMIN_COOKIE=$(sed -n 2p "$OUT/session.txt"); ALICE_COOKIE=$(sed -n 3p "$OUT/session.txt")
rm -f "$OUT/session.txt"
echo "survey $SID, plugin $PID"
sed -e "s|@TARGET@|$TARGET|g" -e "s|@SID@|$SID|g" -e "s|@PID@|$PID|g" \
    -e "s|@ADMIN_COOKIE@|$ADMIN_COOKIE|g" -e "s|@ALICE_COOKIE@|$ALICE_COOKIE|g" "$HERE/zap-plan.yaml" > "$OUT/plan.yaml"
docker run --rm -v "$OUT":/zap/wrk:rw --add-host stand:host-gateway \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -autorun /zap/wrk/plan.yaml \
  -config anticsrf.tokens.token\(0\).name=YII_CSRF_TOKEN -config anticsrf.tokens.token\(0\).enabled=true \
  || echo "zap finished with code $?"
rm -f "$OUT/plan.yaml"   # holds the session cookies
python3 "$HERE/zap_session.py" restore "$SAVED"
ls -la "$OUT"
