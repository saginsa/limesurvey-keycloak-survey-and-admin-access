#!/usr/bin/env bash
# Integration tests: LimeSurvey, its database and Keycloak in Docker, the plugin installed from the release zip
# through "Upload & install", scenarios in test_plugin.py.
#   LS_TAG=7.5.1+261007   LimeSurvey tag on GitHub (default)
#   KSA_PHP=8.3           PHP version (default)
#   KSA_DB=mysql:8.0      database (default); also mariadb:… and postgres:…
#   KSA_ZIP=path          test this zip instead of building one
#   LS_TARBALL=path       use a local copy of the tag archive instead of downloading it
#   KEEP=1                leave the containers running (http://localhost:${KSA_PORT:-8099}/index.php/admin)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
LS_TAG=${LS_TAG:-7.5.1+261007}
export KSA_PORT=${KSA_PORT:-8099}

if [ -z "${KSA_ZIP:-}" ]; then
    "$root/tools/build-zip.sh" >/dev/null
    version=$(sed -n 's:.*<version>\([0-9][0-9.]*\)</version>.*:\1:p' "$root/config.xml" | head -1)
    KSA_ZIP="$root/dist/KeycloakSurveyAndAdminAccess-$version.zip"
fi
export KSA_ZIP

export KSA_PHP=${KSA_PHP:-8.3} KSA_LS_ARCHIVE="limesurvey-$LS_TAG.tar.gz"
# the official images, from the Google mirror: Docker Hub limits anonymous downloads
db=${KSA_DB:-mysql:8.0}
export KSA_DB_IMAGE="mirror.gcr.io/library/$db"
case "$db" in postgres:*) export KSA_DB_DRIVER=pgsql ;; *) export KSA_DB_DRIVER=mysql ;; esac
echo "LimeSurvey $LS_TAG, PHP $KSA_PHP, $db"

if [ -n "${LS_TARBALL:-}" ]; then
    cp "$LS_TARBALL" "$here/$KSA_LS_ARCHIVE"
elif [ ! -s "$here/$KSA_LS_ARCHIVE" ]; then
    curl -fsSL --retry 3 -o "$here/$KSA_LS_ARCHIVE" "https://github.com/LimeSurvey/LimeSurvey/archive/refs/tags/${LS_TAG}.tar.gz"
fi

# the previous release, to update from
old=1.3.2
export KSA_OLD_ZIP="$here/plugin-$old.zip"
[ -s "$KSA_OLD_ZIP" ] || curl -fsSL --retry 3 -o "$KSA_OLD_ZIP" \
    "https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/releases/download/v$old/KeycloakSurveyAndAdminAccess-$old.zip"

cd "$here"
compose() { docker compose -f "$here/docker-compose.yml" "$@"; }
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then compose logs --tail=50 web db || true; fi
    if [ "${KEEP:-0}" != 1 ]; then compose down -v --remove-orphans >/dev/null 2>&1 || true; fi
    exit $status
}
trap cleanup EXIT

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --build --wait
compose exec -T -u www-data web php application/commands/console.php install admin "${KSA_ADMIN_PASSWORD:-Ksa-test-2026}" Admin admin@example.com
python3 "$here/test_plugin.py"
python3 "$here/../security/attack.py"
python3 "$here/test_update.py"
