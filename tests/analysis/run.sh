#!/usr/bin/env bash
# Static analysis of the code together with the sources of LimeSurvey: PHPStan (errors in types, dead code,
# calls of what does not exist) and Psalm with taint analysis (a value from the request that reaches SQL, HTML,
# a file name or an address). LimeSurvey core is checked with Psalm too.
#   LS_TAG=7.5.1+261007   LimeSurvey tag on GitHub (default)
set -euo pipefail
cd "$(dirname "$0")"
LS_TAG=${LS_TAG:-7.5.1+261007}
mkdir -p cache

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# tool FILE URL SHA256: a pinned version, checked after the download
tool() {
    [ -s "cache/$1" ] || curl -fsSL --retry 3 -o "cache/$1" "$2"
    [ "$(sha256 "cache/$1")" = "$3" ] || { echo "FAIL  $1: wrong checksum"; rm -f "cache/$1"; exit 1; }
}
tool phpstan-2.4.0.phar https://github.com/phpstan/phpstan/releases/download/2.4.0/phpstan.phar \
    1c11abdb3f030d51decea6c533be6d1f7145c672a06bb1213e466857c2a57b76
tool psalm-7.45.0.phar https://github.com/vimeo/psalm/releases/download/7.45.0/psalm.phar \
    07c06750c32537c3da00f57f52d136326751730e24ebaed9b62589feef3b1242

if [ "$(cat cache/limesurvey.tag 2>/dev/null)" != "$LS_TAG" ]; then
    archive=../integration/limesurvey.tar.gz
    if [ ! -s "$archive" ] || [ "$LS_TAG" != 7.5.1+261007 ]; then
        archive=cache/limesurvey.tar.gz
        curl -fsSL --retry 3 -o "$archive" "https://github.com/LimeSurvey/LimeSurvey/archive/refs/tags/${LS_TAG}.tar.gz"
    fi
    rm -rf cache/limesurvey
    mkdir cache/limesurvey
    tar xzf "$archive" -C cache/limesurvey --strip-components=1
    echo "$LS_TAG" > cache/limesurvey.tag
fi

fail=0
if php -d memory_limit=4G cache/phpstan-2.4.0.phar analyse -c phpstan.neon --no-progress; then
    echo "ok    PHPStan"; else echo "FAIL  PHPStan"; fail=1; fi
if php -d memory_limit=4G cache/psalm-7.45.0.phar -c psalm.xml --no-cache --no-progress --taint-analysis --output-format=compact; then
    echo "ok    Psalm"; else echo "FAIL  Psalm"; fail=1; fi
exit $fail
