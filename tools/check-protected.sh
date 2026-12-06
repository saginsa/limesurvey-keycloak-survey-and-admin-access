#!/usr/bin/env bash
# Outside check that a protected survey still asks to sign in: the plugin is active and does its job.
# When the plugin is switched off or does not load, LimeSurvey opens the survey to everybody and says nothing,
# so run this from monitoring (cron, Zabbix, a Prometheus exporter for scripts…) against one protected survey.
#
#   tools/check-protected.sh <survey URL> [issuer URL]
#   tools/check-protected.sh https://surveys.example.org/index.php/123456 https://keycloak.example.org/realms/example
#
# Exit code 0: the survey sends the browser to the sign-in (of this issuer, when given);
#           1: it does not — open to everybody, an error page, no answer; 2: wrong arguments.
# Needs bash and curl. Sends no cookies, so it is a stranger's first visit.
set -u
url=${1:-}
issuer=${2:-}
if [ -z "$url" ] || [ $# -gt 2 ]; then
    echo "usage: $0 <survey URL> [issuer URL]" >&2
    exit 2
fi
issuer=${issuer%/}

# LimeSurvey may redirect within itself first (language, URL format): follow it, stop at another host
host_of() { printf '%s' "$1" | sed -E 's#^[a-zA-Z]+://([^/]+).*#\1#'; }
start_host=$(host_of "$url")
next=$url
for _ in 1 2 3 4 5; do
    if ! out=$(curl -sS -o /dev/null --max-time 20 -w '%{http_code} %{redirect_url}' "$next" 2>&1); then
        echo "FAIL  no answer from $next: $out"
        exit 1
    fi
    code=${out%% *}
    location=${out#* }
    case "$code" in
        301 | 302 | 303 | 307 | 308) ;;
        *)
            echo "FAIL  $next answered HTTP $code without sending to the sign-in: open to everybody or broken"
            exit 1
            ;;
    esac
    if [ -z "$location" ]; then
        echo "FAIL  $next answered HTTP $code without a Location"
        exit 1
    fi
    if [ "$(host_of "$location")" = "$start_host" ] && [[ "$location" != *"response_type=code"* ]]; then
        next=$location
        continue
    fi
    break
done

if [[ "$location" != *"response_type=code"* || "$location" != *"client_id="* || "$location" != *"code_challenge="* ]]; then
    echo "FAIL  $url does not send to an OpenID Connect sign-in: $location"
    exit 1
fi
if [ -n "$issuer" ] && [[ "$location" != "$issuer/"* ]]; then
    echo "FAIL  $url sends to another provider: ${location%%\?*}"
    exit 1
fi
echo "ok    $url → sign-in at ${location%%\?*}"
