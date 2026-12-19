<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * "Requests not to send to Keycloak": bots that preview links, Office applications that check a link before they hand
 * it to the browser. One rule per line, "Header: text": the request matches when that header contains the text (case
 * ignored). Such a rule opens nothing, the header is only the word of the client: instead of the sign-in page the
 * request gets a page without anything from the survey.
 * Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class HeaderRules
{
    public const DEFAULTS = "User-Agent: Mattermost-Bot\nUser-Agent: ms-office";

    /** A rule that matches one of these would switch the sign-in off for people */
    private const BROWSER_AGENTS = array(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 YaBrowser/24.12.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
        'Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
    );
    private const BROWSER_HEADERS = array(
        'accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'accept-language' => 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
        'accept-encoding' => 'gzip, deflate, br, zstd',
        'connection' => 'keep-alive',
        'upgrade-insecure-requests' => '1',
        'sec-fetch-dest' => 'document',
        'sec-fetch-mode' => 'navigate',
        'sec-fetch-site' => 'none',
        'sec-fetch-user' => '?1',
    );

    /** @return array [list of ['header', 'text', 'line'], list of lines that cannot be used] */
    public static function parse($text)
    {
        $rules = array();
        $errors = array();
        foreach (explode("\n", str_replace("\r", '', (string) $text)) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9!#$%&\'*+.^_`|~-]+)\s*:\s*(\S.*)$/s', $line, $m)) {
                $errors[] = $line;
                continue;
            }
            $rule = array('header' => strtolower($m[1]), 'text' => $m[2], 'line' => $line);
            if (self::matchesBrowser($rule)) {
                $errors[] = $line;
                continue;
            }
            $rules[] = $rule;
        }
        return array($rules, $errors);
    }

    /** @param array $server $_SERVER; @return string|null the first rule that matches the request */
    public static function match(array $rules, array $server)
    {
        foreach ($rules as $rule) {
            $value = $server['HTTP_' . strtoupper(str_replace('-', '_', $rule['header']))] ?? '';
            if (is_string($value) && self::contains($value, $rule['text'])) {
                return $rule['line'];
            }
        }
        return null;
    }

    private static function matchesBrowser(array $rule)
    {
        $values = $rule['header'] === 'user-agent' ? self::BROWSER_AGENTS : array(self::BROWSER_HEADERS[$rule['header']] ?? '');
        foreach ($values as $value) {
            if (self::contains($value, $rule['text'])) {
                return true;
            }
        }
        return false;
    }

    private static function contains($value, $text)
    {
        return $value !== '' && stripos($value, $text) !== false;
    }
}
