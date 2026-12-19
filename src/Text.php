<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * Small text helpers. Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class Text
{
    /**
     * Text for one line of the log: what comes from the address or the token must not start a line of its own
     * (a forged log entry) or hide the rest of the line.
     */
    public static function oneLine($text, $max = 2000)
    {
        $text = (string) $text;
        if (!preg_match('//u', $text)) {
            $text = (string) preg_replace('/[^\x20-\x7E]/', '?', $text);
        }
        // Control characters, line and paragraph separators, marks that change the direction of the text
        $text = (string) preg_replace('/[\p{Cc}\x{2028}\x{2029}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u', ' ', $text);
        return mb_strlen($text, 'UTF-8') > $max ? mb_substr($text, 0, $max, 'UTF-8') . '…' : $text;
    }

    public static function base64url($data)
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /** @return string|null null when the text is not base64url */
    public static function fromBase64url($text)
    {
        $data = base64_decode(strtr($text, '-_', '+/'), true);
        return $data === false ? null : $data;
    }

    public static function random($bytes)
    {
        return self::base64url(random_bytes($bytes));
    }
}
