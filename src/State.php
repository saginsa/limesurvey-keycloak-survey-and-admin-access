<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * The "state" of a sign-in: a random value (the sign-in itself is kept in the PHP session under it) and, after a dot,
 * a sealed note where to start again when that session is not there: the link was opened by Word or Excel and the
 * browser got the page after it, the sign-in page stood open for too long, cookies were cleared.
 * The note only starts a new sign-in, it never signs anybody in. It is encrypted, so the survey address with its
 * parameters does not get into the logs of the provider, and nobody else can write one.
 * Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class State
{
    /** Seconds a note is good for: a browser tab left open overnight */
    private const TTL = 86400;
    /** Longer addresses are not carried (providers and proxies limit the length of "state") */
    private const MAX_RETURN = 1200;
    private const CIPHER = 'aes-256-gcm';

    /** @param int $sid survey, 0 — the admin panel; $again: this is already the second attempt */
    public static function create($key, $sid, $return, $again, $now)
    {
        $random = Text::random(32);
        $note = json_encode(array(
            's' => (int) $sid,
            'r' => strlen($return) <= self::MAX_RETURN ? $return : '',
            'a' => $again ? 1 : 0,
            't' => (int) $now,
        ));
        if ((string) $key === '' || $note === false || !function_exists('openssl_encrypt')) {
            return $random;
        }
        $iv = random_bytes(12);
        $tag = '';
        $sealed = openssl_encrypt($note, self::CIPHER, self::key($key), OPENSSL_RAW_DATA, $iv, $tag, $random);
        return $sealed === false ? $random : $random . '.' . Text::base64url($iv . $tag . $sealed);
    }

    /** @return array{sid: int, return: string, again: bool}|null null: no note, forged, or too old */
    public static function read($key, $state, $now)
    {
        $parts = explode('.', (string) $state);
        if ((string) $key === '' || count($parts) !== 2 || !function_exists('openssl_decrypt')) {
            return null;
        }
        $data = Text::fromBase64url($parts[1]);
        if ($data === null || strlen($data) <= 28) {
            return null;
        }
        $note = openssl_decrypt(substr($data, 28), self::CIPHER, self::key($key), OPENSSL_RAW_DATA, substr($data, 0, 12), substr($data, 12, 16), $parts[0]);
        $note = $note === false ? null : json_decode($note, true);
        if (!is_array($note) || !isset($note['s'], $note['r'], $note['a'], $note['t'])) {
            return null;
        }
        $age = $now - (int) $note['t'];
        if ($age < 0 || $age > self::TTL) {
            return null;
        }
        return array('sid' => (int) $note['s'], 'return' => (string) $note['r'], 'again' => (int) $note['a'] === 1);
    }

    private static function key($secret)
    {
        return hash('sha256', 'KeycloakSurveyAndAdminAccess state|' . $secret, true);
    }
}
