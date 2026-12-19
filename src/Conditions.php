<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * "Allow" and "Deny": conditions on the claims of the token, one per line, "claim = pattern".
 * Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class Conditions
{
    /**
     * Conditions, one per line: "claim = pattern" (* — any characters).
     * @return array [list of ['claim', 'pattern'], list of lines not understood]
     */
    public static function parse($text)
    {
        $rules = array();
        $errors = array();
        foreach (explode("\n", str_replace("\r", '', (string) $text)) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9_:\-]+(?:\.[A-Za-z0-9_:\-]+)*)\s*=\s*(\S.*)$/', $line, $m)) {
                $errors[] = $line;
                continue;
            }
            $rules[] = array('claim' => $m[1], 'pattern' => trim($m[2]));
        }
        return array($rules, $errors);
    }

    /** One allow line matches (or there are none and $emptyAllows) and no deny line does */
    public static function pass(array $claims, array $allow, array $deny, $emptyAllows)
    {
        $allowed = $emptyAllows && !$allow;
        foreach ($allow as $rule) {
            if (self::matches($claims, $rule)) {
                $allowed = true;
                break;
            }
        }
        if (!$allowed) {
            return false;
        }
        foreach ($deny as $rule) {
            if (self::matches($claims, $rule)) {
                return false;
            }
        }
        return true;
    }

    private static function matches(array $claims, array $rule)
    {
        $found = self::claim($claims, $rule['claim']);
        $regex = '/^' . str_replace('\*', '.*', preg_quote($rule['pattern'], '/')) . '$/iu';
        foreach (is_array($found) ? $found : array($found) as $value) {
            if (is_scalar($value) && preg_match($regex, (string) $value)) {
                return true;
            }
        }
        return false;
    }

    /** Claim by dotted path, from the ID token, then from the access token */
    private static function claim(array $claims, $path)
    {
        foreach (array('id', 'access') as $source) {
            $value = $claims[$source] ?? array();
            foreach (explode('.', $path) as $part) {
                if (!is_array($value) || !array_key_exists($part, $value)) {
                    $value = null;
                    break;
                }
                $value = $value[$part];
            }
            if ($value !== null) {
                return $value;
            }
        }
        return null;
    }
}
