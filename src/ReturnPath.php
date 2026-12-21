<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * The address to come back to after the sign-in. Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class ReturnPath
{
    /** Only a path on this site: browsers read /\host and //host as another host and drop tabs and line breaks */
    public static function isSafe($path)
    {
        return is_string($path) && $path !== '' && $path[0] === '/' && substr($path, 0, 2) !== '//'
            && !preg_match('/[\x00-\x20\x7F\\\\]/', $path);
    }
}
