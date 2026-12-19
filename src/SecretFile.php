<?php

namespace KeycloakSurveyAndAdminAccess;

/**
 * The client secret in a file of its own ('clientSecretFile' in config.php), so that the database, its dumps and test
 * copies do not carry it. Knows nothing about LimeSurvey (unit tests: tests/unit).
 */
final class SecretFile
{
    private const MAX_BYTES = 4096;

    /** @return array{0: string, 1: string} [the secret, what is wrong: '' | missing | unreadable | large | empty] */
    public static function read($path)
    {
        $path = (string) $path;
        if (!@is_file($path)) {
            return array('', 'missing');
        }
        $text = @file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
        if ($text === false) {
            return array('', 'unreadable');
        }
        if (strlen($text) > self::MAX_BYTES) {
            return array('', 'large');
        }
        $text = trim($text);
        return array($text, $text === '' ? 'empty' : '');
    }

    /** Every user of the server may read the file */
    public static function isPublic($path)
    {
        // PHP remembers what it saw before: the rights may have changed since
        clearstatcache(true, (string) $path);
        $mode = @fileperms((string) $path);
        return $mode !== false && ($mode & 0004) !== 0;
    }
}
