<?php

/**
 * Unit tests of the parts that decide who gets in and where they land: php tests/unit/run.php
 * Plain PHP, no PHPUnit: the plugin has no Composer, and these classes know nothing about LimeSurvey.
 */

error_reporting(E_ALL);
set_error_handler(function ($no, $message, $file, $line) {
    throw new ErrorException($message, 0, $no, $file, $line);
});

$passed = 0;
$failed = 0;

function check($what, $expected, $actual)
{
    global $passed, $failed;
    if ($expected === $actual) {
        $passed++;
        return;
    }
    $failed++;
    fwrite(STDERR, sprintf("FAIL  %s\n      expected %s\n      got      %s\n", $what, var_export($expected, true), var_export($actual, true)));
}

foreach (glob(__DIR__ . '/*Test.php') as $file) {
    require $file;
}
printf("%d unit checks passed, %d failed\n", $passed, $failed);
exit($failed ? 1 : 0);
