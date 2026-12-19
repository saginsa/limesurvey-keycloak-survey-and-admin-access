<?php

use KeycloakSurveyAndAdminAccess\HeaderRules;
use KeycloakSurveyAndAdminAccess\ReturnPath;
use KeycloakSurveyAndAdminAccess\SecretFile;
use KeycloakSurveyAndAdminAccess\State;
use KeycloakSurveyAndAdminAccess\Text;

foreach (array('Text', 'ReturnPath', 'State', 'HeaderRules', 'SecretFile') as $class) {
    require_once __DIR__ . '/../../src/' . $class . '.php';
}

// One line of the log
check('log: line breaks', 'a 2026/01/01 [info] forged', Text::oneLine("a\r\n2026/01/01 [info] forged"));
check('log: NEL, line separator, right-to-left mark', 'a b c d', Text::oneLine("a\u{85}b\u{2028}c\u{202E}d"));
check('log: not UTF-8', 'a?? b', Text::oneLine("a\xC3\xFF b"));
check('log: not UTF-8 with a line break', 'a??b', Text::oneLine("a\xFF\nb"));
check('log: Russian text stays', 'Вход «Иванов»', Text::oneLine('Вход «Иванов»'));
check('log: long text is cut', 'ааа…', Text::oneLine('аааа', 3));

// The way back
foreach (
    array(
        '/index.php/123456?lang=en&newtest=Y' => true, '/' => true, '' => false, 'index.php' => false,
        '//evil.example' => false, '/\\evil.example' => false, "/\t/evil.example" => false, "/\n/evil.example" => false,
        'https://evil.example' => false, "/a\r\nLocation: x" => false, '/a?b=\\c' => false,
    ) as $path => $expected
) {
    check('way back ' . json_encode($path), $expected, ReturnPath::isSafe((string) $path));
}

// State
$now = 1800000000;
$state = State::create('secret', 123456, '/index.php/123456?token=private', false, $now);
check('state: where to start again', array('sid' => 123456, 'return' => '/index.php/123456?token=private', 'again' => false), State::read('secret', $state, $now + 3600));
check('state: the address cannot be read', false, strpos($state . base64_decode(strtr(explode('.', $state)[1], '-_', '+/')), 'private'));
check('state: only characters for an address', 1, preg_match('/^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]+$/', $state));
check('state: second attempt', true, State::read('secret', State::create('secret', 0, '/', true, $now), $now)['again']);
check('state: another secret', null, State::read('other', $state, $now));
check('state: older than a day', null, State::read('secret', $state, $now + 86401));
check('state: from the future', null, State::read('secret', $state, $now - 10));
check('state: changed', null, State::read('secret', substr($state, 0, -2) . (substr($state, -2) === 'AA' ? 'BB' : 'AA'), $now));
list($random, $note) = explode('.', $state);
check('state: note of another sign-in', null, State::read('secret', Text::random(32) . '.' . $note, $now));
check('state: without a note', null, State::read('secret', $random, $now));
check('state: garbage', null, State::read('secret', 'a.b', $now));
check('state: long address is not carried', '', State::read('secret', State::create('secret', 5, '/' . str_repeat('a', 5000), false, $now), $now)['return']);
check('state: no secret, no note', false, strpos(State::create('', 5, '/', false, $now), '.'));

// Requests not to send to the provider
$request = function ($agent) {
    return array('HTTP_USER_AGENT' => $agent);
};
list($rules, $errors) = HeaderRules::parse(HeaderRules::DEFAULTS);
check('headers: defaults are fine', array(2, array()), array(count($rules), $errors));
check('headers: Word', 'User-Agent: ms-office', HeaderRules::match($rules, $request('Mozilla/4.0 (compatible; ms-office; MSOffice 16)')));
check('headers: Mattermost', 'User-Agent: Mattermost-Bot', HeaderRules::match($rules, $request('mattermost-bot/1.1')));
check('headers: Firefox', null, HeaderRules::match($rules, $request('Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0')));
check('headers: no header at all', null, HeaderRules::match($rules, array()));
check(
    'headers: rules that match browsers or cannot be read are refused',
    array('User-Agent: Mozilla', 'Accept: text/html', 'User-Agent:', 'ms-office', 'Sec-Fetch-Mode: navigate'),
    HeaderRules::parse("User-Agent: Mozilla\nAccept: text/html\r\nUser-Agent:\n# comment\nms-office\nSec-Fetch-Mode: navigate\nX-Preview: 1")[1]
);

// Secret in a file
$file = tempnam(sys_get_temp_dir(), 'ksa');
file_put_contents($file, "s3cret\n");
chmod($file, 0600);
check('secret file: read, line break removed', array('s3cret', ''), SecretFile::read($file));
check('secret file: private', false, SecretFile::isPublic($file));
chmod($file, 0644);
check('secret file: readable by everybody', true, SecretFile::isPublic($file));
file_put_contents($file, " \n");
check('secret file: empty', array('', 'empty'), SecretFile::read($file));
file_put_contents($file, str_repeat('a', 5000));
check('secret file: too large', array('', 'large'), SecretFile::read($file));
unlink($file);
check('secret file: missing', array('', 'missing'), SecretFile::read($file));
check('secret file: a folder', array('', 'missing'), SecretFile::read(sys_get_temp_dir()));
