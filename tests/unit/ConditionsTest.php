<?php

use KeycloakSurveyAndAdminAccess\Conditions;

require_once __DIR__ . '/../../src/Conditions.php';

$claims = array(
    'id' => array(
        'preferred_username' => 'Alice', 'name' => 'Алиса Ёлкина', 'ldap_dn' => 'CN=Alice,OU=Staff,DC=example,DC=org',
        'groups' => array('/Staff/IT', '/All'), 'level' => 5, 'empty' => array(), 'nested' => array('a' => array('b' => 'x')),
    ),
    'access' => array('realm_access' => array('roles' => array('survey-takers'))),
);
$matches = function ($line) use ($claims) {
    list($rules) = Conditions::parse($line);
    return Conditions::pass($claims, $rules, array(), false);
};

foreach (
    array(
        'preferred_username = alice' => true,
        'preferred_username = ali*' => true,
        'preferred_username = ali' => false,
        'name = алиса ё*' => true,
        'ldap_dn = *,OU=Staff,*' => true,
        'ldap_dn = *,OU=Bots,*' => false,
        'groups = /Staff/*' => true,
        'groups = /staff' => false,
        'level = 5' => true,
        'nested.a.b = x' => true,
        'empty = *' => false,
        'missing = *' => false,
        'realm_access.roles = survey-takers' => true,
        'preferred_username = a.ice' => false,
    ) as $line => $expected
) {
    check('condition ' . $line, $expected, $matches($line));
}

list($rules, $errors) = Conditions::parse("# comment\r\n\r\na.b = c\nroles contain x\n= y\nz =");
check('conditions read', array(array('claim' => 'a.b', 'pattern' => 'c')), $rules);
check('lines not understood', array('roles contain x', '= y', 'z ='), $errors);

$rule = function ($line) {
    return Conditions::parse($line)[0];
};
check('empty Allow, surveys: everybody', true, Conditions::pass($claims, array(), array(), true));
check('empty Allow, admin panel: nobody', false, Conditions::pass($claims, array(), array(), false));
check('Deny wins over Allow', false, Conditions::pass($claims, $rule('groups = /All'), $rule('preferred_username = alice'), true));

$person = function ($dn) {
    return array('id' => array('ldap_dn' => $dn), 'access' => array());
};
check('Deny: a line break in the value does not help', false, Conditions::pass($person("CN=a\nOU=Bots,DC=x"), array(), $rule('ldap_dn = *OU=Bots,*'), true));
check('Deny: a line break at the end does not help', false, Conditions::pass($person("CN=bot\n"), array(), $rule('ldap_dn = cn=bot*'), true));
check('Allow: a line break at the end is not the same value', false, Conditions::pass($person("CN=boss\n"), $rule('ldap_dn = CN=boss'), array(), false));
check('Deny: a value that cannot be compared counts as denied', false, Conditions::pass($person("CN=\xFF"), array(), $rule('ldap_dn = CN=bot'), true));
check('Allow: a value that cannot be compared does not let in', false, Conditions::pass($person("CN=\xFF"), $rule('ldap_dn = *'), array(), false));
