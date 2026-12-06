<?php
if (!defined('BASEPATH')) {
    exit('No direct script access allowed');
}
// Test-only database settings (throwaway container, see docker-compose.yml)
return array(
    'components' => array(
        'db' => array(
            'connectionString' => 'mysql:host=db;port=3306;dbname=limesurvey;',
            'emulatePrepare' => true,
            'username' => 'limesurvey',
            'password' => 'limesurvey',
            'charset' => 'utf8mb4',
            'tablePrefix' => 'lime_',
        ),
        // As in a typical production setup: sessions in the database, the cookie lives for hours (outlives the browser)
        'session' => array(
            'sessionName' => 'LS-KSATEST',
            'class' => 'application.core.web.DbHttpSession',
            'connectionID' => 'db',
            'sessionTableName' => '{{sessions}}',
        ),
        'urlManager' => array(
            'urlFormat' => 'path',
            'rules' => array(),
            'showScriptName' => true,
        ),
    ),
    'config' => array(
        'debug' => 1,
        'debugsql' => 0,
        // The test Keycloak is plain http inside the Docker network
        'KeycloakSurveyAndAdminAccess' => array('allowHttp' => true),
    ),
);
