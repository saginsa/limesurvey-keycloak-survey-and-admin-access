<?php
if (!defined('BASEPATH')) {
    exit('No direct script access allowed');
}
// Test-only database settings (throwaway container, see docker-compose.yml)
return array(
    'components' => array(
        'db' => array(
            'connectionString' => getenv('KSA_DB_DRIVER') === 'pgsql'
                ? 'pgsql:host=db;port=5432;user=limesurvey;password=limesurvey;dbname=limesurvey;'
                : 'mysql:host=db;port=3306;dbname=limesurvey;',
            'emulatePrepare' => true,
            'username' => 'limesurvey',
            'password' => 'limesurvey',
            'charset' => getenv('KSA_DB_DRIVER') === 'pgsql' ? 'utf8' : 'utf8mb4',
            'tablePrefix' => 'lime_',
        ),
        // As in a typical production setup: sessions in the database, the cookie lives for hours (outlives the browser)
        'session' => array(
            'sessionName' => 'LS-KSATEST',
            'class' => 'application.core.web.DbHttpSession',
            'connectionID' => 'db',
            'sessionTableName' => '{{sessions}}',
        ),
        // As in production: LimeSurvey switches the cache off when debug is on, and the provider metadata is cached
        'cache' => array('class' => 'CFileCache'),
        // Everything the plugin logs, read by the tests
        'log' => array(
            'routes' => array(
                'plugin' => array(
                    'class' => 'CFileLogRoute',
                    'levels' => 'trace, info, error, warning',
                    'logFile' => 'plugin.log',
                    'categories' => 'plugin.*',
                ),
            ),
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
