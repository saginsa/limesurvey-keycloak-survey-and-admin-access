<?php

/**
 * SQL of the tests, the same for every database: reads statements separated by ";\n" from stdin, prints the rows of the
 * last SELECT as JSON (every value as text, NULL as null). Runs in the web container with the settings of LimeSurvey.
 * Write names in backticks; in text only the quote is special (''), backslashes are ordinary on every database.
 */

define('BASEPATH', '');
$db = (require '/var/www/html/application/config/config.php')['components']['db'];
$pdo = new PDO($db['connectionString'], $db['username'], $db['password'], array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION));
$mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
if ($mysql) {
    $pdo->exec("SET NAMES utf8mb4, sql_mode = CONCAT(@@sql_mode, ',NO_BACKSLASH_ESCAPES')");
}
$rows = array();
foreach (preg_split('/;\h*\n/', stream_get_contents(STDIN)) as $query) {
    $query = rtrim(trim($query), ';');
    if ($query === '') {
        continue;
    }
    $result = $pdo->query($mysql ? $query : str_replace('`', '"', $query));
    if ($result->columnCount() > 0) {
        $rows = array_map(function (array $row) {
            return array_map(function ($value) {
                return $value === null ? null : (is_bool($value) ? ($value ? '1' : '0') : (string) $value);
            }, $row);
        }, $result->fetchAll(PDO::FETCH_NUM));
    }
}
echo json_encode($rows, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
