<?php
/**
 * A fake OpenID Connect provider for tests/security/attack.py, run inside the web container:
 *   php -S 127.0.0.1:18181 evil_idp.php
 * The token endpoint answers whatever the test wrote to /tmp/evil.json:
 *   {"status": 200, "json": {...extra fields...}, "id_claims": {...} | null, "id_token": "raw" | null}
 * id_claims become an unsigned JWT (the plugin trusts the TLS channel, not a signature).
 * Test-only: never run it anywhere else.
 */
$issuer = 'http://127.0.0.1:18181';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
header('Content-Type: application/json');

function b64url($data)
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

if ($path === '/.well-known/openid-configuration') {
    echo json_encode(array(
        'issuer' => $issuer,
        'authorization_endpoint' => $issuer . '/auth',
        'token_endpoint' => $issuer . '/token',
        'end_session_endpoint' => $issuer . '/logout',
    ));
    return true;
}
if ($path === '/token') {
    $scenario = json_decode((string) @file_get_contents('/tmp/evil.json'), true) ?: array();
    file_put_contents('/tmp/evil-last-request.json', json_encode(array(
        'post' => $_POST,
        'auth' => isset($_SERVER['HTTP_AUTHORIZATION']) ? 'present' : 'absent',
    )));
    http_response_code((int) ($scenario['status'] ?? 200));
    $out = $scenario['json'] ?? array();
    if (isset($scenario['id_token'])) {
        $out['id_token'] = $scenario['id_token'];
    } elseif (isset($scenario['id_claims'])) {
        $out['id_token'] = b64url('{"alg":"none","typ":"JWT"}') . '.' . b64url(json_encode($scenario['id_claims'])) . '.x';
    }
    echo json_encode($out);
    return true;
}
http_response_code(404);
echo '{}';
return true;
