<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use CLogger;
use Exception;
use Throwable;

/**
 * The sign-in with the provider: the way there, the callback, the tokens.
 */
trait SignIn
{
    /** Remembers the sign-in in progress and sends the browser to the provider; throws when the provider is not usable */
    private function redirectToProvider(array $item, $silent = false)
    {
        $provider = $this->liveProvider();
        $state = State::create($this->conf('clientSecret'), $item['sid'], $item['return'], !empty($item['again']), time());
        $verifier = Text::random(64);
        $nonce = Text::random(32);
        $pending = $_SESSION[self::SESSION_KEY]['pending'] ?? array();
        $now = time();
        $pending = array_filter($pending, function ($item) use ($now) {
            return $now - (int) $item['time'] < self::STATE_TTL;
        });
        $pending[$state] = array_merge($item, array('verifier' => $verifier, 'nonce' => $nonce, 'time' => $now));
        $_SESSION[self::SESSION_KEY]['pending'] = array_slice($pending, -self::MAX_PENDING, null, true);

        $params = array(
            'response_type' => 'code',
            'client_id' => $this->conf('clientId'),
            'redirect_uri' => $this->redirectUri(),
            'scope' => $this->scopes(),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Text::base64url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'ui_locales' => App()->language,
        );
        if ($silent) {
            $params['prompt'] = 'none';
        }
        App()->getController()->redirect($this->withQuery($provider['authorization_endpoint'], $params));
    }

    /** index.php/plugins/direct/plugin/KeycloakSurveyAndAdminAccess/function/callback|logout|admin */
    public function newDirectRequest()
    {
        $event = $this->getEvent();
        if ($event->get('target') !== self::$name) {
            return;
        }
        switch ($event->get('function')) {
            case 'callback':
                $this->callback();
                break;
            case 'logout':
                $this->logout();
                break;
            case 'admin':
                $this->startAdminLogin();
                break;
        }
    }

    /** The provider sends the browser back here */
    private function callback()
    {
        $request = App()->request;
        $state = $this->scalarText($request->getQuery('state', ''));
        $pending = $_SESSION[self::SESSION_KEY]['pending'][$state] ?? null;
        unset($_SESSION[self::SESSION_KEY]['pending'][$state]);
        if ($state === '' || !$pending || time() - (int) $pending['time'] > self::STATE_TTL || $this->loginPageExpired()) {
            $this->startAgain($state);
        }
        if (!empty($pending['admin'])) {
            $this->adminCallback($pending);
        }
        $sid = (int) $pending['sid'];
        $return = (string) $pending['return'];
        if (!ReturnPath::isSafe($return)) {
            $return = App()->createUrl('survey/index', array('sid' => $sid));
        }
        $silent = !empty($pending['silent']);
        $previous = $_SESSION[self::SESSION_KEY]['identity'] ?? null;
        $error = $this->scalarText($request->getQuery('error', ''));
        if ($error !== '' && $silent) {
            // Not signed in at the provider any more (login_required): sign in again with the form
            $this->log(sprintf('Survey %d: sign-in of "%s" ended at the provider (%s)', $sid, $previous['username'] ?? '', $error), CLogger::LEVEL_INFO);
            $this->forgetPerson();
            App()->getController()->redirect($return);
        }
        $result = $this->signIn($pending, sprintf('Survey %d', $sid));
        if (!is_array($result)) {
            if ($silent) {
                $this->forgetPerson();
            }
            $_SESSION[self::SESSION_KEY]['errors'][$sid] = $result;
            App()->getController()->redirect($return);
        }
        $identity = $result['identity'];
        if (is_array($previous) && (string) ($previous['id'] ?? '') !== $identity['id']) {
            // Somebody else now: what the previous person started is not theirs
            $this->forgetPerson();
        }
        $alive = Text::random(32);
        $identity['alive'] = hash('sha256', $alive);
        $identity['checked'] = time();
        $this->setAliveCookie($alive, 0);
        $_SESSION[self::SESSION_KEY]['identity'] = $identity;
        try {
            // New session id after the sign-in (session fixation); the data stays
            App()->session->regenerateID(true);
        } catch (Throwable $e) {
            $this->log('Session id not regenerated: ' . $e->getMessage(), CLogger::LEVEL_WARNING);
        }
        App()->getController()->redirect($return);
    }

    /** Keycloak: the sign-in page stood open for too long */
    private function loginPageExpired()
    {
        $request = App()->request;
        return $request->getQuery('error') === 'temporarily_unavailable'
            && $request->getQuery('error_description') === 'authentication_expired';
    }

    /**
     * A callback that belongs to no sign-in of this browser session: the link was opened by Word or Excel, which follows
     * it to the sign-in page and gives that page to the browser; the page stood open for too long; cookies were
     * cleared. The code is not used, a new sign-in starts, once: in most cases the person is already signed in at
     * the provider and lands in the survey. Never returns.
     */
    private function startAgain($state)
    {
        $note = State::read($this->conf('clientSecret'), $state, time());
        $error = $this->scalarText(App()->request->getQuery('error', ''));
        if ($note && !$note['again'] && ($error === '' || $this->loginPageExpired())) {
            $sid = $note['sid'];
            $this->log(sprintf('%s: sign-in not known in this browser session, started again', $sid ? 'Survey ' . $sid : 'Admin sign-in'), CLogger::LEVEL_INFO);
            if ($sid === 0) {
                $this->startAdminLogin(true);
            }
            $return = ReturnPath::isSafe($note['return']) ? $note['return'] : App()->createUrl('survey/index', array('sid' => $sid));
            if ($this->surveyMode($sid) === self::MODE_OFF) {
                App()->getController()->redirect($return);
            }
            try {
                $this->redirectToProvider(array('sid' => $sid, 'return' => $return, 'again' => true));
            } catch (Exception $e) {
                $this->log('Sign-in not started: ' . $e->getMessage(), CLogger::LEVEL_ERROR);
                $_SESSION[self::SESSION_KEY]['errors'][$sid] = 'unavailable';
                App()->getController()->redirect($return);
            }
        }
        $this->plainPage(400, $this->t('The sign-in has expired or was started in another browser. Open the survey link again.'));
    }

    /** Forgets the person and ends the provider session, then opens the survey again */
    private function logout()
    {
        $sid = (int) App()->request->getQuery('sid', 0);
        $back = App()->createAbsoluteUrl('survey/index', array('sid' => $sid));
        // Only from the link of the "Access denied" page: another site must not sign the person out mid-survey
        $token = (string) ($_SESSION[self::SESSION_KEY]['logoutToken'] ?? '');
        if ($token === '' || !hash_equals($token, (string) App()->request->getQuery('t', ''))) {
            App()->getController()->redirect($back);
        }
        unset($_SESSION[self::SESSION_KEY]['logoutToken']);
        $this->forgetPerson();
        $this->endProviderSession(array('post_logout_redirect_uri' => $back));
        App()->getController()->redirect($back);
    }

    /** Sends the browser to end the provider session too; returns when the provider has no such address */
    private function endProviderSession(array $params)
    {
        try {
            $provider = $this->discovery();
            if (!empty($provider['end_session_endpoint'])) {
                App()->getController()->redirect($this->withQuery($provider['end_session_endpoint'], array('client_id' => $this->conf('clientId')) + $params));
            }
        } catch (Exception $e) {
            $this->log('Logout at the provider skipped: ' . $e->getMessage(), CLogger::LEVEL_WARNING);
        }
    }

    /**
     * The answer of the provider in the callback.
     * @return array{identity: array, idToken: string}|string the person, or the code for errorText()
     */
    private function signIn(array $pending, $what)
    {
        $request = App()->request;
        $error = $this->scalarText($request->getQuery('error', ''));
        if ($error !== '') {
            $this->log(sprintf('%s: provider returned %s: %s', $what, $error, $this->scalarText($request->getQuery('error_description', ''))), CLogger::LEVEL_WARNING);
            return $error === 'access_denied' ? 'cancelled' : 'failed';
        }
        try {
            $claims = $this->exchangeCode($this->scalarText($request->getQuery('code', '')), $pending);
            return array('identity' => $this->identityFromClaims($claims), 'idToken' => $claims['idToken']);
        } catch (Exception $e) {
            $this->log(sprintf('%s: sign-in failed: %s', $what, $e->getMessage()), CLogger::LEVEL_ERROR);
            return 'failed';
        }
    }

    /**
     * Code → tokens; checks the ID token.
     * @return array ['id' => ID token claims, 'access' => access token claims (if it is a JWT), 'idToken' => the ID token]
     */
    private function exchangeCode($code, array $pending)
    {
        if ($code === '') {
            throw new Exception('no code in the response');
        }
        $provider = $this->provider();
        $clientId = $this->conf('clientId');
        list($status, $body) = $this->http($provider['token_endpoint'], array(
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri(),
            'code_verifier' => $pending['verifier'],
        ), array('Authorization: Basic ' . base64_encode(rawurlencode($clientId) . ':' . rawurlencode($this->conf('clientSecret')))));
        $json = json_decode($body, true);
        if ($status !== 200 || !is_array($json)) {
            $reason = is_array($json)
                ? trim($this->scalarText($json['error'] ?? '') . ' ' . $this->scalarText($json['error_description'] ?? ''))
                : substr($body, 0, 200);
            throw new Exception(sprintf('token endpoint answered HTTP %d %s', $status, $reason));
        }
        if (empty($json['id_token']) || !is_string($json['id_token'])) {
            throw new Exception('no id_token (is "openid" among the scopes?)');
        }
        $id = $this->jwtPayload($json['id_token']);
        if ($id === null) {
            throw new Exception('id_token is not a JWT');
        }
        if (($id['iss'] ?? null) !== $provider['issuer']) {
            throw new Exception('id_token issuer mismatch');
        }
        $audience = (array) ($id['aud'] ?? array());
        if (!in_array($clientId, $audience, true) || (count($audience) > 1 && ($id['azp'] ?? $clientId) !== $clientId)) {
            throw new Exception('id_token audience mismatch');
        }
        if ((int) ($id['exp'] ?? 0) < time() - self::LEEWAY) {
            throw new Exception('id_token expired');
        }
        if (!isset($id['nonce']) || !is_string($id['nonce']) || !hash_equals($pending['nonce'], $id['nonce'])) {
            throw new Exception('id_token nonce mismatch');
        }
        $access = isset($json['access_token']) && is_string($json['access_token']) ? $this->jwtPayload($json['access_token']) : null;
        return array('id' => $id, 'access' => $access ?: array(), 'idToken' => $json['id_token']);
    }

    /** What the plugin keeps about the person in the PHP session */
    private function identityFromClaims(array $claims)
    {
        $id = $claims['id']['sub'] ?? '';
        if (!is_scalar($id) || (string) $id === '') {
            throw new Exception('claim "sub" is missing');
        }
        $text = function ($name) use ($claims) {
            $value = $claims['id'][$name] ?? '';
            return is_scalar($value) ? trim((string) $value) : '';
        };
        // Kept for the rules of the surveys; the token's own bookkeeping is not needed
        $drop = array_flip(array('exp', 'iat', 'auth_time', 'jti', 'nonce', 'at_hash', 'c_hash', 'sid', 'session_state', 'typ'));
        return array(
            'id' => (string) $id,
            'username' => $text('preferred_username'),
            'name' => $text('name'),
            'given' => $text('given_name'),
            'family' => $text('family_name'),
            'middle' => $text('middle_name'),
            'email' => $text('email'),
            'phone' => $text('phone_number'),
            'claims' => array('id' => array_diff_key($claims['id'], $drop), 'access' => array_diff_key($claims['access'], $drop)),
            'time' => time(),
        );
    }

    /** A value of an answer as text for the log: scalars only */
    private function scalarText($value)
    {
        return is_scalar($value) ? (string) $value : '';
    }

    /** Payload of a JWT without checking the signature (see the class comment), or null */
    private function jwtPayload($jwt)
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        $json = base64_decode(strtr($parts[1], '-_', '+/'), true);
        $payload = $json === false ? null : json_decode($json, true);
        return is_array($payload) ? $payload : null;
    }

    private function errorText($code)
    {
        switch ($code) {
            case 'cancelled':
                return $this->t('The sign-in was cancelled.');
            case 'unavailable':
                return $this->t('The sign-in service is not available. Please try again later.');
            default:
                return $this->t('The sign-in did not succeed. Please try again.');
        }
    }

    /** A page outside any survey (the callback without a known survey) */
    private function plainPage($status, $message)
    {
        http_response_code($status);
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        echo '<!DOCTYPE html><html lang="' . CHtml::encode(App()->language) . '"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $this->t('Sign-in', 'html') . '</title></head>'
            . '<body style="font-family:sans-serif;max-width:40em;margin:3em auto;padding:0 1em"><p>' . CHtml::encode($message) . '</p></body></html>';
        App()->end();
    }
}
