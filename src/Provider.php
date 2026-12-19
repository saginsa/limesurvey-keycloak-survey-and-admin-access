<?php

namespace KeycloakSurveyAndAdminAccess;

use Exception;

/**
 * The provider: its metadata, addresses and requests to it.
 */
trait Provider
{
    /** Provider metadata from <issuer>/.well-known/openid-configuration, cached */
    private function discovery($fresh = false, $timeout = 15)
    {
        $issuer = $this->conf('issuer');
        if ($issuer === '') {
            throw new Exception('issuer is not set');
        }
        $cacheKey = 'KeycloakSurveyAndAdminAccess.discovery.' . md5($issuer);
        $cache = App()->getCache();
        if (!$fresh && $cache) {
            $cached = $cache->get($cacheKey);
            if (is_array($cached)) {
                return $cached;
            }
        }
        // A GET may be repeated: one retry when a proxy in front of the provider fails for a moment
        $url = $issuer . '/.well-known/openid-configuration';
        try {
            list($status, $body) = $this->http($url, null, array(), $timeout);
        } catch (Exception $e) {
            $status = 0;
        }
        if (in_array($status, array(0, 502, 503, 504), true)) {
            usleep(300000);
            list($status, $body) = $this->http($url, null, array(), $timeout);
        }
        $json = json_decode($body, true);
        if ($status !== 200 || !is_array($json)) {
            throw new Exception(sprintf('%s/.well-known/openid-configuration answered HTTP %d', $issuer, $status));
        }
        foreach (array('issuer', 'authorization_endpoint', 'token_endpoint') as $key) {
            if (empty($json[$key]) || !is_string($json[$key])) {
                throw new Exception('provider metadata has no ' . $key);
            }
        }
        if (rtrim($json['issuer'], '/') !== $issuer) {
            throw new Exception(sprintf('the provider calls itself %s, not %s', $json['issuer'], $issuer));
        }
        foreach (array('authorization_endpoint', 'token_endpoint', 'end_session_endpoint') as $key) {
            if (isset($json[$key]) && !$this->secureUrl($json[$key])) {
                throw new Exception(sprintf('provider metadata: %s is not an https address', $key));
            }
        }
        $provider = array_intersect_key($json, array_flip(array('issuer', 'authorization_endpoint', 'token_endpoint', 'end_session_endpoint')));
        if ($cache) {
            $cache->set($cacheKey, $provider, self::DISCOVERY_TTL);
        }
        return $provider;
    }

    /**
     * GET, or POST of a form when $post is given. TLS certificates are always verified.
     * @return array [HTTP status, body]
     */
    private function http($url, ?array $post = null, array $headers = array(), $timeout = 15)
    {
        if (!$this->secureUrl($url)) {
            throw new Exception('only https:// addresses are allowed: ' . $url);
        }
        $ch = curl_init($url);
        $options = array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => array_merge(array('Accept: application/json'), $headers),
        );
        if ($post !== null) {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = http_build_query($post, '', '&');
        }
        curl_setopt_array($ch, $options);
        $body = curl_exec($ch);
        if ($body === false) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception('HTTP request failed: ' . $error);
        }
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return array($status, (string) $body);
    }

    private function isConfigured()
    {
        return $this->conf('issuer') !== '' && $this->conf('clientId') !== '' && $this->conf('clientSecret') !== '';
    }

    /**
     * The metadata for sending the browser to the provider: throws when the provider does not answer now. The cached
     * metadata is not enough, with it people would end up on the error page of a provider that is down, and with
     * "Keycloak only" administrators too. The result is remembered for a short while.
     */
    private function liveProvider()
    {
        $this->checkConfigured();
        $cacheKey = 'KeycloakSurveyAndAdminAccess.alive.' . md5($this->conf('issuer'));
        $cache = App()->getCache();
        $known = $cache->get($cacheKey);
        if ($known === 'down') {
            throw new Exception('the provider did not answer a moment ago');
        }
        if ($known === 'up') {
            return $this->discovery();
        }
        try {
            $provider = $this->discovery(true, self::ALIVE_TIMEOUT);
        } catch (Exception $e) {
            $cache->set($cacheKey, 'down', self::ALIVE_TTL);
            throw $e;
        }
        $cache->set($cacheKey, 'up', self::ALIVE_TTL);
        return $provider;
    }

    /** Provider metadata, when the plugin is configured to use it; throws otherwise */
    private function provider()
    {
        $this->checkConfigured();
        return $this->discovery();
    }

    private function checkConfigured()
    {
        foreach (array('issuer', 'clientId', 'clientSecret') as $key) {
            if ($this->conf($key) === '') {
                throw new Exception($key . ' is not set');
            }
        }
        if (!$this->secureUrl($this->conf('issuer'))) {
            throw new Exception('the issuer address must start with https://');
        }
    }

    /**
     * The ID token is trusted without checking its signature because it comes straight from the token
     * endpoint over TLS (OpenID Connect Core 3.1.3.7): so every address of the provider must be https.
     * Plain http only with 'allowHttp' => true in config.php (a test setup with a local provider).
     */
    private function secureUrl($url)
    {
        $url = (string) $url;
        if (stripos($url, 'https://') === 0) {
            return true;
        }
        $config = App()->getConfig(self::$name);
        return stripos($url, 'http://') === 0 && is_array($config) && ($config['allowHttp'] ?? false) === true;
    }

    /** Where the provider sends the browser back: the host of the current request, so the session cookie comes along */
    private function redirectUri()
    {
        return App()->createAbsoluteUrl('plugins/direct', array('plugin' => self::$name, 'function' => 'callback'));
    }

    private function withQuery($url, array $params)
    {
        return $url . (strpos($url, '?') === false ? '?' : '&') . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    private function scopes()
    {
        $scopes = preg_split('/[\s,]+/', $this->conf('scopes'), -1, PREG_SPLIT_NO_EMPTY);
        if (!in_array('openid', $scopes, true)) {
            array_unshift($scopes, 'openid');
        }
        return implode(' ', $scopes);
    }
}
