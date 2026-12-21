<?php

use KeycloakSurveyAndAdminAccess\SecretFile;
use KeycloakSurveyAndAdminAccess\Text;

// While the plugin is being updated the files arrive one after another. LimeSurvey switches a plugin off for good when
// it does not load, and the protected surveys would open to everybody. So a request that finds some of the files
// missing or half-written waits for the rest and is then sent again, now to the new version.
(static function () {
    $load = static function () {
        $names = array(
            'AdminPanel', 'Audit', 'Checks', 'Conditions', 'HeaderRules', 'KeycloakFields', 'Provider', 'ReturnPath',
            'SecretFile', 'SettingsPage', 'SignIn', 'State', 'SurveyAccess', 'SurveySettings', 'Text',
        );
        foreach ($names as $name) {
            $type = 'KeycloakSurveyAndAdminAccess\\' . $name;
            if (class_exists($type, false) || trait_exists($type, false)) {
                continue;
            }
            $file = __DIR__ . '/src/' . $name . '.php';
            try {
                $found = @include $file;
            } catch (\ParseError $e) {
                $found = false;
            }
            if (!$found || !(class_exists($type, false) || trait_exists($type, false))) {
                // OPcache may hold an empty file: it would show it to this request until its end
                if (function_exists('opcache_invalidate')) {
                    @opcache_invalidate($file, true);
                }
                return $name;
            }
        }
        return null;
    };
    $missing = $load();
    if ($missing === null) {
        return;
    }
    for ($until = microtime(true) + 10.0; $missing !== null && microtime(true) < $until; $missing = $load()) {
        usleep(200000);
    }
    clearstatcache();
    $changed = @filectime(__FILE__);
    if ($missing !== null && $changed !== false && $changed < time() - 120) {
        // Not an update: the file is really lost. LimeSurvey switches the plugin off and writes to its administrator
        throw new \RuntimeException("src/$missing.php is missing or damaged, install the plugin again");
    }
    // LimeSurvey takes the end of a request during the loading for a failure of the plugin
    foreach (debug_backtrace(DEBUG_BACKTRACE_PROVIDE_OBJECT) as $frame) {
        if (($frame['object'] ?? null) instanceof \LimeSurvey\PluginManager\PluginManager) {
            $frame['object']->shutdownObject->disable();
        }
    }
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "KeycloakSurveyAndAdminAccess is being updated, try again\n");
        exit(1);
    }
    header('Cache-Control: no-store');
    if ($missing === null) {
        // 307: the browser repeats the same request, the answers it was sending included. One slash: an address on this site
        /** @psalm-suppress TaintedRedirect */
        header('Location: /' . ltrim($_SERVER['REQUEST_URI'] ?? '', '/\\'), true, 307);
    } else {
        header('Retry-After: 10', true, 503);
        echo 'The site is being updated. Please reload the page in a minute.';
    }
    exit;
})();

/**
 * KeycloakSurveyAndAdminAccess — sign-in with Keycloak (or another OpenID Connect provider) for LimeSurvey:
 * only signed-in people take the surveys where it is switched on; optionally the admin panel too.
 *
 * Per survey (Survey settings → Plugins):
 *  - "Only people signed in with Keycloak" on or off;
 *  - who may take it: "allow" and "deny" lists of conditions on the claims of the token, one per line,
 *      ldap_dn = *,OU=Staff,DC=example,DC=org
 *    (`*` any characters). A person gets in when one allow line matches (or there are none) and no deny
 *    line does. The plugin settings hold the defaults: a survey's allow list replaces the default one,
 *    its deny list is added to the default one;
 *  - questions with the codes kcEmail, kcName, kcFamily, kcGiven, kcMiddle, kcLogin, kcPhone (short free
 *    text) get the person's value from Keycloak: read-only field, the server overwrites what the browser
 *    sends and the saved response; kcPhone is only filled in and the person may correct it. Without such
 *    questions nothing about the person is stored.
 *
 * Flow (authorization code + PKCE, confidential client):
 *  beforeSurveyPage → no sign-in in this PHP session → redirect to the provider →
 *  index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback → code exchanged for tokens,
 *  ID token checked (issuer, audience, expiry, nonce; it comes straight from the token endpoint over TLS,
 *  OpenID Connect Core 3.1.3.7) → person and claims stored in the PHP session → back to the survey page.
 *
 * Admin panel (optional, plugin settings → "Sign-in to the admin panel"): a "Sign in with Keycloak" button
 * above the usual login form, or "Keycloak only" — the login page goes straight to the provider and the form
 * stays at admin/authentication/sa/login?direct=1 (local administrator, provider down);
 * the same "allow"/"deny" conditions decide who gets in (empty "allow" — nobody).
 * The LimeSurvey user is found by login (case ignored), then by verified e-mail, or created. Signing out of
 * LimeSurvey ends the provider session too.
 *  plugins/direct?…&function=admin → provider → callback → admin/authentication/sa/login (beforeLogin,
 *  newUserSession) → admin.
 *
 * The provider can also be set in application/config/config.php ('config' part), it then wins over
 * the settings page:
 *   'KeycloakSurveyAndAdminAccess' => array(
 *       'issuer' => 'https://keycloak.example.org/realms/example',
 *       'clientId' => 'limesurvey',
 *       'clientSecret' => '...',   // or 'clientSecretFile' => '/path/outside/the/web/root'
 *   ),
 */
class KeycloakSurveyAndAdminAccess extends \LimeSurvey\PluginManager\AuthPluginBase
{
    use \KeycloakSurveyAndAdminAccess\AdminPanel;
    use \KeycloakSurveyAndAdminAccess\Audit;
    use \KeycloakSurveyAndAdminAccess\Checks;
    use \KeycloakSurveyAndAdminAccess\KeycloakFields;
    use \KeycloakSurveyAndAdminAccess\Provider;
    use \KeycloakSurveyAndAdminAccess\SettingsPage;
    use \KeycloakSurveyAndAdminAccess\SignIn;
    use \KeycloakSurveyAndAdminAccess\SurveyAccess;
    use \KeycloakSurveyAndAdminAccess\SurveySettings;

    protected $storage = 'DbStorage';
    protected static $name = 'KeycloakSurveyAndAdminAccess';
    protected static $description = 'Keycloak (OpenID Connect) sign-in for surveys and the admin panel. / Вход через Keycloak (OpenID Connect) в опросы и админку.';

    /** @inheritdoc this plugin has no public methods */
    public $allowedPublicMethods = array();

    /** @inheritdoc */
    protected $encryptedSettings = array('clientSecret');

    public const MODE_OFF = 0;
    public const MODE_ON = 1;

    /** Key in $_SESSION */
    private const SESSION_KEY = 'KeycloakSurveyAndAdminAccess';
    /** Seconds a sign-in started from a survey stays valid (after that it starts again by itself, once) */
    private const STATE_TTL = 3600;
    /** Sign-ins in progress kept per PHP session (several tabs) */
    private const MAX_PENDING = 30;
    /** Seconds the provider metadata is cached */
    private const DISCOVERY_TTL = 3600;
    /** Seconds for the check before the browser is sent to the provider, and how long its result is remembered */
    private const ALIVE_TIMEOUT = 3;
    private const ALIVE_TTL = 30;
    /** Allowed clock difference with the provider, seconds */
    private const LEEWAY = 120;
    /** Browser-session cookie: gone after the browser is closed, then the sign-in is checked again */
    private const ALIVE_COOKIE = 'KeycloakSurveyAndAdminAccess';
    /** Seconds after a check with the provider when the next one is not needed (no redirect loops) */
    private const CHECK_PAUSE = 15;
    /** Question types that can take a value from Keycloak: short free text */
    private const FIELD_QUESTION_TYPES = array('S');
    /** Question codes filled from Keycloak (case does not matter) => key in the identity */
    public const KC_FIELDS = array(
        'kcEmail' => 'email',
        'kcName' => 'name',
        'kcFamily' => 'family',
        'kcGiven' => 'given',
        'kcMiddle' => 'middle',
        'kcLogin' => 'username',
        'kcPhone' => 'phone',
    );
    /** Standard claims that people can often change in their account, unless the provider forbids it */
    private const SELF_EDITABLE_CLAIMS = array(
        'email', 'name', 'given_name', 'family_name', 'middle_name', 'nickname', 'preferred_username',
        'phone_number', 'website', 'picture', 'locale', 'zoneinfo', 'gender', 'birthdate', 'address',
    );
    /** Colours of the problem labels (the text stays readable in the usual colour) */
    private const LEVEL_STYLE = array('error' => 'color:#c62828', 'warning' => 'color:#a15c00', 'note' => 'color:#6c757d');
    /** The worst problems first */
    private const LEVEL_ORDER = array('error' => 0, 'warning' => 1, 'note' => 2);
    /** Keys filled in as a suggestion: the person may correct the value (phones in directories go stale) */
    private const EDITABLE_KEYS = array('phone');

    /** Seconds between coming back from the provider and the admin login */
    private const ADMIN_TTL = 300;
    /** "Sign-in to the admin panel": off, a button above the form, straight to the provider */
    public const ADMIN_OFF = 0;
    public const ADMIN_BUTTON = 1;
    public const ADMIN_ONLY = 2;
    /** Seconds the usual form stays shown after ?direct=1 (failed password, language switch) */
    private const DIRECT_TTL = 900;

    /** Settings that can be fixed in config.php */
    private const CONFIG_KEYS = array(
        'issuer', 'clientId', 'clientSecret', 'clientSecretFile', 'scopes', 'maxAuthAge', 'noRedirect', 'allow', 'deny',
        'adminLogin', 'adminAllow', 'adminDeny', 'adminCreateUsers', 'adminCreateSurveys',
    );

    /** Labels and help are set in getPluginSettings(), translated to the admin's language */
    protected $settings = array(
        'checksHeader' => array('type' => 'info', 'content' => ''),
        'providerHeader' => array('type' => 'info', 'content' => ''),
        'issuer' => array('type' => 'string', 'default' => ''),
        'clientId' => array('type' => 'string', 'default' => ''),
        'clientSecret' => array('type' => 'password', 'default' => ''),
        'scopes' => array('type' => 'string', 'default' => 'openid profile email'),
        'scopesHelp' => array('type' => 'info', 'content' => ''),
        'maxAuthAge' => array('type' => 'int', 'htmlOptions' => array('min' => 1), 'default' => 12),
        'noRedirect' => array('type' => 'text', 'default' => \KeycloakSurveyAndAdminAccess\HeaderRules::DEFAULTS),
        'accessHeader' => array('type' => 'info', 'content' => ''),
        'allow' => array('type' => 'text', 'default' => ''),
        'deny' => array('type' => 'text', 'default' => ''),
        'rulesHelp' => array('type' => 'info', 'content' => ''),
        'adminHeader' => array('type' => 'info', 'content' => ''),
        'adminLogin' => array('type' => 'select', 'options' => array(), 'default' => 0),
        'adminAllow' => array('type' => 'text', 'default' => ''),
        'adminDeny' => array('type' => 'text', 'default' => ''),
        'adminCreateUsers' => array('type' => 'select', 'options' => array(), 'default' => 1),
        'adminCreateSurveys' => array('type' => 'select', 'options' => array(), 'default' => 1),
        'adminHelp' => array('type' => 'info', 'content' => ''),
        'keycloakHelp' => array('type' => 'info', 'content' => ''),
        'status' => array('type' => 'info', 'content' => ''),
    );

    /** @var array<int, array<string, string>> survey id => response column => key in the identity */
    private $keycloakFields = array();

    /** @var string|null ID token of the admin who is signing out (between beforeLogout and afterLogout) */
    private $logoutIdToken = null;

    /** @var array<string, string> settings read in this request: LimeSurvey reads each one from the database */
    private $confCache = array();

    /** @var array<string, mixed>|null settings fixed in config.php */
    private $fixedCache = null;

    /** @var string what is wrong with the file of the secret, see SecretFile */
    private $secretFileProblem = '';

    /** @var array<int, int> survey id => mode, read in this request */
    private $modeCache = array();

    public function init()
    {
        $this->subscribe('beforeSurveyPage');
        $this->subscribe('newDirectRequest');
        $this->subscribe('beforeSurveySettings');
        $this->subscribe('newSurveySettings');
        $this->subscribe('beforeQuestionRender');
        $this->subscribe('afterSurveyComplete');
        // Admin panel
        $this->subscribe('newLoginForm');
        $this->subscribe('beforeLogin');
        $this->subscribe('newUserSession');
        $this->subscribe('beforeLogout');
        $this->subscribe('afterLogout');
    }

    /** A setting: config.php first, then the settings page */
    private function conf($key)
    {
        if (!array_key_exists($key, $this->confCache)) {
            $fixed = $this->fixedConfig();
            $value = array_key_exists($key, $fixed) ? $fixed[$key] : $this->get($key, null, null, $this->settings[$key]['default'] ?? '');
            $value = is_scalar($value) ? trim((string) $value) : '';
            $this->confCache[$key] = $key === 'issuer' ? rtrim($value, '/') : $value;
        }
        return $this->confCache[$key];
    }

    /** Settings fixed in config.php; the secret from its file is already in 'clientSecret' */
    private function fixedConfig()
    {
        if ($this->fixedCache === null) {
            /** @var mixed $config LimeSurvey says string, but returns what config.php holds */
            $config = App()->getConfig(get_class($this));
            $fixed = is_array($config) ? array_intersect_key($config, array_flip(self::CONFIG_KEYS)) : array();
            if (isset($fixed['clientSecretFile'])) {
                // The file counts even when it cannot be read: a typo must not bring an old saved secret back
                list($fixed['clientSecret'], $this->secretFileProblem) = SecretFile::read($fixed['clientSecretFile']);
                if ($this->secretFileProblem !== '') {
                    $this->log(sprintf('No client secret in the file %s (%s)', $fixed['clientSecretFile'], $this->secretFileProblem), CLogger::LEVEL_ERROR);
                }
            }
            $this->fixedCache = $fixed;
        }
        return $this->fixedCache;
    }

    private function surveyMode($sid)
    {
        $sid = (int) $sid;
        if (!isset($this->modeCache[$sid])) {
            // Any non-zero value means "on"
            $this->modeCache[$sid] = (int) $this->get('mode', 'Survey', $sid, self::MODE_OFF) > 0 ? self::MODE_ON : self::MODE_OFF;
        }
        return $this->modeCache[$sid];
    }

    /** @inheritdoc Names, addresses and answers of the provider go to the log: never more than one line */
    public function log($message, $level = CLogger::LEVEL_TRACE)
    {
        parent::log(Text::oneLine($message), $level);
    }

    /** Translation; plain text unless an escape mode is given */
    private function t($text, $escape = 'unescaped')
    {
        return $this->gT($text, $escape);
    }
}
