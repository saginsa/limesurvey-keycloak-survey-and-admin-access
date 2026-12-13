<?php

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
 *       'clientSecret' => '...',
 *   ),
 */
class KeycloakSurveyAndAdminAccess extends \LimeSurvey\PluginManager\AuthPluginBase
{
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
    /** Seconds a sign-in started from a survey stays valid */
    private const STATE_TTL = 900;
    /** Sign-ins in progress kept per PHP session (several tabs) */
    private const MAX_PENDING = 10;
    /** Seconds the provider metadata is cached */
    private const DISCOVERY_TTL = 3600;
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
        'issuer', 'clientId', 'clientSecret', 'scopes', 'maxAuthAge', 'allow', 'deny',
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

    // ------------------------------------------------------------------ plugin settings

    /** @inheritdoc */
    public function getPluginSettings($getValues = true)
    {
        $settings = parent::getPluginSettings($getValues);
        $settings['providerHeader']['content'] = '<h2 class="h5 mb-1">' . $this->t('Identity provider', 'html') . '</h2>';
        $settings['issuer']['label'] = $this->t('Issuer URL');
        $settings['issuer']['help'] = $this->t('For Keycloak: https://<host>/realms/<realm>. The plugin reads <issuer>/.well-known/openid-configuration.');
        $settings['clientId']['label'] = $this->t('Client ID');
        $settings['clientId']['help'] = $this->t('Confidential client with the standard flow (authorization code). PKCE S256 is always used.');
        $settings['clientSecret']['label'] = $this->t('Client secret');
        $settings['scopes']['label'] = $this->t('Scopes');
        $settings['scopes']['help'] = $this->t('Separated by spaces; openid is always added. What each scope brings — below.');
        $settings['scopesHelp']['content'] = $this->renderScopesHelp();
        $settings['maxAuthAge']['label'] = $this->t('Sign in again after, hours');
        $settings['maxAuthAge']['help'] = $this->t('The sign-in ends when the browser is closed or the person signs out of the provider (checked when a survey is started), and not later than this.');
        $settings['accessHeader']['content'] = '<h2 class="h5 mt-3 mb-1">' . $this->t('Who may take protected surveys', 'html') . '</h2>'
            . '<div class="form-text mb-2">' . $this->t('Defaults for every survey that requires the sign-in. A survey can set its own "Allow" list (it replaces this one) and add to "Deny".', 'html') . '</div>';
        $settings['allow']['label'] = $this->t('Allow');
        $settings['allow']['help'] = $this->t('One condition per line; one matching line is enough. Empty — everybody who can sign in.');
        $settings['allow']['htmlOptions'] = $this->rulesBox(3, 'ldap_dn = *,OU=Staff,DC=example,DC=org');
        $settings['deny']['label'] = $this->t('Deny');
        $settings['deny']['help'] = $this->t('One condition per line; one matching line refuses, even when the person is allowed.');
        $settings['deny']['htmlOptions'] = $this->rulesBox(3, 'ldap_dn = *,OU=Bots,*');
        $settings['rulesHelp']['content'] = $this->renderRulesHelp();
        $direct = App()->createAbsoluteUrl('admin/authentication/sa/login', array('direct' => 1));
        $settings['adminHeader']['content'] = '<h2 class="h5 mt-3 mb-1">' . $this->t('Sign-in to the admin panel', 'html') . '</h2>'
            . '<div class="form-text mb-2">' . $this->t('A "Sign in with Keycloak" button above the login form, or Keycloak only. The usual form always stays, for example for the local administrator when the provider is down.', 'html') . '</div>';
        $settings['adminLogin']['label'] = $this->t('Sign-in with Keycloak');
        $settings['adminLogin']['options'] = array(
            self::ADMIN_OFF => $this->t('Off'),
            self::ADMIN_BUTTON => $this->t('Button above the login form'),
            self::ADMIN_ONLY => $this->t('Keycloak only: the login page goes straight to Keycloak'),
        );
        $settings['adminLogin']['help'] = $this->t('With "Keycloak only" the usual form is still at this address — save it:', 'html')
            . ' <code>' . CHtml::encode($direct) . '</code>';
        $settings['adminAllow']['label'] = $this->t('Allow to the admin panel');
        $settings['adminAllow']['help'] = $this->t('Same conditions as for surveys. Empty — nobody: the admin panel is never open to everybody who can sign in.');
        $settings['adminAllow']['htmlOptions'] = $this->rulesBox(3, 'resource_access.limesurvey.roles = LimeSurvey-Users');
        $settings['adminDeny']['label'] = $this->t('Deny the admin panel');
        $settings['adminDeny']['help'] = $this->t('One matching line refuses, even when the person is allowed. Not taken from the "Deny" for surveys.');
        $settings['adminDeny']['htmlOptions'] = $this->rulesBox(2, 'ldap_dn = *,OU=Bots,*');
        $settings['adminCreateUsers']['label'] = $this->t('Create the user at the first sign-in');
        $settings['adminCreateUsers']['help'] = $this->t('With login, name and e-mail from the provider. Off — only people who already have a user in LimeSurvey get in.');
        $settings['adminCreateUsers']['options'] = array(1 => $this->t('Yes'), 0 => $this->t('No'));
        $settings['adminCreateSurveys']['label'] = $this->t('A created user may create surveys');
        $settings['adminCreateSurveys']['options'] = array(1 => $this->t('Yes'), 0 => $this->t('No'));
        $settings['adminHelp']['content'] = $this->renderAdminHelp();
        $settings['keycloakHelp']['content'] = $this->renderKeycloakHelp();
        $settings['status']['label'] = $this->t('Status');

        $fixed = $this->fixedConfig();
        foreach (array_keys($fixed) as $key) {
            if (isset($settings[$key])) {
                $settings[$key]['htmlOptions'] = array_merge($settings[$key]['htmlOptions'] ?? array(), array('readonly' => 'readonly', 'disabled' => 'disabled'));
                $settings[$key]['help'] = trim(($settings[$key]['help'] ?? '') . ' ' . $this->t('Set in config.php.'));
            }
        }
        if (!$getValues) {
            return $settings;
        }
        // The secret is never sent to the browser
        $settings['clientSecret']['current'] = '';
        $settings['clientSecret']['help'] = $this->conf('clientSecret') === ''
            ? $this->t('Not set.')
            : $this->t('Set. Leave empty to keep it.');
        if (isset($fixed['clientSecret'])) {
            $settings['clientSecret']['help'] .= ' ' . $this->t('Set in config.php.');
        }
        foreach (array_keys($fixed) as $key) {
            if ($key !== 'clientSecret' && isset($settings[$key])) {
                $settings[$key]['current'] = $fixed[$key];
            }
        }
        $settings['status']['content'] = $this->renderStatus();
        $settings['checksHeader']['content'] = '<details class="mb-3" open><summary class="h5">' . $this->t('What to fix', 'html') . '</summary>'
            . $this->renderChecks() . '</details>';
        return $settings;
    }

    /** @inheritdoc */
    public function saveSettings($settings)
    {
        // Not stored: the texts of the page and what config.php fixes
        foreach ($this->settings as $key => $setting) {
            if ($setting['type'] === 'info') {
                unset($settings[$key]);
            }
        }
        $settings = array_diff_key($settings, $this->fixedConfig());
        if (array_key_exists('clientSecret', $settings) && trim((string) $settings['clientSecret']) === '') {
            unset($settings['clientSecret']);
        }
        foreach ($settings as $key => $value) {
            $settings[$key] = is_string($value) ? trim(str_replace("\r", '', $value)) : $value;
        }
        if (isset($settings['issuer'])) {
            $settings['issuer'] = rtrim($settings['issuer'], '/');
        }
        if (array_key_exists('maxAuthAge', $settings)) {
            $settings['maxAuthAge'] = max(1, (int) $settings['maxAuthAge']);
        }
        if (array_key_exists('adminLogin', $settings)) {
            $mode = (int) $settings['adminLogin'];
            $settings['adminLogin'] = in_array($mode, array(self::ADMIN_BUTTON, self::ADMIN_ONLY), true) ? $mode : self::ADMIN_OFF;
        }
        foreach (array('adminCreateUsers', 'adminCreateSurveys') as $key) {
            if (array_key_exists($key, $settings)) {
                $settings[$key] = (int) $settings[$key] ? 1 : 0;
            }
        }
        parent::saveSettings($settings);
        $this->confCache = array();
    }

    /** Redirect URI and whether the provider answers (what is wrong with the settings — in "What to fix") */
    private function renderStatus()
    {
        $html = '<div class="mb-2">' . $this->t('Redirect URI to allow in the client:', 'html')
            . ' <code>' . CHtml::encode($this->redirectUri()) . '</code><div class="form-text">'
            . $this->t('LimeSurvey builds it from the address of the survey, so allow every host name the surveys are opened with (in Keycloak a * at the end is allowed).', 'html')
            . '</div></div>';
        if (!$this->isConfigured() || !$this->secureUrl($this->conf('issuer'))) {
            return $html;
        }
        try {
            $this->discovery(true);
            $html .= '<div class="text-success">' . $this->t('The provider answers.', 'html') . '</div>';
        } catch (Exception $e) {
            $html .= '<div class="text-danger">' . $this->t('The provider does not answer:', 'html') . ' ' . CHtml::encode($e->getMessage()) . '</div>';
        }
        return $html;
    }

    // ------------------------------------------------------------------ survey settings

    /** Survey settings → "Plugins" */
    public function beforeSurveySettings()
    {
        $event = $this->getEvent();
        $sid = (int) $event->get('survey');
        $survey = Survey::model()->findByPk($sid);
        if (!$survey) {
            return;
        }
        $event->set("surveysettings.{$this->id}", array(
            'name' => get_class($this),
            'settings' => array(
                'mode' => array(
                    'type' => 'select',
                    'label' => $this->t('Who can take this survey'),
                    'selectOptions' => array('minimumResultsForSearch' => -1),
                    'options' => array(
                        self::MODE_OFF => $this->t('Everybody (the plugin does nothing)'),
                        self::MODE_ON => $this->t('Only people signed in with Keycloak'),
                    ),
                    'current' => (string) $this->surveyMode($sid),
                ),
                'allow' => array(
                    'type' => 'text',
                    'label' => $this->t('Allow'),
                    'help' => $this->conf('allow') === ''
                        ? $this->t('One condition per line; one matching line is enough. Empty — everybody who can sign in.')
                        : $this->t('One condition per line; one matching line is enough. Empty — as in the plugin settings (see below).'),
                    'htmlOptions' => $this->rulesBox(3, 'ldap_dn = *,OU=Staff,DC=example,DC=org'),
                    'current' => (string) $this->get('allow', 'Survey', $sid, ''),
                ),
                'deny' => array(
                    'type' => 'text',
                    'label' => $this->t('Deny'),
                    'help' => $this->t('One condition per line; one matching line refuses. Added to the "Deny" of the plugin settings.'),
                    'htmlOptions' => $this->rulesBox(3, 'preferred_username = ivanov'),
                    'current' => (string) $this->get('deny', 'Survey', $sid, ''),
                ),
                'notes' => array(
                    'type' => 'info',
                    'content' => $this->renderSurveyNotes($survey) . $this->renderRulesHelp(),
                ),
            ),
        ));
    }

    public function newSurveySettings()
    {
        $event = $this->getEvent();
        $settings = $event->get('settings');
        $sid = (int) $event->get('survey');
        if (!is_array($settings) || !$sid) {
            return;
        }
        if (array_key_exists('mode', $settings)) {
            $this->set('mode', (int) $settings['mode'] ? self::MODE_ON : self::MODE_OFF, 'Survey', $sid);
            unset($this->modeCache[$sid], $this->keycloakFields[$sid]);
        }
        foreach (array('allow', 'deny') as $key) {
            if (array_key_exists($key, $settings)) {
                $this->set($key, trim(str_replace("\r", '', (string) $settings[$key])), 'Survey', $sid);
            }
        }
    }

    /** What the survey does now: who gets in and what is stored; then what to fix */
    private function renderSurveyNotes(Survey $survey)
    {
        $sid = (int) $survey->sid;
        $on = $this->surveyMode($sid) === self::MODE_ON;
        $info = array();
        $info[] = $on
            ? $this->t('Only people who sign in with Keycloak can open the survey.')
            : $this->t('The survey is open as usual.');

        $rules = $this->surveyRules($sid);
        if ($on && !$rules['errors']) {
            $show = function (array $list) {
                return implode('; ', array_map(function ($rule) {
                    return $rule['claim'] . ' = ' . $rule['pattern'];
                }, $list));
            };
            if (!$rules['allow']) {
                $info[] = $this->t('Allowed: everybody who can sign in.');
            } else {
                $info[] = sprintf($rules['allowFromPlugin'] ? $this->t('Allowed (plugin settings): %s.') : $this->t('Allowed (this survey): %s.'), $show($rules['allow']));
            }
            if ($rules['denyPlugin']) {
                $info[] = sprintf($this->t('Denied (plugin settings): %s.'), $show($rules['denyPlugin']));
            }
            if ($rules['denySurvey']) {
                $info[] = sprintf($this->t('Denied (this survey): %s.'), $show($rules['denySurvey']));
            }
        }

        $filled = array();
        foreach ($this->keycloakQuestions($sid) as $item) {
            if ($item['fillable']) {
                $filled[] = in_array($item['key'], self::EDITABLE_KEYS, true)
                    ? sprintf('%s (%s, %s)', $item['code'], $this->fieldLabel($item['key']), $this->t('can be corrected'))
                    : sprintf('%s (%s)', $item['code'], $this->fieldLabel($item['key']));
            }
        }
        if ($filled && $on) {
            $info[] = sprintf($this->t('Filled in from Keycloak (read-only unless marked): %s. The response says who answered. If the account has no such value, the person types it in (a hidden question stays empty).'), implode(', ', $filled));
        } elseif ($on) {
            $info[] = sprintf($this->t('Nothing about the person is stored in the responses. To store it, add short free text questions with the codes %s (hidden ones work too).'), implode(', ', array_keys(self::KC_FIELDS)));
        }
        $html = '';
        foreach ($info as $line) {
            $html .= '<div class="form-text mb-1">' . CHtml::encode($line) . '</div>';
        }
        return '<div class="mb-3">' . $html . $this->renderProblems($this->surveyProblems($survey)) . '</div>';
    }

    // ------------------------------------------------------------------ what to fix

    /**
     * What may go wrong with the settings of a survey.
     * @return list<array{level: string, text: string, key: string}> level: error (does not work as meant), warning (can be abused),
     *   note; key: what the overview may collect into one line ('allowsave') or ''
     */
    private function surveyProblems(Survey $survey)
    {
        $sid = (int) $survey->sid;
        $on = $this->surveyMode($sid) === self::MODE_ON;
        $problems = array();
        $add = function ($level, $text, $key = '') use (&$problems) {
            $problems[] = array('level' => $level, 'text' => $text, 'key' => $key);
        };

        $rules = $this->surveyRules($sid);
        foreach ($rules['errors'] as $line) {
            $add('error', sprintf($this->t('Condition not understood, so nobody gets in: %s'), $line));
        }
        $locked = array();
        $filled = false;
        foreach ($this->keycloakQuestions($sid) as $item) {
            if (!$item['fillable']) {
                $add('warning', sprintf($this->t('The question "%s" is not a short free text question: nothing is filled in from Keycloak.'), $item['code']));
                continue;
            }
            $filled = true;
            if (!in_array($item['key'], self::EDITABLE_KEYS, true)) {
                $locked[] = $item['code'];
            }
        }
        if (!$on) {
            if ($filled) {
                $add('error', $this->t('The survey has kc* questions, but the sign-in is off: anybody can open it and type any value into them. Is it a copy of a protected survey? The plugin settings of a survey are not copied with it.'));
            }
            return $problems;
        }
        if (!$this->isConfigured()) {
            $add('error', $this->t('The provider is not configured on the plugin settings page: the survey shows an error instead of the sign-in.'));
        }
        if (!$rules['errors']) {
            if (!$rules['allow'] && ($rules['denyPlugin'] || $rules['denySurvey'])) {
                $add('warning', $this->t('Only "Deny" lines: when the token lacks their claim (for example, the mapper was removed in Keycloak), they stop working and everybody gets in. Say who may take the survey in "Allow".'));
            }
            foreach ($this->editableClaims(array_merge($rules['allow'], $rules['denyPlugin'], $rules['denySurvey'])) as $claim) {
                $add('warning', sprintf($this->t('Condition on "%s": people may be able to change this claim themselves in their account. Make sure Keycloak does not let them (read-only directory, user profile, "Edit username" off), or use a claim they cannot change: ldap_dn, roles, groups.'), $claim));
            }
        }
        if ($filled && $this->surveyOption($survey, 'anonymized')) {
            $add('warning', $this->t('"Anonymized responses" is on, but the kc* questions store who answered.'));
        }
        if ($this->surveyOption($survey, 'publicstatistics')) {
            $add('warning', $this->t('Public statistics is on: the results can be seen by anybody, without signing in.'));
        }
        if ($this->hasTokenTable($sid)) {
            $add('note', $this->t('The survey has a participant table, so LimeSurvey also asks for an access code. With the sign-in the table is usually not needed.'));
        }
        if ($locked) {
            $add('note', sprintf($this->t('%s: when the account has no such value, the person types any value, and the response does not show that it is not from Keycloak.'), implode(', ', $locked)));
        }
        if ($this->surveyOption($survey, 'allowsave')) {
            $add('note', $this->t('"Participant may save and resume later" is on: a saved response is opened by its name and password, not by the account — another signed-in person who knows them sees the answers.'), 'allowsave');
        }
        return $problems;
    }

    /** A Y/N setting of the survey: its own value, or the one of its survey group when it inherits (I) */
    private function surveyOption(Survey $survey, $name)
    {
        $value = (string) $survey->getAttribute($name);
        if ($value !== 'Y' && $value !== 'N' && is_object($survey->oOptions)) {
            $value = (string) ($survey->oOptions->$name ?? '');
        }
        return $value === 'Y';
    }

    /** Problems of the plugin settings themselves (provider, admin panel) */
    private function pluginProblems()
    {
        $problems = array();
        $add = function ($level, $text) use (&$problems) {
            $problems[] = array('level' => $level, 'text' => $text);
        };
        if (!$this->isConfigured()) {
            $add('error', $this->t('The provider is not configured: protected surveys show an error.'));
        } elseif (!$this->secureUrl($this->conf('issuer'))) {
            $add('error', $this->t('The issuer address does not start with https://: the plugin does not use it. The tokens are trusted because they come over TLS.'));
        }
        list(, $allowErrors) = $this->parseRules($this->conf('allow'));
        list(, $denyErrors) = $this->parseRules($this->conf('deny'));
        foreach (array_merge($allowErrors, $denyErrors) as $line) {
            $add('error', sprintf($this->t('Condition not understood in the plugin settings, so nobody gets in to the protected surveys that use it: %s'), $line));
        }
        if ($this->adminEnabled()) {
            list($allow, $e1) = $this->parseRules($this->conf('adminAllow'));
            list($deny, $e2) = $this->parseRules($this->conf('adminDeny'));
            foreach (array_merge($e1, $e2) as $line) {
                $add('error', sprintf($this->t('Admin panel: condition not understood, so nobody gets in with Keycloak: %s'), $line));
            }
            if (!$allow && !$e1) {
                $add('note', $this->t('Admin panel: "Allow" is empty, so nobody gets in with Keycloak.'));
            }
            foreach ($this->editableClaims(array_merge($allow, $deny)) as $claim) {
                $add('warning', sprintf($this->t('Admin panel: condition on "%s": people may be able to change this claim themselves in their account and so let themselves in. Use a claim they cannot change: roles, groups, ldap_dn.'), $claim));
            }
            $names = array();
            foreach (User::model()->getSuperAdmins() as $user) {
                if ((int) $user->uid !== 1) {
                    $names[] = $user->users_name;
                }
            }
            if ($names) {
                sort($names);
                $add('warning', sprintf($this->t('Admin panel: users with all rights (superadmin) also sign in with Keycloak when "Allow" lets them in: %s. Only the first administrator is always kept for the form.'), implode(', ', $names)));
            }
        }
        $add('note', $this->t('When the plugin is switched off or does not load (for example after an update of LimeSurvey), the protected surveys open to everybody, and nothing says so. Check from outside that a protected survey sends the browser to Keycloak (README → Monitoring).'));
        return $problems;
    }

    /** Claims from the rules that people may be able to change in their account */
    private function editableClaims(array $rules)
    {
        $claims = array();
        foreach ($rules as $rule) {
            if (in_array(strtolower($rule['claim']), self::SELF_EDITABLE_CLAIMS, true)) {
                $claims[strtolower($rule['claim'])] = $rule['claim'];
            }
        }
        return array_values($claims);
    }

    /** Problems as a list, the worst first */
    private function renderProblems(array $problems)
    {
        usort($problems, function ($a, $b) {
            return self::LEVEL_ORDER[$a['level']] <=> self::LEVEL_ORDER[$b['level']];
        });
        $html = '';
        foreach ($problems as $problem) {
            $html .= '<div class="mb-1" data-ksa-level="' . $problem['level'] . '">'
                . '<strong style="' . self::LEVEL_STYLE[$problem['level']] . '">' . $this->levelLabel($problem['level']) . '</strong> '
                . CHtml::encode($problem['text']) . '</div>';
        }
        return $html;
    }

    private function levelLabel($level)
    {
        switch ($level) {
            case 'error':
                return $this->t('Fix:', 'html');
            case 'warning':
                return $this->t('Check:', 'html');
            default:
                return $this->t('Note:', 'html');
        }
    }

    /**
     * Plugin settings → "What to fix": the plugin and admin settings, every protected survey and every survey
     * with kc* questions (a copy of a protected survey is not protected).
     */
    private function renderChecks()
    {
        $sids = array();
        foreach (PluginSetting::model()->findAllByAttributes(array('plugin_id' => $this->id, 'model' => 'Survey', 'key' => 'mode')) as $setting) {
            if ($this->surveyMode((int) $setting->model_id) === self::MODE_ON) {
                $sids[(int) $setting->model_id] = true;
            }
        }
        $params = array();
        foreach (array_keys(self::KC_FIELDS) as $i => $code) {
            $params[':c' . $i] = strtolower($code);
        }
        $query = 'SELECT DISTINCT sid FROM {{questions}} WHERE parent_qid = 0 AND LOWER(title) IN (' . implode(', ', array_keys($params)) . ')';
        foreach (App()->db->createCommand($query)->queryColumn($params) as $sid) {
            $sids[(int) $sid] = true;
        }

        $counts = array('error' => 0, 'warning' => 0, 'note' => 0);
        $plugin = $this->pluginProblems();
        foreach ($plugin as $problem) {
            $counts[$problem['level']]++;
        }
        $surveys = array();
        $allowSave = array();
        foreach (array_keys($sids) as $sid) {
            $survey = Survey::model()->findByPk($sid);
            if (!$survey) {
                continue;
            }
            // The same note on many surveys (LimeSurvey switches "save and resume later" on by default): one line
            $problems = array();
            foreach ($this->surveyProblems($survey) as $problem) {
                if (($problem['key'] ?? '') === 'allowsave') {
                    $allowSave[] = (int) $sid;
                } else {
                    $problems[] = $problem;
                }
            }
            if (!$problems) {
                continue;
            }
            $worst = 2;
            foreach ($problems as $problem) {
                $counts[$problem['level']]++;
                $worst = min($worst, self::LEVEL_ORDER[$problem['level']]);
            }
            $surveys[] = array('survey' => $survey, 'problems' => $problems, 'worst' => $worst);
        }
        if ($allowSave) {
            sort($allowSave);
            $plugin[] = array('level' => 'note', 'text' => sprintf($this->t('"Participant may save and resume later" is on in the protected surveys %s: a saved response is opened by its name and password, not by the account — another signed-in person who knows them sees the answers.'), implode(', ', $allowSave)));
            $counts['note']++;
        }
        usort($surveys, function ($a, $b) {
            return array($a['worst'], (int) $a['survey']->sid) <=> array($b['worst'], (int) $b['survey']->sid);
        });

        $summary = sprintf(
            $this->t('Errors: %d, to check: %d, notes: %d. Protected surveys and surveys with kc* questions are checked.'),
            $counts['error'],
            $counts['warning'],
            $counts['note']
        );
        $html = '<div class="form-text mb-2">' . CHtml::encode($summary) . '</div>';
        $html .= '<h3 class="h6 mt-2">' . $this->t('Plugin and admin panel', 'html') . '</h3>' . $this->renderProblems($plugin);
        foreach ($surveys as $item) {
            $survey = $item['survey'];
            $url = App()->createUrl('surveyAdministration/rendersidemenulink', array('subaction' => 'plugins', 'surveyid' => (int) $survey->sid));
            $html .= '<h3 class="h6 mt-3" data-ksa-survey="' . (int) $survey->sid . '"><a href="' . CHtml::encode($url) . '">'
                . (int) $survey->sid . ' — ' . CHtml::encode((string) $survey->getLocalizedTitle()) . '</a>'
                . ($this->surveyMode((int) $survey->sid) === self::MODE_ON ? '' : ' <span class="text-muted">(' . $this->t('sign-in off', 'html') . ')</span>')
                . '</h3>' . $this->renderProblems($item['problems']);
        }
        if (!$surveys) {
            $html .= '<div class="form-text mt-2">' . $this->t('No problems in the surveys.', 'html') . '</div>';
        }
        return '<div id="ksa-checks">' . $html . '</div>';
    }

    /** How to write the conditions, with examples */
    private function renderRulesHelp()
    {
        $examples = array(
            array('allow', 'ldap_dn = *,OU=Staff,DC=example,DC=org', $this->t('accounts from this directory folder (staff), not contractors from other folders')),
            array('allow', 'realm_access.roles = survey-takers', $this->t('people with this realm role')),
            array('allow', 'resource_access.limesurvey.roles = pilots', $this->t('people with this role of the client "limesurvey"')),
            array('allow', 'groups = /Staff/*', $this->t('members of the group Staff and its subgroups')),
            array('allow', 'email = *@example.org', $this->t('e-mail in this domain — only if people cannot change their e-mail in Keycloak')),
            array('deny', 'ldap_dn = *,OU=Bots,*', $this->t('nobody from the folder Bots')),
            array('deny', 'preferred_username = ivanov', $this->t('not this login')),
        );
        $rows = '';
        foreach ($examples as $example) {
            $rows .= '<tr><td>' . ($example[0] === 'allow' ? $this->t('Allow', 'html') : $this->t('Deny', 'html')) . '</td><td><code>'
                . CHtml::encode($example[1]) . '</code></td><td>' . CHtml::encode($example[2]) . '</td></tr>';
        }
        return '<details class="mb-3"><summary>' . $this->t('How to write the conditions', 'html') . '</summary><div class="form-text">'
            . '<p class="mb-1">' . $this->t('One condition per line: claim of the token = value. A person gets in when one "Allow" line matches (or "Allow" is empty) and no "Deny" line does.', 'html') . '</p>'
            . '<ul class="mb-1">'
            . '<li>' . $this->t('<code>*</code> — any characters; case does not matter; a line starting with <code>#</code> is a comment.', 'unescaped') . '</li>'
            . '<li>' . $this->t('Dots go into nested claims (<code>realm_access.roles</code>); a list claim (roles, groups) matches when one of its elements does.', 'unescaped') . '</li>'
            . '<li>' . $this->t('A claim the token does not have matches nothing. A line that cannot be read lets nobody in.', 'html') . '</li>'
            . '<li>' . $this->t('Which claims there are: Keycloak → Clients → the client → Client scopes → Evaluate → a user → Generated ID token.', 'html') . '</li>'
            . '</ul><table class="table table-sm mb-0"><tbody>' . $rows . '</tbody></table></div></details>';
    }

    /** What each scope brings */
    private function renderScopesHelp()
    {
        $rows = array(
            array('openid', 'sub', $this->t('always; identifies the person')),
            array('profile', 'name, given_name, family_name, middle_name, preferred_username', 'kcName, kcGiven, kcFamily, kcMiddle, kcLogin'),
            array('email', 'email, email_verified', 'kcEmail'),
            array('phone', 'phone_number', $this->t('kcPhone; the user needs the attribute phoneNumber')),
            array('roles', 'realm_access.roles, resource_access.<client>.roles', $this->t('conditions on roles (they are in the access token, the plugin reads it too)')),
        );
        $html = '';
        foreach ($rows as $row) {
            $html .= '<tr><td><code>' . CHtml::encode($row[0]) . '</code></td><td><code>' . CHtml::encode($row[1]) . '</code></td><td>' . CHtml::encode($row[2]) . '</td></tr>';
        }
        return '<details class="mb-3"><summary>' . $this->t('Scopes: what to write', 'html') . '</summary><div class="form-text">'
            . '<table class="table table-sm mb-1"><thead><tr><th>' . $this->t('Scope', 'html') . '</th><th>' . $this->t('Claims in the token', 'html') . '</th><th>' . $this->t('Needed for', 'html') . '</th></tr></thead><tbody>' . $html . '</tbody></table>'
            . '<ul class="mb-0">'
            . '<li>' . $this->t('Usual value: openid profile email. Add phone for kcPhone, roles if the client does not have it as a default scope.', 'html') . '</li>'
            . '<li>' . $this->t('Default client scopes of the client come even when not listed here; optional ones come only when listed. A scope the client does not have at all makes Keycloak refuse the sign-in (invalid_scope).', 'html') . '</li>'
            . '<li>' . $this->t('Mappers added to the client itself (its dedicated scope), for example ldap_dn or groups, come always — no scope needed.', 'html') . '</li>'
            . '</ul></div></details>';
    }

    /** Step by step: the client in Keycloak */
    private function renderKeycloakHelp()
    {
        $steps = array(
            $this->t('Clients → Create client: type OpenID Connect, a Client ID (for example limesurvey).'),
            $this->t('Capability config: Client authentication on; of the flows only Standard flow.'),
            sprintf(
                $this->t('Login settings: Valid redirect URIs — %s (a * at the end covers the parameters; add every host name the surveys are opened with); Valid post logout redirect URIs — %s.'),
                preg_replace('/\?.*$/', '*', $this->redirectUri()),
                rtrim(App()->createAbsoluteUrl('/'), '/') . '/*'
            ),
            $this->t('Advanced → Proof Key for Code Exchange Code Challenge Method: S256.'),
            $this->t('Credentials → Client secret: copy it into this page.'),
            $this->t('Client scopes: default basic, profile, email (and roles for conditions on roles); phone as optional for kcPhone.'),
            $this->t('Conditions on the directory folder (Active Directory / LDAP): Client scopes → the …-dedicated scope → Add mapper → By configuration → User Attribute: User Attribute LDAP_ENTRY_DN, Token Claim Name ldap_dn, Claim JSON Type String, Add to ID token on.'),
            $this->t('Conditions on groups: the same place → Group Membership: Token Claim Name groups, Full group path on, Add to ID token on. Groups of the directory need a group mapper in User federation.'),
            $this->t('Check: Client scopes → Evaluate → choose a user → Generated ID token. These claims can be used in the conditions and the kc* questions.'),
        );
        $html = '';
        foreach ($steps as $step) {
            $html .= '<li>' . CHtml::encode($step) . '</li>';
        }
        return '<details class="mb-3"><summary>' . $this->t('How to set up the client in Keycloak', 'html') . '</summary><div class="form-text"><ol class="mb-0">' . $html . '</ol></div></details>';
    }

    private function fieldLabel($key)
    {
        $labels = array(
            'email' => $this->t('e-mail'),
            'name' => $this->t('full name'),
            'family' => $this->t('last name'),
            'given' => $this->t('first name'),
            'middle' => $this->t('middle name'),
            'username' => $this->t('login'),
            'phone' => $this->t('phone'),
        );
        return $labels[$key] ?? $key;
    }

    // ------------------------------------------------------------------ survey pages

    /** Every survey page (and file uploads inside a survey) */
    public function beforeSurveyPage()
    {
        $sid = (int) $this->getEvent()->get('surveyId');
        if ($this->surveyMode($sid) === self::MODE_OFF) {
            return;
        }
        $survey = Survey::model()->findByPk($sid);
        if (!$survey || $this->isAdminPreview($survey)) {
            return;
        }
        // Survey pages can show a themed message and redirect; the file uploader can only refuse
        $page = App()->getController() instanceof SurveyController && !App()->request->isAjaxRequest;

        if (isset($_SESSION[self::SESSION_KEY]['errors'][$sid])) {
            $message = $this->errorText($_SESSION[self::SESSION_KEY]['errors'][$sid]);
            unset($_SESSION[self::SESSION_KEY]['errors'][$sid]);
            $this->deny($sid, $page, $message, true);
        }

        $identity = $this->currentIdentity();
        if ($identity === null) {
            if (!$page) {
                throw new CHttpException(401, $this->t('Sign in to take this survey.'));
            }
            $this->startLogin($sid);
        }
        if ($page && $this->needsCheck($sid, $identity)) {
            // Is the person still signed in at the provider? prompt=none: no form when they are
            $this->startLogin($sid, true);
        }

        if (!$this->isAllowed($identity, $sid)) {
            $this->log(sprintf('Survey %d: access denied for "%s"', $sid, $identity['username']), CLogger::LEVEL_INFO);
            $this->deny($sid, $page, sprintf($this->t('You are signed in as %s. This account may not take this survey.'), $identity['username'] !== '' ? $identity['username'] : $identity['name']), false, true);
        }

        $this->overrideFields($sid, $identity);
    }

    // ------------------------------------------------------------------ fields from Keycloak

    /**
     * Questions that get a value from Keycloak: the kc* codes.
     * @return array<string, array{code: string, key: string, question: Question, fillable: bool}> code => what it gets;
     *   fillable: the question type can take the value (short free text)
     */
    private function keycloakQuestions($sid)
    {
        $found = array();
        $byCode = array_change_key_case(self::KC_FIELDS, CASE_LOWER);
        foreach (Question::model()->findAllByAttributes(array('sid' => (int) $sid, 'parent_qid' => 0)) as $question) {
            $lower = strtolower((string) $question->title);
            if (isset($byCode[$lower])) {
                $found[$lower] = array(
                    'code' => (string) $question->title,
                    'key' => $byCode[$lower],
                    'question' => $question,
                    'fillable' => in_array($question->type, self::FIELD_QUESTION_TYPES, true),
                );
            }
        }
        return $found;
    }

    /** @return array<string, string> response field (column) => key in the identity, for the questions that can be filled */
    private function keycloakFields($sid)
    {
        $sid = (int) $sid;
        if (!array_key_exists($sid, $this->keycloakFields)) {
            $this->keycloakFields[$sid] = array();
            if ($this->surveyMode($sid) !== self::MODE_OFF) {
                foreach ($this->keycloakQuestions($sid) as $item) {
                    if ($item['fillable']) {
                        // LimeSurvey 7 names the response column of a simple question Q<qid>
                        $this->keycloakFields[$sid]['Q' . $item['question']->qid] = $item['key'];
                    }
                }
            }
        }
        return $this->keycloakFields[$sid];
    }

    /** @return array<string, string> locked response field => value from Keycloak; fields the account has no value for are left out */
    private function trustedValues($sid, ?array $identity = null)
    {
        $identity = $identity ?? $this->currentIdentity();
        $values = array();
        foreach ($identity === null ? array() : $this->keycloakFields($sid) as $field => $key) {
            $value = trim((string) ($identity[$key] ?? ''));
            if ($value !== '' && !in_array($key, self::EDITABLE_KEYS, true)) {
                $values[$field] = $value;
            }
        }
        return $values;
    }

    /** Whatever the browser sends for these questions is replaced with the values from Keycloak */
    private function overrideFields($sid, array $identity)
    {
        foreach ($this->trustedValues($sid, $identity) as $field => $value) {
            if (isset($_POST[$field])) {
                $_POST[$field] = $value;
            }
            if (isset($_SESSION['responses_' . $sid]['fieldmap'][$field])) {
                $_SESSION['responses_' . $sid][$field] = $value;
            }
        }
    }

    /**
     * The question shows the value from Keycloak: locked, or (EDITABLE_KEYS, kcPhone) filled in once,
     * while the person has not typed anything.
     */
    public function beforeQuestionRender()
    {
        $event = $this->getEvent();
        $sid = (int) $event->get('surveyId');
        $field = 'Q' . $event->get('qid');
        $key = $this->keycloakFields($sid)[$field] ?? null;
        $identity = $key === null ? null : $this->currentIdentity();
        $value = trim((string) ($identity[$key] ?? ''));
        if ($value === '') {
            return;
        }
        $locked = !in_array($key, self::EDITABLE_KEYS, true);
        if (!$locked) {
            if (trim((string) ($_SESSION['responses_' . $sid][$field] ?? '')) !== '') {
                return;
            }
            $value = $this->fitValidation((int) $event->get('qid'), $value);
        }
        $_SESSION['responses_' . $sid][$field] = $value;
        $attributes = ' value="' . CHtml::encode($value) . '"' . ($locked ? ' readonly="readonly"' : '') . '>';
        $html = preg_replace_callback(
            '/<input\b[^>]*\bid="answer' . preg_quote($field, '/') . '"[^>]*>/',
            function ($m) use ($attributes) {
                // A callback, not a replacement string: $0 or \0 in a name must stay as it is
                return preg_replace_callback('/\s*\/?>$/', function () use ($attributes) {
                    return $attributes;
                }, preg_replace('/\s(value|readonly)="[^"]*"/', '', $m[0]));
            },
            (string) $event->get('answers'),
            1,
            $count
        );
        if ($count) {
            $note = $locked
                ? $this->t('Taken from your account, cannot be changed.', 'html')
                : $this->t('Taken from your account, correct it if needed.', 'html');
            $event->set('answers', $html . '<div class="form-text text-muted">' . $note . '</div>');
        }
    }

    /**
     * The question's own validation decides the format: +7 900 000-00-01 becomes 79000000001 when only digits pass.
     * The value is kept as it is when it already passes, when only digits do not pass either, or without validation.
     */
    private function fitValidation($qid, $value)
    {
        $question = Question::model()->findByPk($qid);
        $preg = $question === null ? '' : trim((string) $question->preg);
        if ($preg === '' || @preg_match($preg, $value) !== 0) {
            return $value;
        }
        $digits = preg_replace('/\D+/', '', $value);
        return ($digits !== '' && @preg_match($preg, $digits) === 1) ? $digits : $value;
    }

    /** The saved response gets the values from Keycloak, whatever the pages sent */
    public function afterSurveyComplete()
    {
        $event = $this->getEvent();
        $sid = (int) $event->get('surveyId');
        $responseId = $event->get('responseId');
        $values = $this->trustedValues($sid);
        if (!$responseId || !$values) {
            return;
        }
        $response = Response::model($sid)->findByPk($responseId);
        if ($response === null) {
            return;
        }
        $response->decrypt();
        $changed = array();
        foreach ($values as $field => $value) {
            if ((string) $response->$field !== $value) {
                $response->$field = $value;
                $changed[] = $field;
            }
        }
        if ($changed) {
            $this->log(sprintf('Survey %d, response %d: %s replaced with the values from Keycloak', $sid, $responseId, implode(', ', $changed)), CLogger::LEVEL_WARNING);
            if (!$response->encryptSave(false)) {
                $this->log(sprintf('Survey %d, response %d: values from Keycloak not saved: %s', $sid, $responseId, json_encode($response->getErrors())), CLogger::LEVEL_ERROR);
            }
        }
    }

    private function isAdminPreview(Survey $survey)
    {
        $request = App()->request;
        $preview = $request->getParam('popuppreview')
            || in_array($request->getParam('action'), array('previewgroup', 'previewquestion'), true)
            || !$survey->getIsActive();
        return $preview && Permission::model()->hasSurveyPermission((int) $survey->sid, 'surveycontent', 'read');
    }

    /** Ends the request with a message in the survey theme (or an HTTP error outside survey pages) */
    private function deny($sid, $page, $message, $retry, $otherAccount = false)
    {
        if (!$page) {
            throw new CHttpException(403, $message);
        }
        $link = null;
        if ($retry) {
            $link = array(
                'url' => CHtml::encode(App()->createUrl('survey/index', array('sid' => $sid, 'lang' => App()->language))),
                'type' => 'restart-survey',
                'description' => $this->t('Sign in again', 'html'),
            );
        } elseif ($otherAccount) {
            if (empty($_SESSION[self::SESSION_KEY]['logoutToken'])) {
                $_SESSION[self::SESSION_KEY]['logoutToken'] = $this->randomString(16);
            }
            $link = array(
                'url' => CHtml::encode(App()->createUrl('plugins/direct', array(
                    'plugin' => get_class($this), 'function' => 'logout', 'sid' => $sid,
                    't' => $_SESSION[self::SESSION_KEY]['logoutToken'],
                ))),
                'type' => 'restart-survey',
                'description' => $this->t('Sign in with another account', 'html'),
            );
        }
        App()->getController()->renderExitMessage($sid, 'plugin-' . get_class($this), array(CHtml::encode($message)), $link, array($this->t('Access denied', 'html')));
    }

    private function hasTokenTable($sid)
    {
        return (bool) tableExists('{{tokens_' . (int) $sid . '}}');
    }

    // ------------------------------------------------------------------ sign-in

    /**
     * The sign-in in the LimeSurvey session is checked with the provider again when the browser was
     * closed since (the session cookie of LimeSurvey outlives the browser, the provider's does not)
     * or a new response is started (the person may have signed out at the provider).
     */
    private function needsCheck($sid, array $identity)
    {
        if (time() - (int) ($identity['checked'] ?? 0) < self::CHECK_PAUSE) {
            return false;
        }
        $cookie = (string) ($_COOKIE[self::ALIVE_COOKIE] ?? '');
        if (empty($identity['alive']) || $cookie === '' || !hash_equals((string) $identity['alive'], hash('sha256', $cookie))) {
            return true;
        }
        return App()->request->getParam('newtest') === 'Y' || !isset($_SESSION['responses_' . $sid]);
    }

    /** Forgets the person and every survey started in this session (its answers are theirs) */
    private function forgetPerson()
    {
        unset($_SESSION[self::SESSION_KEY]['identity']);
        foreach (array_keys($_SESSION) as $key) {
            if (strpos((string) $key, 'responses_') === 0) {
                unset($_SESSION[$key]);
            }
        }
        $this->setAliveCookie('', time() - 3600);
    }

    private function setAliveCookie($value, $expires)
    {
        if (headers_sent()) {
            return;
        }
        $path = rtrim((string) App()->request->getBaseUrl(), '/') . '/';
        setcookie(self::ALIVE_COOKIE, $value, array(
            'expires' => $expires,
            'path' => $path,
            'secure' => App()->request->getIsSecureConnection(),
            'httponly' => true,
            'samesite' => 'Lax',
        ));
    }

    /** Redirects to the provider, remembering where to come back; $silent: prompt=none */
    private function startLogin($sid, $silent = false)
    {
        $request = App()->request;
        $return = $request->isPostRequest
            ? App()->createUrl('survey/index', array('sid' => $sid, 'lang' => App()->language))
            : $request->getRequestUri();
        try {
            $this->redirectToProvider(array('sid' => $sid, 'return' => $return, 'silent' => (bool) $silent), $silent);
        } catch (Exception $e) {
            $this->log('Sign-in not started: ' . $e->getMessage(), CLogger::LEVEL_ERROR);
            $this->deny($sid, true, $this->errorText('unavailable'), true);
        }
    }

    /** Remembers the sign-in in progress and sends the browser to the provider; throws when the provider is not usable */
    private function redirectToProvider(array $item, $silent = false)
    {
        $provider = $this->provider();
        $state = $this->randomString(32);
        $verifier = $this->randomString(64);
        $nonce = $this->randomString(32);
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
            'code_challenge' => $this->base64url(hash('sha256', $verifier, true)),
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
        if ($event->get('target') !== get_class($this)) {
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
        $state = (string) $request->getQuery('state', '');
        $pending = $_SESSION[self::SESSION_KEY]['pending'][$state] ?? null;
        unset($_SESSION[self::SESSION_KEY]['pending'][$state]);
        if ($state === '' || !$pending || time() - (int) $pending['time'] > self::STATE_TTL) {
            $this->plainPage(400, $this->t('The sign-in has expired or was started in another browser. Open the survey link again.'));
        }
        if (!empty($pending['admin'])) {
            $this->adminCallback($pending);
        }
        $sid = (int) $pending['sid'];
        $return = (string) $pending['return'];
        // Only a path on this site: browsers read /\host and //host as another host
        if ($return === '' || $return[0] !== '/' || substr($return, 0, 2) === '//' || strpos($return, '\\') !== false) {
            $return = App()->createUrl('survey/index', array('sid' => $sid));
        }
        $silent = !empty($pending['silent']);
        $previous = $_SESSION[self::SESSION_KEY]['identity'] ?? null;
        $error = (string) $request->getQuery('error', '');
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
        $alive = $this->randomString(32);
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
        $error = (string) $request->getQuery('error', '');
        if ($error !== '') {
            $this->log(sprintf('%s: provider returned %s: %s', $what, $error, (string) $request->getQuery('error_description', '')), CLogger::LEVEL_WARNING);
            return $error === 'access_denied' ? 'cancelled' : 'failed';
        }
        try {
            $claims = $this->exchangeCode((string) $request->getQuery('code', ''), $pending);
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
        $id = $this->jwtPayload((string) $json['id_token']);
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
        return array('id' => $id, 'access' => $access ?: array(), 'idToken' => (string) $json['id_token']);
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

    /** The signed-in person, or null when there is none or the sign-in is too old */
    private function currentIdentity()
    {
        $identity = $_SESSION[self::SESSION_KEY]['identity'] ?? null;
        if (!is_array($identity) || empty($identity['id']) || !isset($identity['claims'])) {
            return null;
        }
        $maxAge = max(1, (int) $this->conf('maxAuthAge')) * 3600;
        if (time() - (int) $identity['time'] > $maxAge) {
            unset($_SESSION[self::SESSION_KEY]['identity']);
            return null;
        }
        return $identity;
    }

    /**
     * Conditions, one per line: "claim = pattern" (* — any characters).
     * @return array [list of ['claim', 'pattern'], list of lines not understood]
     */
    private function parseRules($text)
    {
        $rules = array();
        $errors = array();
        foreach (explode("\n", str_replace("\r", '', (string) $text)) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if (!preg_match('/^([A-Za-z0-9_:\-]+(?:\.[A-Za-z0-9_:\-]+)*)\s*=\s*(\S.*)$/', $line, $m)) {
                $errors[] = $line;
                continue;
            }
            $rules[] = array('claim' => $m[1], 'pattern' => trim($m[2]));
        }
        return array($rules, $errors);
    }

    /** Conditions of a survey: its allow list or the plugin's, the plugin's deny list and its own */
    private function surveyRules($sid)
    {
        $ownAllowText = trim((string) $this->get('allow', 'Survey', $sid, ''));
        list($allowSurvey, $e1) = $this->parseRules($ownAllowText);
        list($allowPlugin, $e2) = $this->parseRules($this->conf('allow'));
        list($denySurvey, $e3) = $this->parseRules((string) $this->get('deny', 'Survey', $sid, ''));
        list($denyPlugin, $e4) = $this->parseRules($this->conf('deny'));
        $ownAllow = $ownAllowText !== '';
        return array(
            'allow' => $ownAllow ? $allowSurvey : $allowPlugin,
            'allowFromPlugin' => !$ownAllow,
            'denyPlugin' => $denyPlugin,
            'denySurvey' => $denySurvey,
            'errors' => array_merge($e1, $ownAllow ? array() : $e2, $e3, $e4),
        );
    }

    private function matches(array $identity, array $rule)
    {
        $found = $this->claim($identity['claims'], $rule['claim']);
        $regex = '/^' . str_replace('\*', '.*', preg_quote($rule['pattern'], '/')) . '$/iu';
        foreach (is_array($found) ? $found : array($found) as $value) {
            if (is_scalar($value) && preg_match($regex, (string) $value)) {
                return true;
            }
        }
        return false;
    }

    private function isAllowed(array $identity, $sid)
    {
        $rules = $this->surveyRules($sid);
        if ($rules['errors']) {
            $this->log(sprintf('Survey %d: conditions not understood, nobody gets in: %s', $sid, implode(' / ', $rules['errors'])), CLogger::LEVEL_WARNING);
            return false;
        }
        return $this->passes($identity, $rules['allow'], array_merge($rules['denyPlugin'], $rules['denySurvey']), true);
    }

    /** One allow line matches (or there are none and $emptyAllows) and no deny line does */
    private function passes(array $identity, array $allow, array $deny, $emptyAllows)
    {
        $allowed = $emptyAllows && !$allow;
        foreach ($allow as $rule) {
            if ($this->matches($identity, $rule)) {
                $allowed = true;
                break;
            }
        }
        if (!$allowed) {
            return false;
        }
        foreach ($deny as $rule) {
            if ($this->matches($identity, $rule)) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ admin panel

    private function adminMode()
    {
        $mode = (int) $this->conf('adminLogin');
        return in_array($mode, array(self::ADMIN_BUTTON, self::ADMIN_ONLY), true) ? $mode : self::ADMIN_OFF;
    }

    private function adminEnabled()
    {
        return $this->adminMode() !== self::ADMIN_OFF;
    }

    /**
     * "Keycloak only": the login page goes straight to the provider, unless the usual form is asked for
     * (?direct=1, remembered for a while: a wrong password or a language switch comes back without it)
     * or the page shows an error of a sign-in that has just failed (no loop with the provider).
     */
    private function wantsProvider()
    {
        if ($this->adminMode() !== self::ADMIN_ONLY || App()->request->getIsPostRequest() || App()->request->getIsAjaxRequest()) {
            return false;
        }
        $session =& $_SESSION[self::SESSION_KEY];
        if ((string) App()->request->getQuery('direct', '') === '1') {
            $session['direct'] = time();
            return false;
        }
        if (time() - (int) ($session['direct'] ?? 0) < self::DIRECT_TTL) {
            return false;
        }
        if (!empty($session['adminFailed'])) {
            unset($session['adminFailed']);
            return false;
        }
        // A failed password, a refusal, or "Logout successful": this page is shown once, with the button
        if (App()->user->hasFlash('error') || App()->user->hasFlash('loginmessage')) {
            return false;
        }
        foreach ((array) App()->session['aFlashMessage'] as $flash) {
            if (($flash['type'] ?? '') === 'error') {
                return false;
            }
        }
        return true;
    }

    /** The button above the usual login form; with "Keycloak only" — straight to the provider */
    public function newLoginForm()
    {
        if (!$this->adminEnabled()) {
            return;
        }
        if ($this->wantsProvider()) {
            $this->startAdminLogin();
        }
        $url = App()->createUrl('plugins/direct', array('plugin' => get_class($this), 'function' => 'admin'));
        $html = '<div class="mb-3" id="keycloak-admin-login"><a class="btn btn-outline-primary w-100" href="' . CHtml::encode($url) . '">'
            . $this->t('Sign in with Keycloak', 'html') . '</a><div class="text-center text-muted small mt-2">'
            . $this->t('or with the form below', 'html') . '</div></div>';
        App()->getClientScript()->registerScript(
            'KeycloakSurveyAndAdminAccessAdminLogin',
            'var p=document.querySelector("#loginform .login-content-form .col-12")||document.getElementById("loginform");'
            . 'if(p&&!document.getElementById("keycloak-admin-login")){p.insertAdjacentHTML("afterbegin",' . json_encode($html) . ');}',
            CClientScript::POS_END
        );
    }

    private function startAdminLogin()
    {
        $login = App()->createUrl('admin/authentication/sa/login');
        if (!$this->adminEnabled()) {
            App()->getController()->redirect($login);
        }
        try {
            $this->redirectToProvider(array('admin' => true, 'sid' => 0, 'return' => $login));
        } catch (Exception $e) {
            $this->log('Admin sign-in not started: ' . $e->getMessage(), CLogger::LEVEL_ERROR);
            $this->adminFail($this->errorText('unavailable'));
        }
    }

    /** Back from the provider: checks the conditions and hands over to the login of LimeSurvey */
    private function adminCallback(array $pending)
    {
        if (!$this->adminEnabled()) {
            $this->adminFail($this->t('Sign-in to the admin panel with Keycloak is switched off.'));
        }
        $result = $this->signIn($pending, 'Admin sign-in');
        if (!is_array($result)) {
            $this->adminFail($this->errorText($result));
        }
        $identity = $result['identity'];
        if (!$this->adminAllowed($identity)) {
            $this->log(sprintf('Admin sign-in: access denied for "%s"', $identity['username']), CLogger::LEVEL_INFO);
            $this->adminFail(sprintf($this->t('%s, you have no access to the admin panel. Ask the administrator of LimeSurvey.'), $identity['name'] !== '' ? $identity['name'] : $identity['username']));
        }
        $_SESSION[self::SESSION_KEY]['admin'] = array('identity' => $identity, 'idToken' => $result['idToken'], 'time' => time());
        App()->getController()->redirect(App()->createUrl('admin/authentication/sa/login'));
    }

    private function adminAllowed(array $identity)
    {
        list($allow, $e1) = $this->parseRules($this->conf('adminAllow'));
        list($deny, $e2) = $this->parseRules($this->conf('adminDeny'));
        if ($e1 || $e2) {
            $this->log('Admin panel: conditions not understood, nobody gets in: ' . implode(' / ', array_merge($e1, $e2)), CLogger::LEVEL_WARNING);
            return false;
        }
        return $this->passes($identity, $allow, $deny, false);
    }

    private function adminFail($message)
    {
        unset($_SESSION[self::SESSION_KEY]['admin']);
        $_SESSION[self::SESSION_KEY]['adminFailed'] = 1;
        // LimeSurvey prints flash messages as HTML; the message may carry the name from the token
        App()->setFlashMessage(CHtml::encode($message), 'error');
        App()->getController()->redirect(App()->createUrl('admin/authentication/sa/login'));
    }

    /** Login page right after the provider: this plugin does the login, without the form */
    public function beforeLogin()
    {
        $pending = $_SESSION[self::SESSION_KEY]['admin'] ?? null;
        if (!is_array($pending) || App()->request->getIsPostRequest() || !$this->adminEnabled()) {
            return;
        }
        if (time() - (int) $pending['time'] > self::ADMIN_TTL) {
            unset($_SESSION[self::SESSION_KEY]['admin']);
            return;
        }
        $this->setUsername((string) $pending['identity']['username']);
        $this->setAuthPlugin();
    }

    /** The LimeSurvey user for the person who came back from the provider */
    public function newUserSession()
    {
        $identity = $this->getEvent()->get('identity');
        if ($identity->plugin !== get_class($this)) {
            return;
        }
        $pending = $_SESSION[self::SESSION_KEY]['admin'] ?? null;
        unset($_SESSION[self::SESSION_KEY]['admin']);
        if (!is_array($pending) || time() - (int) $pending['time'] > self::ADMIN_TTL || !$this->adminEnabled()) {
            $this->refuse(self::ERROR_UNKNOWN_IDENTITY, $this->t('The sign-in has expired. Please try again.'));
            return;
        }
        $person = $pending['identity'];
        if (!$this->adminAllowed($person)) {
            $this->refuse(self::ERROR_AUTH_METHOD_INVALID, $this->t('You have no access to the admin panel.'));
            return;
        }
        $message = '';
        $user = $this->adminUser($person, $message);
        if (!$user) {
            $this->log(sprintf('Admin sign-in of "%s": %s', $person['username'], $message), CLogger::LEVEL_WARNING);
            $this->refuse(self::ERROR_USERNAME_INVALID, $message);
            return;
        }
        $this->log(sprintf('Admin sign-in of "%s" as user %d "%s"', $person['username'], $user->uid, $user->users_name), CLogger::LEVEL_INFO);
        $_SESSION[self::SESSION_KEY]['adminIdToken'] = $pending['idToken'];
        $this->setUsername($user->users_name);
        $this->setAuthSuccess($user);
    }

    /** The login of LimeSurvey fails; the login page then shows the form once (no loop with "Keycloak only") */
    private function refuse($code, $message)
    {
        $_SESSION[self::SESSION_KEY]['adminFailed'] = 1;
        $this->setAuthFailure($code, $message);
    }

    /**
     * Existing user by login (case ignored), then by verified e-mail that only one user has; or a new one.
     * The first administrator (uid 1) is never signed in this way.
     */
    private function adminUser(array $person, &$message)
    {
        $login = (string) $person['username'];
        $email = (string) $person['email'];
        $user = null;
        // The database compares by its collation, where álice or ａｌｉｃｅ equal alice: the candidates it finds
        // are compared once more here, exactly (case ignored)
        if ($login !== '') {
            $user = $this->sameText(User::model()->findAll('LOWER(users_name) = :name', array(':name' => mb_strtolower($login))), 'users_name', $login);
            $user = count($user) === 1 ? $user[0] : null;
        }
        // Only a real "true": some providers send "false" as a string
        $flag = $person['claims']['id']['email_verified'] ?? false;
        $verified = $flag === true || (is_string($flag) && strtolower($flag) === 'true');
        if (!$user && $email !== '' && $verified) {
            $found = $this->sameText(User::model()->findAll('LOWER(email) = :email', array(':email' => mb_strtolower($email))), 'email', $email);
            if (count($found) === 1) {
                $user = $found[0];
            }
        }
        if ($user) {
            if ((int) $user->uid === 1) {
                $message = $this->t('The first administrator signs in with the form only.');
                return null;
            }
            return $user;
        }
        if ((int) $this->conf('adminCreateUsers') !== 1) {
            $message = $this->t('You have no user in LimeSurvey. Ask the administrator of LimeSurvey.');
            return null;
        }
        if ($login === '' || $email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $message = $this->t('The provider did not send the login or the e-mail, a user cannot be created.');
            return null;
        }
        $name = $person['name'] !== '' ? $person['name'] : $login;
        $uid = User::insertUser($login, createPassword(), $name, 1, $email);
        if (!is_numeric($uid)) {
            $this->log('User not created: ' . json_encode($uid instanceof User ? $uid->getErrors() : $uid), CLogger::LEVEL_ERROR);
            $message = $this->t('The user could not be created.');
            return null;
        }
        if ((int) $this->conf('adminCreateSurveys') === 1) {
            Permission::model()->setGlobalPermission((int) $uid, 'surveys', array('create_p'));
        }
        $this->log(sprintf('User %d "%s" created at the first sign-in', $uid, $login), CLogger::LEVEL_INFO);
        return User::model()->findByPk($uid);
    }

    /** @return User[] the users whose attribute equals the text exactly, case ignored */
    private function sameText(array $users, $attribute, $text)
    {
        $text = mb_strtolower($text, 'UTF-8');
        return array_values(array_filter($users, function ($user) use ($attribute, $text) {
            return mb_strtolower((string) $user->$attribute, 'UTF-8') === $text;
        }));
    }

    /** Signing out of LimeSurvey after a sign-in with the provider ends the provider session too */
    public function beforeLogout()
    {
        $this->logoutIdToken = null;
        if (App()->user->getState('plugin') === get_class($this)) {
            $this->logoutIdToken = (string) ($_SESSION[self::SESSION_KEY]['adminIdToken'] ?? '');
        }
    }

    public function afterLogout()
    {
        if ($this->logoutIdToken === null) {
            return;
        }
        $params = array('post_logout_redirect_uri' => App()->createAbsoluteUrl('admin/authentication/sa/login'));
        if ($this->logoutIdToken !== '') {
            $params['id_token_hint'] = $this->logoutIdToken;
        }
        $this->logoutIdToken = null;
        $this->endProviderSession($params);
    }

    private function renderAdminHelp()
    {
        $login = App()->createAbsoluteUrl('admin/authentication/sa/login');
        $items = array(
            $this->t('The user in LimeSurvey: the one with the same login (preferred_username, case ignored), otherwise the only one with the same e-mail (when the provider says it is verified), otherwise a new one if "Create the user" is on.', 'html'),
            $this->t('The first administrator (user id 1) signs in with the form only — keep it for the case the provider is down.', 'html'),
            $this->t('"Keycloak only" is not a lock: the usual form stays at the address with ?direct=1, and the passwords of LimeSurvey users keep working there. After a failed sign-in and after signing out the login page is shown once, with the button.', 'html'),
            $this->t('Groups of the directory as roles: in the realm, User federation → the LDAP provider → Mappers → add a mapper of type role-ldap-mapper, "LDAP Roles DN" = the folder with the groups, "Use Realm Roles Mapping" off, "Client ID" = this client. The members of a group then get the client role with the name of the group:', 'html')
                . ' <code>resource_access.&lt;client&gt;.roles = &lt;group&gt;</code>',
            $this->t('Signing out of LimeSurvey also ends the session in Keycloak and comes back to the login page; that address must be allowed in "Valid post logout redirect URIs" of the client:', 'html')
                . ' <code>' . CHtml::encode($login) . '</code>',
        );
        return '<div class="form-text mb-3"><ul class="mb-0"><li>' . implode('</li><li>', $items) . '</li></ul></div>';
    }

    // ------------------------------------------------------------------ provider

    /** Provider metadata from <issuer>/.well-known/openid-configuration, cached */
    private function discovery($fresh = false)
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
            list($status, $body) = $this->http($url);
        } catch (Exception $e) {
            $status = 0;
        }
        if (in_array($status, array(0, 502, 503, 504), true)) {
            usleep(300000);
            list($status, $body) = $this->http($url);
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
    private function http($url, ?array $post = null, array $headers = array())
    {
        if (!$this->secureUrl($url)) {
            throw new Exception('only https:// addresses are allowed: ' . $url);
        }
        $ch = curl_init($url);
        $options = array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 15,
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
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return array($status, (string) $body);
    }

    private function isConfigured()
    {
        return $this->conf('issuer') !== '' && $this->conf('clientId') !== '' && $this->conf('clientSecret') !== '';
    }

    /** Provider metadata, when the plugin is configured to use it; throws otherwise */
    private function provider()
    {
        foreach (array('issuer', 'clientId', 'clientSecret') as $key) {
            if ($this->conf($key) === '') {
                throw new Exception($key . ' is not set');
            }
        }
        if (!$this->secureUrl($this->conf('issuer'))) {
            throw new Exception('the issuer address must start with https://');
        }
        return $this->discovery();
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
        $config = App()->getConfig(get_class($this));
        return stripos($url, 'http://') === 0 && is_array($config) && ($config['allowHttp'] ?? false) === true;
    }

    /** Where the provider sends the browser back: the host of the current request, so the session cookie comes along */
    private function redirectUri()
    {
        return App()->createAbsoluteUrl('plugins/direct', array('plugin' => get_class($this), 'function' => 'callback'));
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

    // ------------------------------------------------------------------ helpers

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

    private function fixedConfig()
    {
        $config = App()->getConfig(get_class($this));
        return is_array($config) ? array_intersect_key($config, array_flip(self::CONFIG_KEYS)) : array();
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

    /** A text box for conditions */
    private function rulesBox($rows, $placeholder)
    {
        return array('rows' => $rows, 'style' => 'font-family:monospace', 'placeholder' => $placeholder);
    }

    /** Claim by dotted path, from the ID token, then from the access token */
    private function claim(array $claims, $path)
    {
        foreach (array('id', 'access') as $source) {
            $value = $claims[$source] ?? array();
            foreach (explode('.', $path) as $part) {
                if (!is_array($value) || !array_key_exists($part, $value)) {
                    $value = null;
                    break;
                }
                $value = $value[$part];
            }
            if ($value !== null) {
                return $value;
            }
        }
        return null;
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

    private function randomString($bytes)
    {
        return $this->base64url(random_bytes($bytes));
    }

    private function base64url($data)
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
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
        echo '<!DOCTYPE html><html lang="' . CHtml::encode(App()->language) . '"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $this->t('Sign-in', 'html') . '</title></head>'
            . '<body style="font-family:sans-serif;max-width:40em;margin:3em auto;padding:0 1em"><p>' . CHtml::encode($message) . '</p></body></html>';
        App()->end();
    }

    /** Translation; plain text unless an escape mode is given */
    private function t($text, $escape = 'unescaped')
    {
        return $this->gT($text, $escape);
    }
}
