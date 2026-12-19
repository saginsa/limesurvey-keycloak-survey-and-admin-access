<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use CLogger;
use Exception;

/**
 * The plugin settings page: labels, help, saving.
 */
trait SettingsPage
{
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
        $settings['noRedirect']['label'] = $this->t('Requests not to send to Keycloak');
        $settings['noRedirect']['help'] = $this->t('One rule per line, "Header: text" — the header of the request contains the text. For bots that preview links and for Word and Excel, which open a link themselves before the browser does. Instead of the sign-in page they get a page without anything from the survey; nobody gets in this way.');
        $settings['noRedirect']['htmlOptions'] = $this->rulesBox(3, 'User-Agent: ms-office');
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
            $settings['clientSecret']['help'] .= ' ' . (isset($fixed['clientSecretFile'])
                ? sprintf($this->t('Read from the file %s (config.php).'), $fixed['clientSecretFile'])
                : $this->t('Set in config.php.'));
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
        // LimeSurvey passes null for what the form did not send: not a reason to clear a setting
        $settings = array_filter(array_diff_key($settings, $this->fixedConfig()), function ($value) {
            return $value !== null;
        });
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
        $settings = $this->refuseIssuer($this->refuseHeaderRules($settings));
        $fixed = $this->fixedConfig();
        if (isset($fixed['clientSecret']) && (string) $this->get('clientSecret', null, null, '') !== '') {
            // The secret lives in config.php or in its file now: no copy in the database
            $settings['clientSecret'] = '';
        }
        $old = array();
        foreach (array_keys($settings) as $key) {
            $old[$key] = $this->get($key, null, null, $this->settings[$key]['default'] ?? '');
        }
        parent::saveSettings($settings);
        $this->confCache = array();
        $this->auditChanges(0, $old, $settings);
    }

    /**
     * Another provider gets the client secret at the next sign-in. So whoever may open this page but does not know the
     * secret must not be able to send it to an address of their own.
     */
    private function refuseIssuer(array $settings)
    {
        if (!isset($settings['issuer']) || $settings['issuer'] === $this->conf('issuer') || $this->conf('clientSecret') === '' || isset($settings['clientSecret'])) {
            return $settings;
        }
        unset($settings['issuer']);
        $message = isset($this->fixedConfig()['clientSecret'])
            ? $this->t('The issuer address was not changed: the client secret is set in config.php, so the address has to be set there too.')
            : $this->t('The issuer address was not changed: enter the client secret again together with the new address.');
        App()->setFlashMessage(CHtml::encode($message), 'error');
        $this->log(sprintf('Change of the issuer without the client secret refused, user %d', (int) App()->user->getId()), CLogger::LEVEL_WARNING);
        return $settings;
    }

    private function refuseHeaderRules(array $settings)
    {
        if (!isset($settings['noRedirect'])) {
            return $settings;
        }
        list(, $errors) = HeaderRules::parse($settings['noRedirect']);
        if ($errors) {
            unset($settings['noRedirect']);
            App()->setFlashMessage(CHtml::encode(sprintf($this->t('"Requests not to send to Keycloak" was not changed, these lines cannot be read or match ordinary browsers: %s'), implode(' / ', $errors))), 'error');
        }
        return $settings;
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

    /** A text box for conditions */
    private function rulesBox($rows, $placeholder)
    {
        return array('rows' => $rows, 'style' => 'font-family:monospace', 'placeholder' => $placeholder);
    }
}
