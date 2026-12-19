<?php

namespace KeycloakSurveyAndAdminAccess;

use CClientScript;
use CHtml;
use CLogger;
use Exception;
use Permission;
use User;

/**
 * Sign-in to the admin panel.
 */
trait AdminPanel
{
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
        if ($this->isNotForProvider()) {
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
        $url = App()->createUrl('plugins/direct', array('plugin' => self::$name, 'function' => 'admin'));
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

    /** $again: the second attempt after a callback that nobody waits for */
    private function startAdminLogin($again = false)
    {
        $login = App()->createUrl('admin/authentication/sa/login');
        if (!$this->adminEnabled()) {
            App()->getController()->redirect($login);
        }
        try {
            $this->redirectToProvider(array('admin' => true, 'sid' => 0, 'return' => $login, 'again' => $again));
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
        list($allow, $e1) = Conditions::parse($this->conf('adminAllow'));
        list($deny, $e2) = Conditions::parse($this->conf('adminDeny'));
        if ($e1 || $e2) {
            $this->log('Admin panel: conditions not understood, nobody gets in: ' . implode(' / ', array_merge($e1, $e2)), CLogger::LEVEL_WARNING);
            return false;
        }
        return Conditions::pass($identity['claims'], $allow, $deny, false);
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
        if ($identity->plugin !== self::$name) {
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
            $this->log('User not created: ' . json_encode($uid->getErrors()), CLogger::LEVEL_ERROR);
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
        if (App()->user->getState('plugin') === self::$name) {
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
}
