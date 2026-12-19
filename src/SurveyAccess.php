<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use CHttpException;
use CLogger;
use Exception;
use Permission;
use Survey;
use SurveyController;

/**
 * Survey pages: who may open them.
 */
trait SurveyAccess
{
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
        $page = App()->getController() instanceof SurveyController && !App()->request->getIsAjaxRequest();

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
                $_SESSION[self::SESSION_KEY]['logoutToken'] = Text::random(16);
            }
            $link = array(
                'url' => CHtml::encode(App()->createUrl('plugins/direct', array(
                    'plugin' => self::$name, 'function' => 'logout', 'sid' => $sid,
                    't' => $_SESSION[self::SESSION_KEY]['logoutToken'],
                ))),
                'type' => 'restart-survey',
                'description' => $this->t('Sign in with another account', 'html'),
            );
        }
        App()->getController()->renderExitMessage($sid, 'plugin-' . self::$name, array(CHtml::encode($message)), $link, array($this->t('Access denied', 'html')));
    }

    private function hasTokenTable($sid)
    {
        return (bool) tableExists('{{tokens_' . (int) $sid . '}}');
    }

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
        if ($this->isNotForProvider()) {
            // Nothing from the survey: the header is only the word of the client
            $this->plainPage(200, $this->t('Sign in to take this survey.'));
        }
        $request = App()->request;
        $return = $request->getIsPostRequest()
            ? App()->createUrl('survey/index', array('sid' => $sid, 'lang' => App()->language))
            : $request->getRequestUri();
        try {
            $this->redirectToProvider(array('sid' => $sid, 'return' => $return, 'silent' => (bool) $silent), $silent);
        } catch (Exception $e) {
            $this->log('Sign-in not started: ' . $e->getMessage(), CLogger::LEVEL_ERROR);
            $this->deny($sid, true, $this->errorText('unavailable'), true);
        }
    }

    /** A link preview bot, Word or Excel checking a link: the sign-in page is of no use to them */
    private function isNotForProvider()
    {
        list($rules) = HeaderRules::parse($this->conf('noRedirect'));
        return HeaderRules::match($rules, $_SERVER) !== null;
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

    /** Conditions of a survey: its allow list or the plugin's, the plugin's deny list and its own */
    private function surveyRules($sid)
    {
        $ownAllowText = trim((string) $this->get('allow', 'Survey', $sid, ''));
        list($allowSurvey, $e1) = Conditions::parse($ownAllowText);
        list($allowPlugin, $e2) = Conditions::parse($this->conf('allow'));
        list($denySurvey, $e3) = Conditions::parse((string) $this->get('deny', 'Survey', $sid, ''));
        list($denyPlugin, $e4) = Conditions::parse($this->conf('deny'));
        $ownAllow = $ownAllowText !== '';
        return array(
            'allow' => $ownAllow ? $allowSurvey : $allowPlugin,
            'allowFromPlugin' => !$ownAllow,
            'denyPlugin' => $denyPlugin,
            'denySurvey' => $denySurvey,
            'errors' => array_merge($e1, $ownAllow ? array() : $e2, $e3, $e4),
        );
    }

    private function isAllowed(array $identity, $sid)
    {
        $rules = $this->surveyRules($sid);
        if ($rules['errors']) {
            $this->log(sprintf('Survey %d: conditions not understood, nobody gets in: %s', $sid, implode(' / ', $rules['errors'])), CLogger::LEVEL_WARNING);
            return false;
        }
        return Conditions::pass($identity['claims'], $rules['allow'], array_merge($rules['denyPlugin'], $rules['denySurvey']), true);
    }
}
