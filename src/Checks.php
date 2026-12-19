<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use PluginSetting;
use Survey;
use User;

/**
 * "What to fix": problems of the plugin settings and of the surveys.
 */
trait Checks
{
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
        $fixed = $this->fixedConfig();
        if (isset($fixed['clientSecretFile'])) {
            if ($this->secretFileProblem !== '') {
                $add('error', sprintf($this->t('No client secret in the file %s (it is missing, empty, too large or cannot be read by the web server): nobody can sign in.'), $fixed['clientSecretFile']));
            } elseif (SecretFile::isPublic($fixed['clientSecretFile'])) {
                $add('warning', sprintf($this->t('Every user of the server can read the file with the client secret %s. Leave it readable for the web server only.'), $fixed['clientSecretFile']));
            }
        }
        list(, $headerErrors) = HeaderRules::parse($this->conf('noRedirect'));
        foreach ($headerErrors as $line) {
            $add('warning', sprintf($this->t('"Requests not to send to Keycloak": this line is not used, it cannot be read or matches ordinary browsers: %s'), $line));
        }
        if (!$this->isConfigured()) {
            $add('error', $this->t('The provider is not configured: protected surveys show an error.'));
        } elseif (!$this->secureUrl($this->conf('issuer'))) {
            $add('error', $this->t('The issuer address does not start with https://: the plugin does not use it. The tokens are trusted because they come over TLS.'));
        }
        list(, $allowErrors) = Conditions::parse($this->conf('allow'));
        list(, $denyErrors) = Conditions::parse($this->conf('deny'));
        foreach (array_merge($allowErrors, $denyErrors) as $line) {
            $add('error', sprintf($this->t('Condition not understood in the plugin settings, so nobody gets in to the protected surveys that use it: %s'), $line));
        }
        if ($this->adminEnabled()) {
            list($allow, $e1) = Conditions::parse($this->conf('adminAllow'));
            list($deny, $e2) = Conditions::parse($this->conf('adminDeny'));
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
                if ($problem['key'] === 'allowsave') {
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
}
