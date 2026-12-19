<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use Survey;

/**
 * Survey settings → "Plugins".
 */
trait SurveySettings
{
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
            'name' => self::$name,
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
        $new = array();
        if (isset($settings['mode'])) {
            $new['mode'] = (int) $settings['mode'] ? self::MODE_ON : self::MODE_OFF;
        }
        foreach (array('allow', 'deny') as $key) {
            if (isset($settings[$key])) {
                $new[$key] = trim(str_replace("\r", '', (string) $settings[$key]));
            }
        }
        $old = array('mode' => $this->surveyMode($sid));
        foreach (array('allow', 'deny') as $key) {
            $old[$key] = $this->get($key, 'Survey', $sid, '');
        }
        foreach ($new as $key => $value) {
            $this->set($key, $value, 'Survey', $sid);
        }
        unset($this->modeCache[$sid], $this->keycloakFields[$sid]);
        $this->auditChanges($sid, $old, $new);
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
}
