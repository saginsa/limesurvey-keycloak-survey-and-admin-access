<?php

namespace KeycloakSurveyAndAdminAccess;

use CHtml;
use CLogger;
use Question;
use Response;

/**
 * Questions filled from the account (codes kcEmail, kcName, ...).
 */
trait KeycloakFields
{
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
                return (string) preg_replace_callback('/\s*\/?>$/', function () use ($attributes) {
                    return $attributes;
                }, (string) preg_replace('/\s(value|readonly)="[^"]*"/', '', $m[0]));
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
}
