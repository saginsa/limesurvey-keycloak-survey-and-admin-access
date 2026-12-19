<?php

namespace KeycloakSurveyAndAdminAccess;

use CLogger;
use Exception;

/**
 * Who changed which setting: a line in the log of the plugin and, when the AuditLog plugin of LimeSurvey is active,
 * a record in its table.
 */
trait Audit
{
    /**
     * @param int $sid survey, 0 — the plugin settings
     * @param array<string, mixed> $old values before; @param array<string, mixed> $new values that are being saved
     */
    private function auditChanges($sid, array $old, array $new)
    {
        $was = array();
        $now = array();
        foreach ($new as $key => $value) {
            $before = trim((string) ($old[$key] ?? ''));
            $after = trim((string) $value);
            if ($before === $after) {
                continue;
            }
            // Never the secret itself, only that it changed
            $secret = in_array($key, $this->encryptedSettings, true);
            $was[$key] = $secret && $before !== '' ? '***' : $before;
            $now[$key] = $secret && $after !== '' ? '***' : $after;
        }
        if (!$now) {
            return;
        }
        $uid = (int) App()->user->getId();
        $parts = array();
        foreach ($now as $key => $value) {
            $parts[] = in_array($key, $this->encryptedSettings, true)
                ? $key . ($value === '' ? ' removed' : ' changed')
                : sprintf('%s: "%s" -> "%s"', $key, Text::oneLine($was[$key], 300), Text::oneLine($value, 300));
        }
        $this->log(sprintf(
            '%s changed by user %d "%s": %s',
            $sid ? 'Settings of survey ' . $sid : 'Plugin settings',
            $uid,
            (string) App()->user->getName(),
            implode('; ', $parts)
        ), CLogger::LEVEL_WARNING);
        $this->writeAuditLog($sid, $uid, $was, $now);
    }

    private function writeAuditLog($sid, $uid, array $was, array $now)
    {
        try {
            $active = \Plugin::model()->countByAttributes(array('name' => 'AuditLog', 'active' => 1));
            if (!$active || !tableExists('{{auditlog_log}}')) {
                return;
            }
            App()->db->createCommand()->insert('{{auditlog_log}}', array(
                'created' => date('Y-m-d H:i:s'),
                'uid' => (string) $uid,
                'entity' => $sid ? 'survey' : 'plugin ' . self::$name,
                'entityid' => (string) ($sid ?: $this->id),
                'action' => 'update',
                'fields' => implode(',', array_keys($now)),
                'oldvalues' => json_encode($was, JSON_UNESCAPED_UNICODE),
                'newvalues' => json_encode($now, JSON_UNESCAPED_UNICODE),
            ));
        } catch (Exception $e) {
            // The settings are saved anyway; the line in the log stays
            $this->log('AuditLog not written: ' . $e->getMessage(), CLogger::LEVEL_ERROR);
        }
    }
}
