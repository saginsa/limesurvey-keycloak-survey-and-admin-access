# KeycloakSurveyAndAdminAccess — Keycloak sign-in for LimeSurvey

[![CI](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/actions/workflows/ci.yml/badge.svg)](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/actions/workflows/ci.yml)

**LimeSurvey 7 plugin · Keycloak / OpenID Connect (OIDC) single sign-on (SSO) for surveys and the admin panel ·
access by roles, Active Directory / LDAP groups or any token claim · English and Russian**

- **Surveys.** Switch it on in a survey, and only people signed in with Keycloak (or another OpenID Connect
  provider) can take it. Other surveys stay open as usual.
- **Who gets in.** Two simple lists, *Allow* and *Deny*, of conditions on the token: a role, a directory group or
  folder, an e-mail domain, a login.
- **Who answered.** Questions with the codes `kcEmail`, `kcName`, `kcLogin`, … are filled from the account and
  cannot be changed by the respondent.
- **Admin panel (optional).** A *Sign in with Keycloak* button on the LimeSurvey login page, or *Keycloak only*:
  the login page goes straight to Keycloak. Only the people the admin conditions allow get in. The usual login
  form always stays (at `?direct=1` in the *Keycloak only* mode).

## Quick start

1. **Keycloak**: create a client — OpenID Connect, *Client authentication* on, *Standard flow* only,
   *Valid redirect URIs* `https://<survey host>/index.php/plugins/direct*`,
   *Valid post logout redirect URIs* `https://<survey host>/*`, PKCE method `S256` (Advanced).
2. **LimeSurvey**: download `KeycloakSurveyAndAdminAccess-<version>.zip` from
   [Releases](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/releases), then Configuration →
   Plugins → **Upload & install**, activate.
3. **Plugin settings**: *Issuer URL* `https://<keycloak>/realms/<realm>`, *Client ID*, *Client secret*. The
   status line shows whether the provider answers. The page also explains scopes and the Keycloak setup.
4. **A survey**: Survey settings → Plugins → *Who can take this survey*: *Only people signed in with Keycloak*.

That's it: the survey now asks to sign in. Restrict it further with *Allow* / *Deny* if needed.

## Who may take a survey: Allow and Deny

One condition per line, `claim = value`:

- **Allow** — one matching line is enough. Empty — everybody who can sign in.
- **Deny** — one matching line refuses, even when the person is allowed.

`*` matches any characters, case does not matter, `#` starts a comment. Dots go into nested claims
(`realm_access.roles`); a list claim (roles, groups) matches when one of its elements does. A line the plugin
cannot read lets **nobody** in, and the settings page shows it.

| Condition | Who |
|---|---|
| `realm_access.roles = survey-takers` | people with this realm role |
| `resource_access.limesurvey.roles = pilots` | people with this client role |
| `ldap_dn = *,OU=Staff,DC=example,DC=org` | accounts from this directory folder |
| `groups = /Staff/*` | members of the group Staff and its subgroups |
| `email = *@example.org` | e-mail in this domain — only if people cannot change their e-mail in Keycloak |
| `preferred_username = ivanov` | this login |

The lists in the **plugin settings** apply to every protected survey. In a survey, its own *Allow* replaces the
plugin's one, its own *Deny* is added to the plugin's one. Example — staff only, without service and test
accounts, in the plugin settings:

```
Allow:  ldap_dn = *,OU=Staff,DC=example,DC=org
Deny:   ldap_dn = *,OU=Bots,*
        ldap_dn = *,OU=Test Users,*
```

People who may not take the survey see "Access denied" and a link to sign in with another account. The survey
settings page shows which conditions apply to the survey and where they come from.

## Fields from Keycloak

Give a **short free text** question one of these codes (case does not matter):

| Question code | Value | Claim | Scope |
|---|---|---|---|
| `kcEmail` | e-mail | `email` | `email` |
| `kcName` | full name | `name` | `profile` |
| `kcFamily` | last name | `family_name` | `profile` |
| `kcGiven` | first name | `given_name` | `profile` |
| `kcMiddle` | middle name | `middle_name` | `profile` |
| `kcLogin` | login | `preferred_username` | `profile` |
| `kcPhone` | phone | `phone_number` | `phone` |

- The field shows the person's value and is read-only. The server overwrites whatever the browser sends and the
  saved response, so the value always comes from the account.
- **Except `kcPhone`**: the phone is only filled in, and the person may correct it (phones in directories go
  stale). The corrected value is saved. When the question has a validation the value does not pass, only its
  digits are filled in if they pass (`+7 900 000-00-01` → `79000000001` for `/^7[0-9]{10}$/`).
- No value in the account (no phone, say) — the person sees an ordinary field and types it in.
- To store a value without showing it, turn on *Always hide this question* for the question.
- These are ordinary questions: exports and scripts that read responses work as usual.
- Without such questions nothing about the person is stored. Still, people signed in, so do not call such a
  survey anonymous; for a truly anonymous survey leave the plugin off.

## Admin panel

Plugin settings → *Sign-in to the admin panel*: choose the mode and fill *Allow to the admin panel*.
**An empty Allow lets nobody in** — the admin panel is never open to everybody who can sign in.

| *Sign-in with Keycloak* | Login page |
|---|---|
| Off | the usual form |
| Button above the login form | the button and the usual form below it |
| Keycloak only | goes straight to Keycloak; the usual form is at `…/index.php/admin/authentication/sa/login?direct=1` |

*Keycloak only* works like the SSO-only login of Nextcloud: people never see the LimeSurvey form, while the local
administrator still has a way in when Keycloak is down.

### The usual login form in the *Keycloak only* mode

Open the login page with `direct=1`:

```
https://<your LimeSurvey>/index.php/admin/authentication/sa/login?direct=1
```

(with `urlFormat = get` — `…/index.php?r=admin/authentication/sa/login&direct=1`). The page shows the usual form
with the *Sign in with Keycloak* button above it, exactly as in the *Button* mode. The address is also shown in the
plugin settings, right under the mode. Save it as a bookmark before you switch the mode on.

- Use it for the first administrator (user id 1) and other local users, or for everybody when Keycloak is down.
- Every authentication method of LimeSurvey keeps working there (database users, the LDAP plugin): the plugin only
  skips the redirect, it does not check the form. *Keycloak only* is therefore not a lock — to keep people out of
  the form, remove their LimeSurvey password or user.
- `direct=1` is remembered for 15 minutes in the browser session, so a wrong password or switching the language
  brings the form back, not Keycloak.
- After a failed sign-in through Keycloak, a refusal (no access, no user, provider down) or signing out, the login
  page is shown once, with the button and the error, instead of sending the person back to Keycloak in a loop.
- Signing out after the form leads to the login page and then, at the next visit, to Keycloak again.

- The LimeSurvey user is the one with the same login (case ignored), otherwise the only one with the same
  verified e-mail. Users created by the LDAP plugin keep working.
- No user yet — it is created at the first sign-in with the name and e-mail from the token, with the permission
  to create surveys. Both can be switched off.
- The first administrator (user id 1) signs in with the form only — keep it for the case Keycloak is down.
- Signing out of LimeSurvey ends the Keycloak session too.

**Access through a directory group**, as with the LDAP plugin. In the realm: User federation → the LDAP provider
→ Mappers → add a **role-ldap-mapper**:

| Setting | Value |
|---|---|
| LDAP Roles DN | the folder with the groups for LimeSurvey, e.g. `OU=LimeSurvey,OU=Groups,DC=example,DC=org` |
| Role Name LDAP Attribute / Object Classes | `cn` / `group` |
| Mode | `READ_ONLY` |
| Use Realm Roles Mapping | off |
| Client ID | the client of the plugin |

Every group of that folder becomes a role of the client. Then:

```
Allow to the admin panel:  resource_access.<client>.roles = LimeSurvey-Users
```

From now on, adding a person to the group in the directory is all it takes.

## Keycloak details

**Scopes** (plugin setting, usually `openid profile email`):

| Scope | Claims | Needed for |
|---|---|---|
| `openid` | `sub` | always (added by the plugin) |
| `profile` | `name`, `given_name`, `family_name`, `middle_name`, `preferred_username` | `kcName`, `kcGiven`, `kcFamily`, `kcMiddle`, `kcLogin` |
| `email` | `email`, `email_verified` | `kcEmail` |
| `phone` | `phone_number` | `kcPhone` |
| `roles` | `realm_access.roles`, `resource_access.<client>.roles` | conditions on roles |

Default client scopes come even when not listed; optional ones only when listed. A scope the client does not
have makes Keycloak refuse the sign-in (`invalid_scope`).

**Directory folder** (`ldap_dn`): Keycloak keeps `LDAP_ENTRY_DN` for users imported from LDAP / Active Directory.
Put it into the token: Clients → *your client* → Client scopes → *…-dedicated* → Add mapper → By configuration →
**User Attribute**, user attribute `LDAP_ENTRY_DN`, token claim name `ldap_dn`, *Add to ID token* on.

**Groups** (`groups`): a *Group Membership* mapper with the full group path.

**Middle name and phone** appear only when the user has them: map the directory attributes to user attributes
(User federation → LDAP → Mappers → user-attribute-ldap-mapper, e.g. `middleName` → `middleName`,
`mobile` → `phoneNumber`); for the phone also add the optional scope `phone` to the client and to *Scopes*.

Check what the token holds: Client scopes → Evaluate → a user → Generated ID token.

## Settings in config.php

The settings can be fixed in `application/config/config.php`; they then win over the settings page:

```php
'config' => array(
    'KeycloakSurveyAndAdminAccess' => array(
        'issuer' => 'https://keycloak.example.org/realms/example',
        'clientId' => 'limesurvey',
        'clientSecret' => '...',
    ),
),
```

Keys: `issuer`, `clientId`, `clientSecret`, `clientSecretFile`, `noRedirect`, `scopes`, `maxAuthAge`, `allow`, `deny`, `adminLogin`,
`adminAllow`, `adminDeny`, `adminCreateUsers`, `adminCreateSurveys` (conditions separated by `\n`, switches 0/1).
A secret entered on the page is stored encrypted and never shown (see *Security* for what that protects from).

**Client secret in a file** of its own, so that the database, its dumps and test copies do not carry it:

```php
'clientSecretFile' => '/etc/limesurvey/keycloak-secret',
```

The file holds only the secret; give it to the user PHP runs as (`chown root:www-data`, `chmod 640`), outside the web
folder. A copy of the secret in the database is removed at the next saving of the plugin settings. *What to fix* tells
when the file is missing, empty, cannot be read by PHP or can be read by everybody on the server.

`'allowHttp' => true` (only here, not on the page) lets the plugin talk to a provider over plain `http://` — for a
test setup with a local Keycloak only. Without it every address of the provider must be `https://`.

## When something is in the way

- **Keycloak is down.** Before sending the browser away the plugin checks that the provider answers (3 seconds at most,
  the result is remembered for 30). If it does not, respondents see a message instead of a dead page, and in the
  *Keycloak only* mode administrators get the usual login form.
- **The link was opened from Word, Excel or Outlook, the sign-in page stood open for hours, cookies were cleared.** The
  return from Keycloak then belongs to no sign-in this browser knows. A new one starts by itself, once; whoever is
  already signed in to Keycloak does not notice. A sign-in is good for 60 minutes, up to 30 tabs at a time.
- **Requests not to send to Keycloak** (plugin setting). Messengers and Office open a link themselves to show a preview
  and would get the sign-in page. Requests that match a line `Header: text` get a page without anything from the survey
  instead. `User-Agent: Mattermost-Bot` and `User-Agent: ms-office` are filled in. Such a line opens nothing; one that
  matches ordinary browsers is refused, because people could not sign in any more.

## Who changed what

Every change of the plugin settings and of the plugin settings of a survey goes to the log of LimeSurvey
(category `plugin.KeycloakSurveyAndAdminAccess`, level *warning*) and, when LimeSurvey's own **AuditLog** plugin is
active, to its table: who, what, the old and the new value. Of the client secret only the fact that it changed.

LimeSurvey does not keep the log of plugins unless told to. In `application/config/config.php`, under `components`:

```php
'log' => array(
    'routes' => array(
        'plugin' => array(
            'class' => 'CFileLogRoute',
            'levels' => 'info, warning, error',
            'categories' => 'plugin.*',
            'logFile' => 'plugin.log',   // in tmp/runtime; holds logins, keep it closed to the web
        ),
    ),
),
```

A new *Issuer URL* is accepted only together with the client secret: otherwise somebody who may manage plugins but does
not know the secret could have it sent to a server of their own.

## What to fix

The plugin settings page starts with **What to fix**: the problems of the plugin and admin settings and of every
protected survey, the worst first, each survey linked to its settings. The same list for one survey is under its
*Plugins* settings.

- **Fix** — it does not work as meant: a condition that cannot be read (nobody gets in), the provider not
  configured or not on `https://`, a survey with `kc*` questions but without the sign-in (a copy of a protected
  survey: the plugin settings of a survey are not copied with it, so the copy is open to everybody).
- **Check** — it can be abused: only *Deny* lines (they stop working when the token lacks their claim), conditions
  on claims people may change themselves (`email`, `name`, `preferred_username`…), *Anonymized responses* together
  with `kc*` questions, public statistics of a protected survey, users with all rights who can sign in to the admin
  panel with Keycloak.
- **Note** — good to know: a participant table, `kc*` fields that the person types when the account has no value,
  *save and resume later*, and the plugin itself (below).

## Monitoring

**When the plugin is switched off or does not load** (for example after an update of LimeSurvey), the protected
surveys open to everybody and nothing says so. Check it from outside, every few minutes, against one protected
survey:

```sh
tools/check-protected.sh https://surveys.example.org/index.php/123456 https://keycloak.example.org/realms/example
```

Exit code 0 — the survey sends a stranger to the sign-in of this provider; 1 — it does not. It needs only bash
and curl and sends no cookies. Without the script: `curl -s -o /dev/null -w '%{http_code} %{redirect_url}'
<survey URL>` must give `302 https://<keycloak>/…/auth?response_type=code…`.

LimeSurvey also switches a plugin off by itself, until somebody resets it, when it cannot be loaded (a missing file, a
PHP error on loading): it then writes to the site administrator, so check that *Administrator email address* in the
global settings is read by somebody.

**Updating by copying files.** Do not copy over the folder in use, put the new version next to it and swap the folders:

```sh
cd upload/plugins
mv KeycloakSurveyAndAdminAccess /root/ksa-old && mv /root/ksa-new/KeycloakSurveyAndAdminAccess .
```

(both folders on the same disk, owned by the user PHP runs as), then run the check above.

*Upload & install* in LimeSurvey deletes the folder and copies the files one by one. A request that comes meanwhile and
finds the plugin without some of its files waits for them (up to 10 seconds) and is then repeated; it does not get the
survey, and LimeSurvey does not switch the plugin off. But while the folder itself is missing (some milliseconds)
LimeSurvey works as if there were no plugin: update at a quiet hour and run the check afterwards.

## Security

- **Tokens.** Authorization code flow with PKCE (S256), `state` and `nonce`, confidential client. The ID token
  is not checked by its signature but comes straight from the token endpoint over TLS (OpenID Connect Core
  3.1.3.7), so the plugin refuses provider addresses that are not `https://`. The issuer, audience, expiry and
  nonce are checked. After the sign-in the session gets a new id.
- **`state`** carries, encrypted with a key made from the client secret, only where to start again. It never signs
  anybody in: a return from Keycloak in a browser that did not start the sign-in leads to the sign-in page.
- **Client secret.** Entered on the page, it is stored encrypted with the LimeSurvey key
  (`application/config/security.php`, on the same server); LimeSurvey uses one fixed nonce for everything it
  encrypts. So the encryption keeps the secret out of a casual look at the database or a dump without the files —
  not from anybody who can read the server files. In `config.php` it is plain text in a file (outside the database
  and its backups). Either way treat it like the database password, and make a leaked secret useless on the
  Keycloak side: *Standard flow* only (no direct access grants, no service account), exact *Valid redirect URIs*,
  PKCE required. If it leaks: Credentials → *Regenerate*.
- **The PHP session** holds the claims of the signed-in person (they are needed for the conditions and the
  `kc*` questions) and, after an admin sign-in, the ID token for signing out. It lives where LimeSurvey keeps
  sessions (database or files) and goes with them.
- **Conditions** should use claims people cannot change themselves: roles, groups, the directory folder
  (`ldap_dn`). A condition on `email` or `name` is safe only when Keycloak does not let people edit them (a
  read-only directory, the user profile). *Allow* lines are safer than *Deny*: a *Deny* line on a claim the
  token lacks matches nothing.
- **Admin panel.** The LimeSurvey user is found by login, then by verified e-mail (`email_verified` = `true`),
  both exactly with case ignored (`álice` is not `alice`, whatever the collation of the database); the first
  administrator (id 1) is never signed in this way, users that LimeSurvey has disabled are not let in. Users
  with all rights other than id 1 do sign in with Keycloak when *Allow for the admin panel* lets them —
  *What to fix* lists them.
- **Responses.** The `kc*` questions are overwritten with the account values on every page and in the saved
  response, whatever the browser sends. Survey copies, public statistics and *save and resume later* are
  LimeSurvey features the plugin does not change — *What to fix* points at them.

## Good to know

- **Deactivating the plugin opens the protected surveys to everybody.** Close those surveys first, and watch it
  from outside (*Monitoring*).
- **Copying a protected survey gives an unprotected copy**: the plugin settings of a survey are not copied.
- The sign-in lasts until the browser is closed or the person signs out of Keycloak, and at most
  *Sign in again after* hours (12 by default). If it ends in the middle of a survey, the person signs in again and
  continues where they were.
- Survey previews from the editor are not gated for people who may edit the survey.
- How it works: authorization code flow with PKCE, confidential client; the ID token comes straight from the
  token endpoint over TLS and is checked (issuer, audience, expiry, nonce). More in *Security*.
- Needs PHP with curl; LimeSurvey must reach the provider.
- **A proxy or WAF that lets only listed URLs through** must also let through the return from Keycloak:
  `/index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback` (and `function=logout` for
  "sign in with another account"; `function=admin` for the admin button). Otherwise people get 403 right after
  signing in.

## Tested with

Every change goes through the integration tests and the attacks on these sets, in Docker:

| LimeSurvey | PHP | Database      | Keycloak |
|------------|-----|---------------|----------|
| 7.5.1      | 8.1 | MySQL 8.4     | 26.6     |
| 7.5.1      | 8.3 | MySQL 8.0     | 26.6     |
| 7.15.0     | 8.2 | MariaDB 10.11 | 26.6     |
| 7.15.0     | 8.5 | PostgreSQL 16 | 26.6     |

The unit tests also run on every PHP from 8.1 to 8.5. Not tested: Microsoft SQL Server, LimeSurvey 6 and older,
other OpenID Connect providers.

## Languages

English and Russian, following the language of the admin or of the survey. To add a language, copy
`locale/ru/ru.po` to `locale/<code>/<code>.po` and translate it; `tests/static.sh` reports missing strings.

## Development

- `tools/build-zip.sh` — builds the release zip (runs `tests/static.sh` first).
- `tools/check-protected.sh` — the outside check for monitoring (*Monitoring*).
- `tests/static.sh` — PHP syntax, config.xml, translations, no secrets; unit tests (`tests/unit`): conditions, return
  addresses, `state`, rules for requests, the secret file.
- `tests/analysis/run.sh` — PHPStan and Psalm with taint analysis (does text from the request or the token reach SQL or
  HTML unescaped).
- `tests/integration/run.sh` — LimeSurvey, a database and Keycloak in Docker: installs the zip and goes through all of
  the above, then `tests/security/attack.py`. Other versions:
  `LS_TAG=7.15.0+261215 KSA_PHP=8.5 KSA_DB=postgres:16-alpine`. `KEEP=1` leaves the containers running.
- `tests/integration/test_update.py` — updates from the previous release with visitors on a protected survey, files that
  are missing or half-written (part of `run.sh`).
- `tests/security/attack.py` — attacks on the running test setup: forged and replayed `state` and `code`, login
  CSRF, session fixation, broken ID tokens from a fake provider (issuer, audience, expiry, nonce, sub, not a JWT),
  values from the token in the pages, `kc*` fields set from the address or the form, look-alike logins and
  unverified e-mails for the admin panel, sign-out from another site. PASS/FAIL per attack, exit code 1 on a FAIL.
- `tests/security/zap.sh` — OWASP ZAP (passive and active) on the plugin's own pages of the running test setup;
  the report goes to `tests/security/zap-out/`. Fails on a High or Medium alert that `zap_check.py` does not explain.
- CI (GitHub Actions, `.github/workflows/ci.yml`): every pull request and every push to `main` runs `tests/static.sh`
  with phpcs and codespell, linters of the scripts and workflows, the static analysis, the integration tests on every
  set of *Tested with* and the ZAP scan; once a week they run again with fresh images. The zip is downloadable from the run.
  Pushing a tag `vX.Y.Z` that matches `<version>` in `config.xml` also publishes the release with the zip, signed with
  a build attestation; the notes are taken from `CHANGELOG.md`.

## License

GPL-3.0-or-later, see [LICENSE.txt](LICENSE.txt).

## На русском

Плагин для LimeSurvey 7: вход через Keycloak (или другой провайдер OpenID Connect) перед прохождением выбранных
опросов и, по желанию, вход в админку LimeSurvey (SSO).

- В опросе: Настройки опроса → Плагины → «Только вошедшие через Keycloak».
- Кого пускать, задают списки «Кого пускать» / «Кого не пускать» по данным токена: роль, группа или папка
  Active Directory / LDAP, домен почты, логин.
- Проверен на LimeSurvey 7.5.1 и 7.15.0, PHP 8.1–8.5, MySQL 8.0 и 8.4, MariaDB 10.11, PostgreSQL 16, Keycloak 26.6
  (сочетания — в разделе *Tested with*); на Microsoft SQL Server не проверялся.
- Вопросы с кодами `kcEmail`, `kcName`, `kcLogin` и др. заполняются из учётной записи, изменить их нельзя;
  телефон (`kcPhone`) только подставляется — его можно исправить; при проверке формата у вопроса номер
  подгоняется под неё (только цифры).
- Вход в админку — кнопкой «Войти через Keycloak» или режим «Только Keycloak»: страница входа сразу ведёт
  в Keycloak — как вход только через SSO в Nextcloud.
- **Обычный вход в режиме «Только Keycloak»** — по адресу
  `https://<ваш LimeSurvey>/index.php/admin/authentication/sa/login?direct=1`: обычная форма с кнопкой над ней.
  Адрес показан и в настройках плагина под выбором режима — сохраните его в закладки до включения режима.
  Нужен для первого администратора (id 1), локальных пользователей и на случай, если Keycloak недоступен.
  Это не замок: в форме работают все способы входа LimeSurvey (пароли из базы, LDAP). `direct=1` помнится
  15 минут, так что неверный пароль или смена языка возвращают на форму, а не в Keycloak. После неудачного
  входа через Keycloak, отказа или выхода страница входа показывается один раз — без петли.
- **«Что исправить»** — первый блок на странице настроек плагина: проблемы настроек плагина, админки и всех
  защищённых опросов (и опросов с вопросами `kc*` без входа — это копии защищённых: настройки плагина при
  копировании опроса не переносятся). Уровни: «Исправить», «Проверить», «На заметку».
- **Мониторинг.** Если плагин выключен или не загрузился (например, после обновления LimeSurvey), защищённые
  опросы молча открываются всем. Проверяйте снаружи: `tools/check-protected.sh <адрес опроса> [issuer]` —
  код 0, если опрос отправляет в Keycloak.
- **Безопасность.** Все адреса провайдера — только `https://` (ID token принимается без проверки подписи, потому
  что приходит по TLS прямо от провайдера); `http://` — только с `'allowHttp' => true` в config.php для
  тестового стенда. Секрет клиента в базе зашифрован ключом LimeSurvey из `application/config/security.php`
  на том же сервере — это защита от взгляда в базу или дамп, а не от доступа к серверу; обезопасьте клиента
  в Keycloak (только Standard flow, точные Redirect URI, PKCE). Условия стройте на том, что человек не может
  поменять сам: роли, группы, `ldap_dn`.
- **Keycloak не отвечает** — проверка перед отправкой (до 3 секунд, результат помнится 30): респондент видит
  сообщение, а не мёртвую страницу, администратор в режиме «Только Keycloak» — обычную форму.
- **Ссылку открыли из Word, Excel или Outlook, страница входа простояла открытой, стёрли cookie** — вход
  начинается заново сам, один раз. Вход действителен 60 минут.
- **«Какие запросы не отправлять в Keycloak»** — боты предпросмотра ссылок и Office получают страницу без данных опроса
  вместо страницы входа. По умолчанию — `Mattermost-Bot` и `ms-office`.
- **Кто что менял** — изменения настроек плагина и опроса пишутся в журнал LimeSurvey и, если включён плагин AuditLog,
  в его таблицу. Журнал плагинов в LimeSurvey по умолчанию выключен: как включить — раздел *Who changed what*. Адрес провайдера (Issuer) меняется только вместе с секретом клиента.
- **Секрет в файле** — `'clientSecretFile' => '/путь'` в config.php: секрета нет в базе и её копиях.
- Если перед LimeSurvey стоит прокси или WAF с белым списком адресов, разрешите
  `/index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback` (и `logout`, `admin`),
  иначе после входа будет 403.

Интерфейс плагина — на русском и английском. Установка: Конфигурация → Плагины → «Загрузить и установить»
zip-архив из раздела [Releases](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/releases).
