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
| `email = *@example.org` | e-mail in this domain |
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

Keys: `issuer`, `clientId`, `clientSecret`, `scopes`, `maxAuthAge`, `allow`, `deny`, `adminLogin`,
`adminAllow`, `adminDeny`, `adminCreateUsers`, `adminCreateSurveys` (conditions separated by `\n`, switches 0/1).
A secret entered on the page is stored encrypted and never shown.

## Good to know

- **Deactivating the plugin opens the protected surveys to everybody.** Close those surveys first.
- The sign-in lasts until the browser is closed or the person signs out of Keycloak, and at most
  *Sign in again after* hours (12 by default). If it ends in the middle of a survey, the person signs in again and
  continues where they were.
- Survey previews from the editor are not gated for people who may edit the survey.
- How it works: authorization code flow with PKCE, confidential client; the ID token comes straight from the
  token endpoint over TLS and is checked (issuer, audience, expiry, nonce).
- Needs PHP with curl; LimeSurvey must reach the provider.
- **A proxy or WAF that lets only listed URLs through** must also let through the return from Keycloak:
  `/index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback` (and `function=logout` for
  "sign in with another account"; `function=admin` for the admin button). Otherwise people get 403 right after
  signing in.

## Languages

English and Russian, following the language of the admin or of the survey. To add a language, copy
`locale/ru/ru.po` to `locale/<code>/<code>.po` and translate it; `tests/static.sh` reports missing strings.

## Development

- `tools/build-zip.sh` — builds the release zip (runs `tests/static.sh` first).
- `tests/static.sh` — PHP syntax, config.xml, translations, no secrets.
- `tests/integration/run.sh` — LimeSurvey 7.5.1, MySQL and Keycloak 26 in Docker: installs the zip and goes
  through all of the above. `KEEP=1` leaves the containers running.
- CI (GitHub Actions, `.github/workflows/ci.yml`): every push and pull request runs `tests/static.sh` with phpcs
  and codespell, builds the zip (downloadable from the run) and runs the integration tests. Pushing a tag `vX.Y.Z`
  that matches `<version>` in `config.xml` also publishes the release with the zip, notes taken from `CHANGELOG.md`.

## License

GPL-3.0-or-later, see [LICENSE.txt](LICENSE.txt).

## На русском

Плагин для LimeSurvey 7: вход через Keycloak (или другой провайдер OpenID Connect) перед прохождением выбранных
опросов и, по желанию, вход в админку LimeSurvey (SSO).

- В опросе: Настройки опроса → Плагины → «Только вошедшие через Keycloak».
- Кого пускать, задают списки «Кого пускать» / «Кого не пускать» по данным токена: роль, группа или папка
  Active Directory / LDAP, домен почты, логин.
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
- Если перед LimeSurvey стоит прокси или WAF с белым списком адресов, разрешите
  `/index.php/plugins/direct?plugin=KeycloakSurveyAndAdminAccess&function=callback` (и `logout`, `admin`),
  иначе после входа будет 403.

Интерфейс плагина — на русском и английском. Установка: Конфигурация → Плагины → «Загрузить и установить»
zip-архив из раздела [Releases](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/releases).
