# Changelog

## 1.4.0 — 2026-12-21

After the update nothing has to be set up; the settings keep their meaning.

- **Keycloak is down.** Before the browser is sent to the provider the plugin checks that it answers (3 seconds, the
  result is remembered for 30). Respondents see a message and, with *Keycloak only*, administrators get the usual
  form. Before, the provider's addresses stayed in the cache for an hour and people landed on a dead page.
- **"The sign-in has expired".** A sign-in stays valid for 60 minutes instead of 15, up to 30 tabs instead of 10. When
  it is not known any more — the link was opened from Word, Excel or Outlook, the page stood open too long, cookies
  were cleared — a new sign-in starts by itself, once. The address to come back to travels in `state`, encrypted.
- **Requests not to send to Keycloak** (new setting): link preview bots, Word and Excel get a page without
  anything from the survey instead of the sign-in page. `Mattermost-Bot` and `ms-office` are filled in; a rule that
  matches ordinary browsers is refused.
- **Who changed what.** A change of the plugin settings or of the plugin settings of a survey is written to the log and,
  when the AuditLog plugin is active, to its table: user, old and new value (of the secret only that it changed).
  LimeSurvey keeps the log of plugins only when told to (README, *Who changed what*).
- **Updates.** A request that comes while the files of the plugin are being replaced waits for them and is repeated.
  LimeSurvey used to switch off a plugin that does not load, and the protected surveys opened to everybody.
- **Client secret in a file**: `'clientSecretFile' => '/path'` in config.php. The copy in the database is removed at the
  next saving.

Security:

- A *Deny* line did not match a value with a line break inside (`CN=a⏎OU=Bots,…` passed `*OU=Bots*`). A value that
  cannot be compared at all now counts as denied.
- Changing the issuer address asks for the client secret again: an administrator who may manage plugins but does not
  know the secret could send it to a server of their own.
- Text from the address and the token takes one line in the log: it could start a line that looks like another entry.
- The address to come back to may not hold tabs and line breaks (browsers drop them, `/⇥/host` is another host).

Inside: the code is split into files by topic, unit tests, PHPStan and Psalm (taint analysis) in CI; the tests run on
LimeSurvey 7.5.1 and 7.15.0 with MySQL, MariaDB and PostgreSQL (README, *Tested with*).

## 1.3.2 — 2026-12-13

Security review with attacks on the test setup (`tests/security/attack.py`, 55 attacks) and OWASP ZAP.

- Admin panel: the LimeSurvey user is found by login or e-mail exactly (case ignored). The database compared
  by its collation, so a provider login like `álice` or a full-width `ａｌｉｃｅ` signed in as the user `alice`.
- Admin panel: `email_verified` counts only when it is `true` (or the text `"true"`); the text `"false"`, which some
  providers send, counted as verified.
- "Sign in with another account" works only from the link of the "Access denied" page: another site could sign a
  person out in the middle of a survey and drop the answers not saved yet.
- A name with `$0` or `\0` from the account is shown in a `kc*` field as it is (it was read as a reference of the
  replacement and cut the field).
- An answer of the provider with a list where text is expected (`nonce`, `id_token`, `access_token`) is refused
  without a PHP warning.
- `tests/security/`: the attacks (run with the integration tests and in CI) and a ZAP scan of the plugin's pages.

## 1.3.1 — 2026-12-06

- Fewer database queries: the plugin settings and the mode of a survey are read once per request (LimeSurvey
  reads every setting from the database); questions without a `kc*` code no longer look at the sign-in at all.
- The settings page shows "not configured" and "not https" once, in *What to fix* (no longer also in *Status*).
- Shorter code, the same behaviour: one place for the value of `kc*` questions, the answer of the provider,
  the provider logout and adding parameters to an address.

## 1.3.0 — 2026-12-06

- **What to fix**: the plugin settings page starts with the problems of the plugin and admin settings and of
  every protected survey (and of every survey with `kc*` questions but without the sign-in — a copy of a protected
  survey is not protected), the worst first, with links; the survey settings show the same for the survey.
  New checks: only *Deny* lines, conditions on claims people may change themselves, *Anonymized responses* with
  `kc*` questions, public statistics, *save and resume later*, users with all rights who can sign in to the admin
  panel with Keycloak.
- Every address of the provider must be `https://` (the ID token is trusted because it comes over TLS);
  `'allowHttp' => true` in config.php for a test setup.
- The message about a refused admin sign-in shows the name from the token as text, not HTML.
- The address to come back to after the sign-in may not contain a backslash (`/\host` is another host for browsers).
- `tools/check-protected.sh`: outside check for monitoring that a protected survey still asks to sign in.
- README: *What to fix*, *Monitoring*, *Security*.

## 1.2.0 — 2026-12-06

- Admin panel: the setting *Sign-in with Keycloak* has a third mode, *Keycloak only* — the login page goes
  straight to Keycloak. The usual form stays at `admin/authentication/sa/login?direct=1` (local administrator,
  Keycloak down). After a failed sign-in or signing out the page is shown once, with the button, so there is
  no loop. Existing settings keep their meaning (On = button above the form).

## 1.1.1 — 2026-12-06

- `kcPhone` follows the question's validation: when the account value does not pass it, only the digits are
  filled in, if they pass.

## 1.1.0 — 2026-12-06

- `kcPhone` is filled in from the account but stays editable: the person may correct the phone, and the corrected
  value is saved. The other `kc*` fields stay read-only.
- README: URLs to let through a proxy or WAF with an allow list.

## 1.0.0 — 2026-12-06

First release.

- Sign-in with Keycloak (or another OpenID Connect provider) before the surveys where it is switched on.
- *Allow* / *Deny* conditions on the token claims, in the plugin settings and per survey.
- Questions with the codes `kcEmail`, `kcName`, `kcFamily`, `kcGiven`, `kcMiddle`, `kcLogin`, `kcPhone` filled
  from the account.
- Optional sign-in to the admin panel with its own *Allow* / *Deny*, creating users at the first sign-in.
- English and Russian.
