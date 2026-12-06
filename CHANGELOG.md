# Changelog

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
