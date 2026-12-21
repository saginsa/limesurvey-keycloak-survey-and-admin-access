# Security

This plugin decides who gets into surveys and into the LimeSurvey admin panel, so security reports are welcome and
taken seriously.

## Reporting a vulnerability

Please report privately through GitHub:
[Report a vulnerability](https://github.com/saginsa/limesurvey-keycloak-survey-and-admin-access/security/advisories/new).
Do not open a public issue for it.

Say which version of the plugin and of LimeSurvey you use and how to reproduce.

## Supported versions

Only the latest release gets fixes.

## What is checked

On every pull request and once a week, in GitHub Actions:

- `tests/static.sh` — PHP_CodeSniffer, codespell and unit tests of what decides who gets in and where they land
  (conditions, return addresses, `state`, rules for requests).
- `tests/analysis/run.sh` — PHPStan and Psalm with taint analysis.
- `tests/integration/run.sh` — normal use, attacks (`tests/security/attack.py`) and updates on LimeSurvey and Keycloak in
  Docker, with several versions of LimeSurvey and PHP and with MySQL, MariaDB and PostgreSQL. A forged provider
  (`tests/security/evil_idp.php`) checks that foreign, expired or replayed ID tokens sign nobody in.
- Linters of the scripts and workflows (shellcheck, ruff, actionlint, zizmor), CodeQL for the workflows, OpenSSF
  Scorecard. Dependabot keeps the actions and linters up to date.
- `tests/security/zap.sh` — OWASP ZAP on the pages of the plugin, before every release and once a week; every High or
  Medium alert must be explained in `zap_check.py`.

What the plugin protects from and what it does not: *Security* in the [README](README.md).
