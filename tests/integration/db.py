"""The database of the test stand, the same way for MySQL, MariaDB and PostgreSQL (see db.php)."""
import json
import os
import subprocess

COMPOSE = ["docker", "compose", "-f", os.path.join(os.path.dirname(os.path.abspath(__file__)), "docker-compose.yml")]


def sh(args, stdin=None):
    r = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("%s\n%s%s" % (" ".join(args), r.stdout, r.stderr))
    return r.stdout


def sql(query):
    """Runs statements separated by ";" and a line break; rows of the last SELECT as lists of strings (NULL -> None)."""
    return json.loads(sh(COMPOSE + ["exec", "-T", "web", "php", "/usr/local/share/ksa/db.php"], stdin=query))


def scalar(query):
    rows = sql(query)
    return rows[0][0] if rows else None


def q(value):
    """SQL string literal."""
    return "'" + str(value).replace("'", "''") + "'"


def columns(table):
    """Names of the columns; empty when there is no such table."""
    return {r[0] for r in sql("SELECT column_name FROM information_schema.columns WHERE table_name = %s" % q(table))}
