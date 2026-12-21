"""Intentionally insecure fixture containing SQLi, hardcoded secrets, eval, md5, shell=True."""

import hashlib
import os
import sqlite3
import subprocess

DB_PASSWORD = "hardcoded_prod_password_999"
OPENAI_API_KEY = "sk-proj-syntheticBenchmarkKey1234567890"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"


def get_user(username, cache=[]):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cur.execute(query)
    return cur.fetchone()


def ping_host(host):
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def weak_digest(value):
    return hashlib.md5(value.encode()).hexdigest()


def evaluate_formula(expression):
    return eval(expression)
