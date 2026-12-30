"""Every rule must catch the vulnerable form and accept the safe one."""
import pytest

from flowsast.core.sast import StaticAnalyzer
from flowsast.ml.classifier import MaliciousCodeClassifier


def analyze(code):
    return StaticAnalyzer().analyze(code, "t.py")


@pytest.mark.parametrize("code, rule", [
    pytest.param("import os\ns = os.system\ns(x)", "CMD001", id="assigned-function"),
    pytest.param("import os\ngetattr(os, 'sys' + 'tem')(x)", "CMD001", id="getattr"),
    pytest.param("__import__('os').system(x)", "CMD001", id="dunder-import"),
    pytest.param("import importlib\nm = importlib.import_module('os')\nm.system(x)", "CMD001", id="import_module"),
    pytest.param("import subprocess\nsubprocess.run(['/bin/sh', '-c', x])", "CMD001", id="shell-program"),
    pytest.param("import subprocess\ncmd = ['sh', '-c', x]\nsubprocess.run(cmd)", "CMD001", id="shell-list-variable"),
    pytest.param("import subprocess\ndef f(x):\n    cmd = []\n    if WIN:\n        cmd.append('cmd.exe')\n"
                 "        cmd.append('/c')\n    else:\n        cmd.extend(['sh', '-c'])\n    cmd += [x]\n"
                 "    subprocess.run(cmd)", "CMD001", id="shell-list-built-in-steps"),
    pytest.param("cur.execute(f\"SELECT * FROM u WHERE n='{n}'\")", "SQL001", id="sql-fstring"),
    pytest.param("cur.execute('SELECT * FROM u WHERE n=' + n)", "SQL001", id="sql-concat"),
    pytest.param("cur.execute('SELECT * FROM u WHERE n=%s' % n)", "SQL001", id="sql-percent"),
    pytest.param("cur.execute('SELECT * FROM {}'.format(t))", "SQL001", id="sql-format"),
    pytest.param("q = 'SELECT * FROM u'\nq += ' WHERE n=' + n\ncur.execute(q)", "SQL001", id="sql-variable"),
    pytest.param("def f(n):\n    q = 'SELECT ' + n\n    def g():\n        cur.execute(q)", "SQL001", id="sql-outer-variable"),
    pytest.param("from flask import render_template_string as r\nr('<h1>%s</h1>' % e)", "TPL001", id="template-built"),
    pytest.param("import jwt\njwt.decode(t, verify=False)", "JWT001", id="jwt-verify"),
    pytest.param("import jwt\njwt.decode(t, k, options={'verify_signature': False})", "JWT001", id="jwt-options"),
    pytest.param("from project import create_app\napp = create_app()\napp.run(debug=True)", "DBG001", id="debug-factory"),
    pytest.param("vuln_app.run(debug=True)", "DBG001", id="debug-app-suffix"),
    pytest.param("web.app.run(host='0.0.0.0', debug=True)", "DBG001", id="debug-app-attribute"),
    pytest.param("s = text('SELECT * FROM ' + t).bindparams(n=n)\nconn.execute(s)", "SQL001", id="sql-bindparams-built"),
    pytest.param("app.config['SECRET_KEY_HMAC'] = 'am0r3C0mpl3x'", "SEC001", id="secret-key-with-suffix"),
    pytest.param("PASSWORD = 'hunter2'", "SEC001", id="password"),
    pytest.param("connect(password='hunter2')", "SEC001", id="password-argument"),
    pytest.param("cfg = {'api_key': 'a8f5f167f44f'}", "SEC001", id="key-in-dict"),
    pytest.param("cfg['db_password'] = 'hunter2'", "SEC001", id="password-item"),
    pytest.param("x = 'AKIAABCDEFGHIJKLMNOP'", "SEC001", id="aws-key"),
    pytest.param("import requests\nrequests.get(u, verify=False)", "TLS001", id="tls"),
    pytest.param("session.post(u, verify=False)", "TLS001", id="tls-session"),
    pytest.param("import hashlib\nhashlib.md5(x)", "HASH001", id="md5"),
    pytest.param("import hashlib\nhashlib.new('SHA1', x)", "HASH001", id="hashlib-new"),
    pytest.param("import tempfile\ntempfile.mktemp()", "TMP001", id="mktemp"),
    pytest.param("from flask import Flask\napp = Flask('x')\napp.run(debug=True)", "DBG001", id="flask-debug"),
])
def test_vulnerable_code_is_flagged(code, rule):
    assert [f["rule_id"] for f in analyze(code)] == [rule]


@pytest.mark.parametrize("code", [
    pytest.param("cur.execute('SELECT * FROM u WHERE n = ?', (n,))", id="sql-parameters"),
    pytest.param("cur.execute('SELECT a ' + 'FROM u')", id="sql-fixed-concat"),
    pytest.param("job.execute(f'step {n}')", id="execute-not-sql"),
    pytest.param("def f(n):\n    query = 'SELECT ' + n\ndef g():\n    query = 'SELECT 1'\n    cur.execute(query)",
                 id="sql-same-name-in-another-function"),
    pytest.param("s = text('SELECT * FROM u WHERE n=:n')\ns = s.bindparams(n=n)\nconn.execute(s)", id="sql-bindparams"),
    pytest.param('def f():\n    """Example:\n    -----BEGIN RSA PRIVATE KEY-----\n    """', id="key-in-documentation"),
    pytest.param("def f(n):\n    query = 'SELECT ' + n\ndef g(query):\n    cur.execute(query)", id="sql-parameter"),
    pytest.param("from flask import render_template_string\nrender_template_string('<h1>{{ e }}</h1>', e=e)",
                 id="template-with-variables"),
    pytest.param("import jwt\njwt.decode(t, k, algorithms=['HS256'], verify=True)", id="jwt-verified"),
    pytest.param("q = 'SELECT 1'\nq = q + q\ncur.execute(q)", id="sql-self-reference"),
    pytest.param("PASSWORD = os.environ['DB_PASSWORD']", id="password-from-env"),
    pytest.param("password = ''\npassword = 'your-password-here'", id="password-placeholder"),
    pytest.param("PASSWORD_FIELD = 'password'\npassword = 'password'", id="password-field-name"),
    pytest.param("token = 'identifier'", id="token-without-digits"),
    pytest.param("import requests\nrequests.get(u, verify='/ca.pem')", id="tls-custom-ca"),
    pytest.param("import hashlib\nhashlib.md5(x, usedforsecurity=False)\nhashlib.sha256(x)", id="hash-ok"),
    pytest.param("import asyncio, flask\nasyncio.run(f(), debug=True)", id="asyncio-debug"),
    pytest.param("import subprocess\nsubprocess.run(['sh', 'script.sh', x])", id="shell-script-file"),
    pytest.param("import subprocess\ndef f():\n    cmd = ['sh', '-c', 'ls']\ndef g(x):\n    cmd = ['tar', '-c', x]\n"
                 "    subprocess.run(cmd)", id="same-variable-in-another-function"),
    pytest.param("import subprocess\ncmd = ['sh', 'pack.sh']\ncmd += ['tar', '-c', x]\nsubprocess.run(cmd)",
                 id="flag-belongs-to-another-program"),
])
def test_safe_code_is_not_flagged(code):
    assert analyze(code) == []


def test_fixed_command_is_low_severity():
    assert [f["severity"] for f in analyze("import os\nos.system('clear')")] == ["low"]


def test_secret_value_never_appears_in_findings():
    findings = analyze("import requests\nrequests.get(u, verify=False, password='hunter2')")
    assert {f["rule_id"] for f in findings} == {"TLS001", "SEC001"}
    assert "hunter2" not in str(findings)


@pytest.mark.parametrize("comment, reported, suppressed", [
    ("# sast: ignore", 0, 1),
    ("# sast: ignore[CMD001]", 0, 1),
    ("# sast: ignore[SQL001]", 1, 0),
])
def test_ignore_comment(comment, reported, suppressed):
    analyzer = StaticAnalyzer()
    findings = analyzer.analyze(f"import os\nos.system(x)  {comment}", "t.py")
    assert (len(findings), len(analyzer.suppressed)) == (reported, suppressed)


@pytest.mark.parametrize("code, suspicious", [
    ("import os\nos.system(x)", True),
    ("import os\nos.system('clear')", False),
    ("# handles user requests\nx = 1", False),
    ("import requests\nrequests.get(u)", False),
])
def test_risk_score_follows_findings(code, suspicious):
    assert MaliciousCodeClassifier().predict(code, analyze(code))[0] is suspicious
