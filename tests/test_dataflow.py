"""Following user input from a web request to the place where it does harm."""
import textwrap

import pytest

from flowsast.core.sast import StaticAnalyzer

HEADER = "import os, pathlib, shlex, sqlite3\nfrom flask import Flask, abort, request, send_file\napp = Flask('x')\n"


def analyze(body):
    """Analyzes statements as the body of a web page handler."""
    return StaticAnalyzer().analyze(HEADER + "def page():\n" + textwrap.indent(body, "    "), "t.py")


def analyze_file(code):
    return StaticAnalyzer().analyze(HEADER + code, "t.py")


def rules(findings):
    return [f["rule_id"] for f in findings]


@pytest.mark.parametrize("body", [
    pytest.param("open(request.args['f'])", id="direct"),
    pytest.param("n = request.args.get('f')\np = f'/data/{n}'\nopen(p)", id="through-variables"),
    pytest.param("n = request.form['f'] or 'x'\nopen(os.path.join('/data', n))", id="join"),
    pytest.param("p = pathlib.Path('/data') / request.args['f']\np.read_text()", id="pathlib"),
    pytest.param("d = {'a': 'x', 'b': request.args['f']}\nopen(d['b'])", id="dict-item"),
    pytest.param("n = 'x'\nif COND:\n    n = request.args['f']\nopen(n)", id="one-branch"),
    pytest.param("for n in request.args.getlist('f'):\n    os.remove('/data/' + n)", id="loop"),
    pytest.param("n = ''\nfor c in request.args['f']:\n    open(n)\n    n += c", id="second-loop-pass"),
    pytest.param("try:\n    n = request.args['f']\n    g()\nexcept KeyError:\n    pass\nopen(n)", id="try"),
    pytest.param("f = request.files['f']\nf.save(os.path.join('/up', f.filename))", id="upload-name"),
    pytest.param("return send_file('/data/' + request.args['f'])", id="send_file"),
    pytest.param("n = request.args['f'].replace('../', '')\nopen('/data/' + n)", id="replace-is-bypassable"),
    pytest.param("n = request.args['f']\nif '../' in n:\n    abort(400)\nopen(os.path.join('/data', n))",
                 id="dotdot-check-misses-absolute-path"),
    pytest.param("n = request.args['f']\nif '../' in n:\n    print('bad')\nopen('/data/' + n)", id="check-without-stop"),
    pytest.param("from urllib.parse import unquote\nn = unquote(os.path.basename(request.args['f']))\nopen('/data/' + n)",
                 id="decoding-undoes-cleaning"),
    pytest.param("import base64\nn = request.args['f']\nif not n.isalnum():\n    abort(400)\nopen(base64.b64decode(n))",
                 id="decoding-after-character-check"),
    pytest.param("p = os.path.join('/data', request.args['f'])\nif not p.startswith('/data/'):\n    abort(400)\nopen(p)",
                 id="startswith-without-resolving"),
])
def test_path_traversal_is_flagged(body):
    assert rules(analyze(body)) == ["PATH001"]


@pytest.mark.parametrize("body", [
    pytest.param("open('/data/x')", id="fixed"),
    pytest.param("storage.save(find(request.args['id']), data)", id="save-of-something-else"),
    pytest.param("open(load_name())", id="not-from-a-request"),
    pytest.param("n = request.args['f']\nn = 'x'\nopen(n)", id="overwritten"),
    pytest.param("d = {'a': 'x', 'b': request.args['f']}\nopen(d['a'])", id="other-dict-item"),
    pytest.param("n = request.args['f']\nif '../' in n:\n    abort(400)\nopen('/data/' + n)", id="dotdot-rejected"),
    pytest.param("n = request.args['f']\nif '..' in n or n.startswith('/'):\n    return 'no'\nopen(os.path.join('/data', n))",
                 id="dotdot-and-absolute-rejected"),
    pytest.param("p = (pathlib.Path('/data') / request.args['f']).resolve()\nif not p.is_relative_to('/data'):\n"
                 "    abort(400)\np.read_text()", id="is_relative_to"),
    pytest.param("p = os.path.realpath(os.path.join('/data', request.args['f']))\nif not p.startswith('/data/'):\n"
                 "    abort(400)\nopen(p)", id="realpath-startswith"),
    pytest.param("p = os.path.realpath('/data/' + request.args['f'])\nif os.path.commonpath(['/data', p]) != '/data':\n"
                 "    abort(400)\nopen(p)", id="commonpath"),
    pytest.param("n = request.args['f']\nif n not in ('a', 'b'):\n    abort(404)\nopen(n)", id="allowlist"),
    pytest.param("open('/data/' + os.path.basename(request.args['f']))", id="basename"),
    pytest.param("from werkzeug.utils import secure_filename as s\nopen('/data/' + s(request.args['f']))",
                 id="secure_filename"),
    pytest.param("open(f\"/data/{int(request.args['id'])}.txt\")", id="number"),
    pytest.param("n = request.args.get('n', 1, type=int)\nopen(f'/data/{n}')", id="number-by-type-argument"),
    pytest.param("open('/data/' + request.path.split('/')[1])", id="piece-between-slashes"),
    pytest.param("k = 'ABC'[1]\nmatch k:\n    case 'A':\n        n = request.args['f']\n    case _:\n        n = 'x'\nopen(n)",
                 id="fixed-match"),
    pytest.param("open('/data/' + request.method)", id="harmless-request-attribute"),
])
def test_safe_path_is_not_flagged(body):
    assert analyze(body) == []


@pytest.mark.parametrize("code, expected", [
    pytest.param("def read(name):\n    return open(name)\ndef page():\n    return read(request.args['f'])",
                 ["PATH001"], id="into-a-function"),
    pytest.param("def name():\n    return request.args['f']\ndef page():\n    return open(name())",
                 ["PATH001"], id="out-of-a-function"),
    pytest.param("class A:\n    def read(self, name):\n        return open(name)\n    def get(self):\n"
                 "        return self.read(request.args['f'])", ["PATH001"], id="method"),
    pytest.param("def clean(name):\n    return os.path.basename(name)\ndef page():\n    return open(clean(request.args['f']))",
                 [], id="cleaning-function"),
    pytest.param("def read(name):\n    return open(name)\ndef page():\n    return read('x')", [], id="fixed-argument"),
    pytest.param("@app.route('/<path:name>')\ndef page(name):\n    return open('/data/' + name)",
                 ["PATH001"], id="route-path"),
    pytest.param("@app.route('/<name>')\ndef page(name):\n    os.system('ping ' + name)",
                 ["CMD001"], id="route-name-in-command"),
    pytest.param("@app.route('/<any(css,js):n>')\ndef page(n):\n    os.system(f'ls {n}')", [], id="route-fixed-choice"),
    pytest.param("@app.route('/<int:n>')\ndef page(n):\n    os.system(f'kill {n}')", [], id="route-number"),
    pytest.param("def view(request):\n    return open(request.GET['f'])", ["PATH001"], id="django-view"),
])
def test_flow_across_functions(code, expected):
    assert [f["rule_id"] for f in analyze_file(code) if f["severity"] != "low"] == expected


@pytest.mark.parametrize("body, severity", [
    pytest.param("os.system('ping ' + request.args['h'])", "high", id="from-request"),
    pytest.param("os.system('ping ' + get_host())", "medium", id="unknown-origin"),
    pytest.param("h = 'localhost'\nos.system('ping ' + h)", "low", id="fixed-variable"),
    pytest.param("os.system('ping ' + shlex.quote(request.args['h']))", "low", id="quoted"),
    pytest.param("h = os.path.basename(request.args['h'])\nos.system('ping ' + h)", "high", id="wrong-kind-of-cleaning"),
    pytest.param("c = ['a']\nfill(c)\nos.system(c[0])", "medium", id="list-changed-elsewhere"),
    pytest.param("c = ['a']\nd = c\nd[0] = request.args['h']\nos.system(c[0])", "medium", id="list-with-two-names"),
    pytest.param("DEBUG = False\nif DEBUG:\n    os.system(request.args['h'])", "high", id="disabled-code-is-still-reported"),
])
def test_command_severity_uses_data_flow(body, severity):
    assert [(f["rule_id"], f["severity"]) for f in analyze(body)] == [("CMD001", severity)]


def test_module_variable_changed_through_global_is_not_fixed():
    code = "CMD = 'ls'\ndef change(x):\n    global CMD\n    CMD = x\ndef run():\n    os.system(CMD)\n"
    assert [f["severity"] for f in analyze_file(code)] == ["medium"]


@pytest.mark.parametrize("call", [
    "os.system({})", "eval({})", "pickle.loads({})", "db.execute('SELECT * FROM t WHERE n=' + {})",
    "render_template_string('<p>' + {})",
])
def test_severity_depends_on_where_the_input_comes_from(call):
    imports = "import pickle\nfrom flask import render_template_string\n"
    assert [f["severity"] for f in analyze(imports + call.format("request.args['x']"))] == ["high"]
    assert [f["severity"] for f in analyze(imports + call.format("load()"))] == ["medium"]


def test_problems_that_need_no_input_stay_high():
    found = analyze("import requests\nrequests.get(u, verify=False)\nPASSWORD = 'hunter2'")
    assert [f["severity"] for f in found] == ["high", "high"]


def test_sql_with_only_numbers_or_fixed_text_is_safe():
    assert analyze("n = int(request.args['n'])\ndb.execute(f'SELECT * FROM t LIMIT {n}')") == []
    assert analyze("t = 'users'\ndb.execute('SELECT * FROM ' + t)") == []
    assert rules(analyze("db.execute('SELECT * FROM ' + request.args['t'])")) == ["SQL001"]


def test_template_injection_from_a_request_is_high():
    found = analyze("from flask import render_template_string\nt = '<h3>%s</h3>' % request.url\nrender_template_string(t)")
    assert [(f["rule_id"], f["severity"]) for f in found] == [("TPL001", "high")]


@pytest.mark.parametrize("body, severity, from_request", [
    ("open(request.args['f'])", "high", True),
    ("open(change(request.args['f']))", "medium", False),
    ("open(change(request.args['f']) + request.args['g'])", "high", True),
])
def test_input_through_an_unseen_function_is_only_possible(body, severity, from_request):
    [finding] = analyze(body)
    assert (finding["rule_id"], finding["severity"], finding["from_request"]) == ("PATH001", severity, from_request)
    assert finding["input_from"]["line"] == 5


def test_finding_says_whether_input_comes_from_a_request():
    found = analyze("os.system(request.args['h'])\nos.system(get_host())")
    assert [f["from_request"] for f in found] == [True, False]


def test_extreme_nesting_is_disclosed_and_other_rules_still_run():
    code = "import os\nos.system(cmd)\nx = " + " + ".join(["a"] * 2000) + "\n"
    kinds = [f["type"] for f in StaticAnalyzer().analyze(code, "t.py")]
    assert sorted(kinds) == ["Syntax Error", "Vulnerability"]


def test_deeply_nested_loops_finish_quickly():
    code = "".join("    " * i + f"for x{i} in y:\n" for i in range(18)) + "    " * 18 + "pass\n"
    assert StaticAnalyzer().analyze(code, "t.py") == []


def test_parameter_named_request_needs_a_web_framework():
    code = "def show(request):\n    return open(request.topic + '.html')\n"
    assert StaticAnalyzer().analyze(code, "t.py") == []
    assert rules(StaticAnalyzer().analyze("from django.views import View\n" + code, "t.py")) == ["PATH001"]
