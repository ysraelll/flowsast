"""Following user input from one file to another."""
import pytest

from flowsast.pipeline import scan

VIEW = "from flask import request\n"
RUN = "import os\ndef run(cmd):\n    os.system(cmd)\n"


@pytest.fixture
def analyze(tmp_path):
    """Scans a dict of {relative path: code}. Returns {(file, rule): finding}, without low severity."""
    def _analyze(files):
        for name, code in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code, encoding="utf-8")
        result = scan(str(tmp_path))
        assert result.not_analyzed == []
        return {(f["file"][len(str(tmp_path)) + 1:], f["rule_id"]): f
                for f in result.findings if f["severity"] != "low"}
    return _analyze


@pytest.mark.parametrize("files", [
    pytest.param({"web.py": VIEW + "from tools import run\nrun(request.args['c'])", "tools.py": RUN}, id="from-import"),
    pytest.param({"web.py": VIEW + "from tools import run as r\nr(cmd=request.args['c'])", "tools.py": RUN},
                 id="alias-and-keyword"),
    pytest.param({"web.py": VIEW + "import tools\ntools.run(request.args['c'])", "tools.py": RUN}, id="import-module"),
    pytest.param({"web.py": VIEW + "from tools import *\nrun(request.args['c'])", "tools.py": RUN}, id="star-import"),
    pytest.param({"web.py": VIEW + "from tools import run\nrun(*request.args.getlist('c'))", "tools.py": RUN},
                 id="unpacked-arguments"),
    pytest.param({"app/__init__.py": "", "app/web.py": VIEW + "from .tools import run\nrun(request.args['c'])",
                  "app/tools.py": RUN}, id="relative-import"),
    pytest.param({"app/__init__.py": "", "app/web/__init__.py": "", "app/tools.py": RUN,
                  "app/web/views.py": VIEW + "from ..tools import run\nrun(request.args['c'])"}, id="parent-import"),
    pytest.param({"app/__init__.py": "", "app/tools/__init__.py": "from .shell import run", "app/tools/shell.py": RUN,
                  "app/web.py": VIEW + "from app.tools import run\nrun(request.args['c'])"}, id="re-exported"),
    pytest.param({"src/app/__init__.py": "", "src/app/tools.py": RUN,
                  "src/app/web.py": VIEW + "from app.tools import run\nrun(request.args['c'])"}, id="src-folder"),
    pytest.param({"web.py": VIEW + "from tools import T\nT.run(request.args['c'])",
                  "tools.py": "import os\nclass T:\n    @staticmethod\n    def run(cmd):\n        os.system(cmd)"},
                 id="static-method"),
    pytest.param({"web.py": VIEW + "from tools import T\nT.run(request.args['c'])",
                  "tools.py": "import os\nclass T:\n    @classmethod\n    def run(cls, cmd):\n        os.system(cmd)"},
                 id="class-method"),
    pytest.param({"web.py": VIEW + "from a import f\nf(request.args['c'])",
                  "a.py": "from tools import run\ndef f(x):\n    run('ping ' + x)", "tools.py": RUN}, id="three-files"),
    pytest.param({"src.py": VIEW + "def host():\n    return request.args['h']",
                  "tools.py": "import os\nfrom src import host\nos.system(host())"}, id="returned-from-a-file"),
    pytest.param({"web.py": VIEW + "from tools import run\nrun(request.args['c'])",
                  "tools.py": "import os\nimport web\ndef run(cmd):\n    os.system(cmd)"}, id="circular-import"),
])
def test_input_is_followed_into_another_file(analyze, files):
    findings = analyze(files)
    [finding] = [f for (_, rule), f in findings.items() if rule == "CMD001"]
    assert finding["severity"] == "high"


@pytest.mark.parametrize("files", [
    pytest.param({"web.py": VIEW + "from tools import run\nrun('ls')", "tools.py": RUN}, id="fixed-argument"),
    pytest.param({"web.py": VIEW + "from tools import other\nother(request.args['c'])",
                  "tools.py": RUN + "def other(x):\n    pass"}, id="other-function"),
    pytest.param({"web.py": VIEW + "from tools import run\nrun(request.args['c'])", "a/tools.py": RUN,
                  "b/tools.py": RUN}, id="unclear-which-file"),
    pytest.param({"web.py": VIEW + "import logging\nlogging.run(request.args['c'])", "logging.py": RUN},
                 id="standard-library-name"),
    pytest.param({"web.py": VIEW + "from clean import number\nfrom tools import run\nrun(number(request.args['c']))",
                  "clean.py": "def number(x):\n    return int(x)", "tools.py": RUN}, id="cleaned-in-another-file"),
    pytest.param({"web.py": VIEW + "from db import find\nfrom tools import run\nrun(find(Record.by_id, request.args['id']))",
                  "db.py": "def find(lookup, *args):\n    return lookup(*args)", "tools.py": RUN},
                 id="record-found-by-user-input"),
    pytest.param({"web.py": VIEW + "tools = load()\ntools.run(request.args['c'])", "tools.py": RUN},
                 id="variable-named-like-a-file"),
])
def test_unknown_origin_stays_medium(analyze, files):
    findings = analyze(files)
    assert {f["severity"] for (_, rule), f in findings.items() if rule == "CMD001"} == {"medium"}


def test_certainty_is_not_mixed_between_callers(analyze):
    """One caller passes known input that is no path, the other only possibly a path."""
    assert analyze({
        "web.py": "from flask import Flask, request\nfrom tools import read\napp = Flask('x')\n"
                  "@app.route('/<name>')\ndef a(name):\n    read('/data/' + name)\n"
                  "def b():\n    read(find(request.args['id']))\n",
        "tools.py": "def read(path):\n    return open(path)",
    }) == {}


def test_aiohttp_view_with_query_in_another_file(analyze, tmp_path):
    finding = analyze({
        "views.py": "from aiohttp.web import Request\nfrom dao import Student\nasync def add(request: Request):\n"
                    "    data = await request.post()\n    await Student.create(data['name'])",
        "dao.py": "class Student:\n    @staticmethod\n    async def create(name):\n"
                  "        q = \"INSERT INTO s VALUES ('%(n)s')\" % {'n': name}\n        await cur.execute(q)",
    })["dao.py", "SQL001"]
    assert finding["severity"] == "high"
    assert finding["input_from"] == {"file": str(tmp_path / "views.py"), "line": 4}


def test_finding_says_where_the_input_comes_from(analyze, tmp_path):
    findings = analyze({"web.py": VIEW + "from tools import run\n\nrun(request.args['c'])", "tools.py": RUN})
    finding = findings["tools.py", "CMD001"]
    assert finding["input_from"] == {"file": str(tmp_path / "web.py"), "line": 4}


def test_lookup_by_user_input_does_not_return_user_input(analyze):
    assert analyze({
        "web.py": VIEW + "from flask import send_file\nfrom export import dump\nsend_file(dump(request.args['t']))",
        "export.py": "from io import BytesIO\nTABLES = {'a': dump_a}\ndef dump(name):\n    return TABLES.get(name)()\n",
    }) == {}


def test_input_stored_in_an_object_is_still_followed(analyze):
    assert ("web.py", "PATH001") in analyze({
        "web.py": VIEW + "from box import wrap\nopen(wrap(request.args['f']).name)",
        "box.py": "def wrap(name):\n    box = make()\n    box.name = name\n    return box",
    })


def test_file_nested_too_deeply_does_not_hide_flows(tmp_path):
    """Its functions cannot be followed, so input passed through them must stay suspicious."""
    (tmp_path / "web.py").write_text(VIEW + "from deep import same\nopen(same(request.args['f']))")
    (tmp_path / "deep.py").write_text("def same(x):\n    return x\ny = " + " + ".join(["a"] * 2000))
    result = scan(str(tmp_path))
    assert [f["rule_id"] for f in result.findings] == ["PATH001"]
    assert len(result.not_analyzed) == 1
