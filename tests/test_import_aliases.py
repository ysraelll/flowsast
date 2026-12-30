"""The analyzer must see through every way of importing a dangerous function."""
import pytest

from flowsast.core.sast import StaticAnalyzer


def flagged(code):
    return [f["function"] for f in StaticAnalyzer().analyze(code, "t.py")]


@pytest.mark.parametrize("code, expected", [
    pytest.param("import os\nos.system(x)", "os.system", id="plain"),
    pytest.param("import os as o\no.system(x)", "os.system", id="module-alias"),
    pytest.param("from os import system\nsystem(x)", "os.system", id="from-import"),
    pytest.param("from os import system as s\ns(x)", "os.system", id="from-import-alias"),
    pytest.param("from os import *\nsystem(x)", "os.system", id="star-import"),
    pytest.param("import os.path\nos.system(x)", "os.system", id="submodule-import"),
    pytest.param("import builtins as b\nb.eval(x)", "eval", id="builtins-module"),
    pytest.param("from builtins import exec as e\ne(x)", "exec", id="builtins-from-import"),
    pytest.param("def f():\n    import os as o\n    o.system(x)", "os.system", id="inside-function"),
    pytest.param("def f():\n    s(x)\nfrom os import system as s", "os.system", id="import-after-use"),
    pytest.param(
        "try:\n    import pickle as p\nexcept ImportError:\n    import json as p\np.loads(x)",
        "pickle.loads", id="either-import-may-win"),
])
def test_dangerous_call_is_found(code, expected):
    assert flagged(code) == [expected]


@pytest.mark.parametrize("code", [
    pytest.param("from platform import system\nsystem()", id="same-name-other-module"),
    pytest.param("import mytools as os\nos.system(x)", id="other-module-named-os"),
    pytest.param("from .os import system\nsystem(x)", id="relative-import"),
    pytest.param("from . import os\nos.system(x)", id="relative-module"),
    pytest.param("from math import *\nsystem(x)", id="harmless-star-import"),
    pytest.param("load_table().eval('a + b')", id="method-on-call-result"),
    pytest.param("from os import system\nget_client().system(x)", id="method-matching-import"),
])
def test_unrelated_call_is_not_flagged(code):
    assert flagged(code) == []
