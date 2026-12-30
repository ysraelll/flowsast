"""Problems the scanner is known to miss.

Each test states the CORRECT behavior and is marked xfail because the scanner
does not do it yet. strict=True makes a test fail once its gap is fixed, as a
reminder to move it to the regular tests.
"""
import pytest

from flowsast.core.sast import StaticAnalyzer


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="not detected yet")
@pytest.mark.parametrize("code", [
    pytest.param("import subprocess\nopts = {'shell': True}\nsubprocess.run(cmd, **opts)", id="shell-in-kwargs"),
    pytest.param("import os\nlist(map(os.system, commands))", id="passed-as-callback"),
    pytest.param("import os\nvars(os)['system'](x)", id="module-dictionary"),
    pytest.param("def q(n):\n    return f\"SELECT * FROM u WHERE n='{n}'\"\ncur.execute(q(n))",
                 id="sql-built-in-another-function"),
])
def test_vulnerable_code_is_flagged(code):
    assert StaticAnalyzer().analyze(code, "t.py")
