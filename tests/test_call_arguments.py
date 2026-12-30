"""Some calls are only dangerous with certain arguments."""
import pytest

from flowsast.core.sast import StaticAnalyzer


def flagged(code):
    imports = "import subprocess\nimport yaml\n"
    return [f["function"] for f in StaticAnalyzer().analyze(imports + code, "t.py")]


@pytest.mark.parametrize("code, expected", [
    pytest.param("subprocess.run(cmd, shell=True)", "subprocess.run", id="run"),
    pytest.param("subprocess.call(cmd, shell=True)", "subprocess.call", id="call"),
    pytest.param("subprocess.Popen(cmd, shell=True)", "subprocess.Popen", id="popen"),
    pytest.param("subprocess.check_call(cmd, shell=True)", "subprocess.check_call", id="check_call"),
    pytest.param("subprocess.check_output(cmd, shell=True)", "subprocess.check_output", id="check_output"),
    pytest.param("subprocess.run(cmd, shell=1)", "subprocess.run", id="truthy-number"),
    pytest.param("subprocess.run(cmd, shell=use_shell)", "subprocess.run", id="unknown-value"),
    pytest.param("subprocess.Popen(cmd, -1, None, None, None, None, None, True, True)",
                 "subprocess.Popen", id="positional-shell"),
    pytest.param("from subprocess import run as r\nr(cmd, shell=True)", "subprocess.run", id="aliased"),
    pytest.param("subprocess.getoutput(cmd)", "subprocess.getoutput", id="getoutput-always-shell"),
    pytest.param("subprocess.getstatusoutput(cmd)", "subprocess.getstatusoutput",
                 id="getstatusoutput-always-shell"),
    pytest.param("yaml.load(d)", "yaml.load", id="yaml-no-loader"),
    pytest.param("yaml.load(d, Loader=yaml.UnsafeLoader)", "yaml.load", id="yaml-unsafe-loader"),
    pytest.param("yaml.load(d, Loader=loader)", "yaml.load", id="yaml-unknown-loader"),
    pytest.param("yaml.load_all(d, yaml.Loader)", "yaml.load_all", id="yaml-load_all"),
    pytest.param("yaml.unsafe_load(d)", "yaml.unsafe_load", id="yaml-unsafe_load"),
    pytest.param("from evil import SafeLoader\nyaml.load(d, Loader=SafeLoader)", "yaml.load",
                 id="yaml-fake-safeloader"),
    pytest.param("try:\n    from yaml import SafeLoader as L\nexcept ImportError:\n"
                 "    from yaml import UnsafeLoader as L\nyaml.load(d, Loader=L)", "yaml.load",
                 id="yaml-loader-may-be-unsafe"),
])
def test_dangerous_arguments_are_flagged(code, expected):
    assert flagged(code) == [expected]


@pytest.mark.parametrize("code", [
    pytest.param("subprocess.run(['ls', '-l'])", id="no-shell"),
    pytest.param("subprocess.run(['ls'], shell=False)", id="shell-false"),
    pytest.param("from subprocess import Popen\nPopen(['ls'])", id="aliased-no-shell"),
    pytest.param("yaml.load(d, Loader=yaml.SafeLoader)", id="yaml-keyword"),
    pytest.param("yaml.load(d, yaml.CSafeLoader)", id="yaml-positional"),
    pytest.param("from yaml import SafeLoader as L\nyaml.load(d, Loader=L)", id="yaml-aliased"),
    pytest.param("try:\n    from yaml import CSafeLoader as L\nexcept ImportError:\n"
                 "    from yaml import SafeLoader as L\nyaml.load(d, Loader=L)", id="yaml-both-safe"),
    pytest.param("yaml.safe_load(d)", id="yaml-safe_load"),
])
def test_safe_arguments_are_not_flagged(code):
    assert flagged(code) == []
