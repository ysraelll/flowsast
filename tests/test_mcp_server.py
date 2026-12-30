"""The MCP server: what an AI assistant sees, and what it must not be able to reach."""
import asyncio
import json
import os
import sys

import pytest
from mcp import Client, StdioServerParameters

from flowsast.mcp_server import build_server, main, project_root

VULNERABLE = "import os\nos.system(x)\n"
FROM_REQUEST = "import os\nfrom flask import request\nos.system(request.args['c'])\n"


def call(server, tool="scan", **arguments):
    async def run():
        async with Client(server) as client:
            return await client.call_tool(tool, arguments)
    return asyncio.run(run())


@pytest.fixture
def root(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder.resolve()


def error(result):
    assert result.is_error
    return result.content[0].text


def test_tools_are_described_and_read_only(root):
    async def run():
        async with Client(build_server(root)) as client:
            return (await client.list_tools()).tools
    tools = asyncio.run(run())
    assert [t.name for t in tools] == ["scan", "scan_code"]
    assert all(t.description and t.annotations.read_only_hint for t in tools)


def test_scan_lists_the_worst_findings_first(root):
    (root / "a.py").write_text(VULNERABLE + "os.system('clear')\n")
    (root / "b.py").write_text(FROM_REQUEST)
    data = call(build_server(root)).structured_content
    assert [(f["file"], f["severity"]) for f in data["findings"]] == [("b.py", "high"), ("a.py", "medium")]
    assert data["by_severity"] == {"high": 1, "medium": 1, "low": 1}
    assert data["findings_not_shown"] == 1
    assert data["complete"] is True


def test_long_results_are_cut_and_say_so(root):
    (root / "a.py").write_text("import os\n" + "os.system(x)\n" * 5 + f"os.system(x + '{'a' * 5000}')\n")
    data = call(build_server(root), max_findings=2).structured_content
    assert (len(data["findings"]), data["findings_not_shown"]) == (2, 4)
    everything = call(build_server(root)).structured_content
    assert max(len(f["code"]) for f in everything["findings"]) < 400


def test_unread_and_ignored_code_is_disclosed(root):
    (root / "bad.py").write_text("def x(:")
    (root / "ignored.py").write_text("import os\nos.system(x)  # sast: ignore[CMD001]\n")
    (root / "tests").mkdir()
    data = call(build_server(root), exclude=["tests"]).structured_content
    assert data["complete"] is False
    assert data["not_analyzed"]["first"][0]["file"] == "bad.py"
    assert data["hidden_by_ignore_comments"]["first"] == ["ignored.py:2 CMD001"]
    assert data["excluded"] == {"count": 1, "first": ["tests"]}


@pytest.mark.parametrize("path", ["../outside.py", "..", "/", "/etc", "link.py", "linkdir"])
def test_paths_outside_the_root_are_refused(root, path):
    outside = root.parent / "outside.py"
    outside.write_text(VULNERABLE)
    (root / "link.py").symlink_to(outside)
    (root / "linkdir").symlink_to(root.parent)
    assert "outside the project folder" in error(call(build_server(root), path=path))


def test_links_leading_outside_are_not_read_during_a_scan(root):
    (root.parent / "outside.py").write_text("password = 'hunter2hunter2'\n" + VULNERABLE)
    (root / "a.py").write_text("x = 1\n")
    (root / "link.py").symlink_to(root.parent / "outside.py")
    data = call(build_server(root)).structured_content
    assert data["findings"] == []
    assert data["not_analyzed"]["first"][0]["file"] == "link.py"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_does_not_block_the_scan(root):
    os.mkfifo(root / "pipe.py")
    data = call(build_server(root)).structured_content
    assert "not a regular file" in data["not_analyzed"]["first"][0]["reason"]


@pytest.mark.parametrize("arguments, message", [
    ({"path": "missing.py"}, "does not exist"),
    ({"path": "a\0b"}, "not a valid path"),
    ({"path": "."}, "No Python files"),
    ({"min_severity": "critical"}, "min_severity"),
    ({"max_findings": 0}, "max_findings"),
])
def test_mistakes_get_a_useful_message(root, arguments, message):
    assert message in error(call(build_server(root), **arguments))


def test_scan_code(root):
    data = call(build_server(root), "scan_code", code=FROM_REQUEST).structured_content
    assert [(f["rule_id"], f["severity"], f["line"]) for f in data["findings"]] == [("CMD001", "high", 3)]
    assert call(build_server(root), "scan_code", code="x = 1").structured_content["findings"] == []
    assert not call(build_server(root), "scan_code", code="def x(:").structured_content["complete"]
    assert error(call(build_server(root), "scan_code", code="x" * 200_001))


def test_deeply_nested_code_does_not_stop_the_server(root):
    (root / "deep.py").write_text("x = " + "-" * 50_000 + "1\n")
    (root / "calls.py").write_text("x = a" + ".b()" * 2_000 + "\n")
    (root / "a.py").write_text(VULNERABLE)
    assert len(call(build_server(root)).structured_content["findings"]) == 1


def test_default_root(root, monkeypatch):
    monkeypatch.chdir(root)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert project_root(None) == root
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(root.parent))
    assert project_root(None) == root.parent
    assert project_root(str(root)) == root


def test_without_a_project_the_whole_disk_is_not_the_root(monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", os.path.abspath(os.sep))
    assert main([]) == 2
    assert "--root" in capsys.readouterr().err


def test_missing_mcp_package(root, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "mcp.server", None)
    assert main(["--root", str(root)]) == 2
    output = capsys.readouterr()
    assert "pip install" in output.err and not output.out


def test_as_a_separate_program(root):
    """The way assistants start it: over stdin and stdout."""
    (root / "a.py").write_text(FROM_REQUEST)
    server = StdioServerParameters(command=sys.executable, args=["-m", "flowsast.mcp_server", "--root", str(root)],
                                   env={"PYTHONPATH": os.getcwd()})
    result = call(server)
    assert result.structured_content["findings"][0]["severity"] == "high"
    # Clients that do not know structured results read the same data as text
    assert json.loads(result.content[0].text) == result.structured_content
