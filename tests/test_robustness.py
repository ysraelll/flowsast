"""Regression tests: one bad file must never crash or silently shrink a scan."""
import pytest

from flowsast.core.ingestion import FileIngestor
from flowsast.core.sast import StaticAnalyzer
from flowsast.pipeline import scan


@pytest.fixture
def scan_files(tmp_path):
    """Runs the full pipeline on a dict of {relative path: bytes}."""
    def _scan(files, **options):
        for name, content in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return scan(str(tmp_path), **options)
    return _scan


VULNERABLE = b"import os\nos.system(cmd)\n"


@pytest.mark.parametrize("bad_content", [
    pytest.param(b"def broken(:\n", id="syntax-error"),
    pytest.param(b"x = '\xff\xfe'\n", id="undecodable-bytes"),
    pytest.param(b"x = 1\x00\n", id="null-byte"),
])
def test_bad_file_is_reported_and_scan_continues(scan_files, bad_content):
    result = scan_files({"a_bad.py": bad_content, "z_good.py": VULNERABLE})

    assert ["a_bad.py" in path for path, _ in result.not_analyzed] == [True]
    assert result.files_scanned == 1
    assert ["z_good.py" in f["file"] for f in result.findings] == [True]


@pytest.mark.parametrize("error", [ValueError, RecursionError, MemoryError])
def test_analyzer_survives_other_parser_errors(monkeypatch, error):
    """Python < 3.12 raises ValueError on null bytes; huge nesting raises the others."""
    def fail(_):
        raise error("parser gave up")

    monkeypatch.setattr("flowsast.core.sast.ast.parse", fail)
    results = StaticAnalyzer().analyze("x = 1", "t.py")
    assert [r["type"] for r in results] == ["Syntax Error"]


@pytest.mark.parametrize("content", [
    pytest.param(b"\xef\xbb\xbf" + VULNERABLE, id="utf8-bom"),
    pytest.param(b"# -*- coding: latin-1 -*-\n# caf\xe9\n" + VULNERABLE, id="latin-1"),
])
def test_valid_python_encodings_are_scanned(tmp_path, content):
    """Python runs these files, so the scanner must be able to read them."""
    path = tmp_path / "encoded.py"
    path.write_bytes(content)

    [data] = FileIngestor(str(path)).collect_files()
    results = StaticAnalyzer().analyze(data["content"], data["path"])
    assert [r.get("function") for r in results] == ["os.system"]


def test_same_named_files_are_kept_apart(scan_files):
    result = scan_files({"a/utils.py": VULNERABLE, "b/utils.py": VULNERABLE})
    assert len(result.findings_by_file()) == 2


def test_excluded_paths_are_skipped_but_disclosed(scan_files):
    result = scan_files({
        "app.py": VULNERABLE, "venv/lib.py": VULNERABLE,
        "tests/test_app.py": VULNERABLE, "gen/x_pb2.py": VULNERABLE,
    }, exclude=["tests/", "*_pb2.py"])
    assert ["app.py" in f["file"] for f in result.findings] == [True]
    assert len(result.excluded) == 3
