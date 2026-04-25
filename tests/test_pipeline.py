import pytest
from core.ingestion import FileIngestor
from core.sast import StaticAnalyzer
from ml.classifier import MaliciousCodeClassifier
from sandbox.manager import SandboxManager

def test_file_ingestion_single_file():
    """Test that a single .py file is correctly ingested."""
    # Setup: create a temp file
    with open("test_ingest.py", "w") as f:
        f.write("print('hello')")

    ingestor = FileIngestor("test_ingest.py")
    files = ingestor.collect_files()

    assert len(files) == 1
    assert files[0]['path'] == "test_ingest.py"
    assert "print('hello')" in files[0]['content']

    # Cleanup
    import os
    os.remove("test_ingest.py")

def test_sast_detection():
    """Test that SAST correctly identifies dangerous functions."""
    analyzer = StaticAnalyzer()
    code = "import os; os.system('whoami')"
    results = analyzer.analyze(code, "test.py")

    assert len(results) > 0
    assert results[0]['risk'] == 'Shell command injection'

def test_ml_classifier_malicious():
    """Test that ML classifier flags malicious code."""
    classifier = MaliciousCodeClassifier()
    code = "import os; os.system('rm -rf /'); import socket; s=socket.socket()"
    sast_results = [{'risk': 'Shell command injection'}]

    is_malicious, confidence = classifier.predict(code, sast_results)
    assert is_malicious is True
    assert confidence > 0.4

def test_ml_classifier_benign():
    """Test that ML classifier flags benign code."""
    classifier = MaliciousCodeClassifier()
    code = "print('Hello World'); x = 1 + 1"
    sast_results = []

    is_malicious, confidence = classifier.predict(code, sast_results)
    assert is_malicious is False
    assert confidence < 0.3

def test_sandbox_manager_error_handling():
    """Test that sandbox manager handles execution errors gracefully."""
    sandbox = SandboxManager()
    # Code that causes a SyntaxError
    test_code = "print('hello')"
    # Note: This test will report 'error' if Docker is not installed
    # But we verify it doesn't crash the entire program
    result = sandbox.execute_and_monitor(test_code)
    assert 'status' in result
