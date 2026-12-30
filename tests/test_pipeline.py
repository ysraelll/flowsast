from flowsast.core.ingestion import FileIngestor
from flowsast.core.sast import StaticAnalyzer
from flowsast.ml.classifier import MaliciousCodeClassifier

def test_file_ingestion_single_file(tmp_path):
    """Test that a single .py file is correctly ingested."""
    path = tmp_path / "test_ingest.py"
    path.write_text("print('hello')", encoding="utf-8")

    files = FileIngestor(str(path)).collect_files()

    assert len(files) == 1
    assert files[0]['path'] == str(path)
    assert "print('hello')" in files[0]['content']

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
