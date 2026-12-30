"""The scan pipeline: collect files, analyze them, score them."""
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from flowsast.core.ingestion import FileIngestor
from flowsast.core.sast import analyze_files
from flowsast.ml.classifier import MaliciousCodeClassifier


@dataclass
class ScanResult:
    files_scanned: int = 0
    findings: List[Dict] = field(default_factory=list)
    suppressed: List[Dict] = field(default_factory=list)
    risk_scores: Dict[str, float] = field(default_factory=dict)
    not_analyzed: List[Tuple[str, str]] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    explanations: Dict[str, str] = field(default_factory=dict)
    # Source code of the files with findings, for the optional AI explanations
    sources: Dict[str, str] = field(default_factory=dict)

    def findings_by_file(self) -> Dict[str, List[Dict]]:
        """Groups the findings by file, riskiest file first."""
        grouped: Dict[str, List[Dict]] = {}
        for finding in self.findings:
            grouped.setdefault(finding['file'], []).append(finding)
        return dict(sorted(grouped.items(), key=lambda item: (-self.risk_scores[item[0]], item[0])))


def scan(path: str, exclude: Iterable[str] = (), within: Optional[Path] = None) -> ScanResult:
    """Scans a file or folder. With `within`, links that lead out of that folder are not read."""
    ingestor = FileIngestor(path, exclude, within)
    result = ScanResult()

    readable = []
    for file_data in ingestor.collect_files():
        if file_data['content'] is None:
            result.not_analyzed.append((file_data['path'], f"Could not read file: {file_data['error']}"))
        else:
            readable.append((file_data['content'], file_data['path']))

    _analyze(readable, result)
    result.excluded = ingestor.excluded
    return result


def scan_source(code: str, name: str = 'snippet.py') -> ScanResult:
    """Scans code that is not in a file."""
    result = ScanResult()
    _analyze([(code, name)], result)
    return result


def _analyze(readable: List[Tuple[str, str]], result: ScanResult):
    classifier = MaliciousCodeClassifier()
    # All files are analyzed together, so that data can be followed between them
    for (code, file_path), (results, suppressed) in zip(readable, analyze_files(readable)):
        errors = [r for r in results if r['type'] == 'Syntax Error']
        findings = [r for r in results if r['type'] != 'Syntax Error']
        if errors:
            result.not_analyzed.append((file_path, errors[0]['description']))
        else:
            result.files_scanned += 1

        result.suppressed += suppressed
        if findings:
            result.findings += findings
            result.sources[file_path] = code
            result.risk_scores[file_path] = classifier.predict(code, findings)[1]
