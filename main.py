import os
from core.ingestion import FileIngestor
from core.sast import StaticAnalyzer
from ml.classifier import MaliciousCodeClassifier
from llm.reporter import LLMReporter

def run_pipeline(path: str, model: str = "gemma4"):
    print(f"--- Starting Professional Security Analysis for: {path} ---")
    print(f"[*] Using LLM Model: {model}")

    # 1. Ingestion
    ingestor = FileIngestor(path)
    files = ingestor.collect_files()
    print(f"Collected {len(files)} files.")

    # 2. SAST (Static Analysis)
    sast = StaticAnalyzer()
    # 3. ML Classification
    ml = MaliciousCodeClassifier()
    # 4. LLM Report
    reporter = LLMReporter(model=model)

    for file_data in files:
        print(f"\nAnalyzing {file_data['path']}...")

        # Static Analysis
        sast_results = sast.analyze(file_data['content'], file_data['path'])
        if sast_results:
            print(f"  [!] SAST found {len(sast_results)} potential vulnerabilities.")
            for issue in sast_results:
                print(f"      - Line {issue['line']}: {issue['risk']}")
        else:
            print("  [+] SAST: No obvious vulnerabilities found.")

        # ML Analysis
        is_suspicious, confidence = ml.predict(file_data['content'], sast_results)
        status = "SUSPICIOUS" if is_suspicious else "BENIGN"
        print(f"  [ML] Analysis: {status} (Confidence: {confidence:.2f})")

        # LLM Professional Reporting (If SAST flags or ML is suspicious)
        if is_suspicious or sast_results:
            print("  [*] Generating Professional Security Report...")
            report = reporter.generate_report(
                file_data['path'],
                file_data['content'],
                sast_results,
                {"status": "N/A", "note": "Static Analysis only"},
                confidence
            )
            report_filename = f"report_{os.path.basename(file_data['path'])}.md"
            with open(report_filename, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"  [+] Report saved to {report_filename}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        run_pipeline(sys.argv[1])
    else:
        print("Usage: python main.py <path>")
