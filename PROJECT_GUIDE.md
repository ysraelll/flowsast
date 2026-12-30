# Project Guide

## Structure
- `flowsast/cli.py`: Command line options and exit codes. The `cli.py` next to this guide only starts it.
- `flowsast/mcp_server.py`: MCP server for AI coding assistants (`flowsast-mcp`).
- `flowsast/pipeline.py`: The scan pipeline. `scan(path)` returns a `ScanResult`.
- `flowsast/core/rules.py`: Rules (severity, CWE, fix) and the list of dangerous functions.
- `flowsast/core/sast.py`: The analyzer that applies the rules to parsed code.
- `flowsast/core/dataflow.py`: Follows user input through the code, for path traversal and for judging severity.
- `flowsast/core/project.py`: Connects files, so that data is followed from one to another.
- `flowsast/core/ingestion.py`: Finds and reads files.
- `flowsast/core/output.py`: Text, JSON, SARIF and Markdown output.
- `flowsast/ml/classifier.py`: Risk score per file (fixed rules, not a trained model).
- `flowsast/llm/reporter.py`: Optional AI explanations through Ollama.
- `benchmarks/`: Accuracy comparison with Bandit.
- `pyproject.toml`: Package details and the `flowsast` and `flowsast-mcp` commands.
- `.github/workflows/tests.yml`: Runs the tests on GitHub.
- `examples/`: Vulnerable code for trying the scanner.
- `tests/`: Tests. `test_known_gaps.py` lists what the scanner still misses.

## Adding a dangerous function
Add one line to `DANGEROUS_CALLS` in `flowsast/core/rules.py`, then a test for a
vulnerable and a safe use. Aliases and imports are handled automatically.
