# Project Guide

## Structure
- `ai_sast/cli.py`: Command line options and exit codes. The `cli.py` next to this guide only starts it.
- `ai_sast/mcp_server.py`: MCP server for AI coding assistants (`ai-sast-mcp`).
- `ai_sast/pipeline.py`: The scan pipeline. `scan(path)` returns a `ScanResult`.
- `ai_sast/core/rules.py`: Rules (severity, CWE, fix) and the list of dangerous functions.
- `ai_sast/core/sast.py`: The analyzer that applies the rules to parsed code.
- `ai_sast/core/dataflow.py`: Follows user input through the code, for path traversal and for judging severity.
- `ai_sast/core/project.py`: Connects files, so that data is followed from one to another.
- `ai_sast/core/ingestion.py`: Finds and reads files.
- `ai_sast/core/output.py`: Text, JSON, SARIF and Markdown output.
- `ai_sast/ml/classifier.py`: Risk score per file (fixed rules, not a trained model).
- `ai_sast/llm/reporter.py`: Optional AI explanations through Ollama.
- `benchmarks/`: Accuracy comparison with Bandit.
- `pyproject.toml`: Package details and the `ai-sast` and `ai-sast-mcp` commands.
- `.github/workflows/tests.yml`: Runs the tests on GitHub.
- `examples/`: Vulnerable code for trying the scanner.
- `tests/`: Tests. `test_known_gaps.py` lists what the scanner still misses.

## Adding a dangerous function
Add one line to `DANGEROUS_CALLS` in `ai_sast/core/rules.py`, then a test for a
vulnerable and a safe use. Aliases and imports are handled automatically.
