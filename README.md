# 🛡️ AI Vulnerability Scanner (SAST)

[![Tests](https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Finds security problems in Python code **without running it**. Fixed rules decide what is reported; a local language model can optionally explain the findings.

## 🚀 Quick start

You need **Python 3.11+**. The scanner itself uses no other packages.

```bash
pipx install git+https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST.git
ai-sast path/to/your/project
```

No `pipx`? Use `pip install` with the same address inside a virtual environment. Or run it without installing:

```bash
git clone https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST.git
cd AI-Vulnerability-Scanner-SAST
python cli.py examples/vulnerable_app.py   # try the demo
```

```text
HIGH   line 18: Shell command injection in os.system(), input from a web request  [CMD001, CWE-78]
       run_command("ping -c 1 " + request.args["host"])
       Fix: Pass a list of arguments to subprocess.run() and leave shell=False.
```

## 🔍 What it detects

| Rule | Problem | Severity |
|---|---|---|
| CMD001 | Shell command injection | Depends on input |
| EXEC001 | Arbitrary code execution (`eval`, `exec`) | Depends on input |
| DES001 | Unsafe deserialization (`pickle`, `yaml.load`, ...) | Depends on input |
| SQL001 | SQL built from strings | Depends on input |
| TPL001 | Template injection (`render_template_string`) | Depends on input |
| PATH001 | Path traversal: a web request chooses the file | High |
| SEC001 | Hardcoded passwords and keys | High |
| TLS001 | Certificate checks turned off | High |
| JWT001 | Login tokens (JWT) accepted without checking the signature | High |
| HASH001 | MD5 and SHA-1 | Medium |
| TMP001 | `tempfile.mktemp` | Medium |
| DBG001 | Flask debug mode | Medium |

Where severity depends on input, it means:

- **High:** the input is known to come from a web request.
- **Medium:** the origin is unknown, or the input only possibly comes from a request because it passed through code the scanner cannot see. Do not ignore these.
- **Low:** the input is fixed or cleaned.

A scan fails at medium by default, so both high and medium findings are caught.

It follows data from web requests (Flask, Django, FastAPI and others) through variables, branches and functions, also from one file to another, and recognizes common checks and cleaning functions. The scanner follows import aliases (`from os import system as s`), simple variables and `getattr(os, "system")`, and it accepts safe forms such as `yaml.load(..., Loader=SafeLoader)`.

## ⚙️ Options

| Option | Purpose |
|---|---|
| `--format text\|json\|sarif\|markdown` | Output format |
| `--output FILE` | Save the output to a file |
| `--report FILE` | Also write a Markdown report |
| `--fail-on low\|medium\|high\|never` | Lowest severity that fails the scan (default: medium) |
| `--exclude PATTERN` | Skip a file or folder; can be repeated |
| `--ai`, `--model NAME` | Add AI explanations |

**Exit codes:** `0` passed, `1` findings, `2` error or some files could not be analyzed.

**False alarm?** Add `# sast: ignore[CMD001]` to the line. Ignored findings are still listed in the summary.

## 🤖 AI explanations (optional)

Install [Ollama](https://ollama.com), then:

```bash
pipx inject ai-sast ollama      # or: pip install ollama
ollama pull gemma4
ai-sast path/to/project --ai --report report.md
```

If Ollama runs on another computer, set the `OLLAMA_HOST` environment variable. A `.env` file is not read, because it could belong to the project being scanned.

The model only explains findings and cannot add or remove them, because scanned code may contain text written to mislead it. With a local model the code stays on your computer; Ollama models ending in `cloud` send it to a remote server.

## 🔌 Use it from Claude Code, Gemini CLI or Codex (MCP)

The scanner includes an MCP server, so an AI coding assistant can run it for you. Install it with the `mcp` extra:

```bash
pipx install --force "ai-sast[mcp] @ git+https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST.git"
```

Then add it to the assistant you use, for all your projects:

```bash
claude mcp add --scope user ai-sast -- ai-sast-mcp     # Claude Code
gemini mcp add --scope user ai-sast ai-sast-mcp        # Gemini CLI
codex mcp add ai-sast -- ai-sast-mcp                   # Codex
```

Open the assistant in your project and ask, for example: *"Scan this project with ai-sast and explain the high findings."*

| Tool | Purpose |
|---|---|
| `scan` | Scan the project, or one file or folder in it |
| `scan_code` | Check a piece of code before it is saved |

- The server only reads files, and only inside the folder where the assistant was opened. To set another folder, add `--root /path/to/project` after `ai-sast-mcp`.
- The server itself sends nothing over the network. The assistant receives the findings, including the lines of code they are about, and passes them to its AI provider. Values recognized as hardcoded secrets are hidden.
- Scanned code can contain text written to mislead an AI. The server tells the assistant to treat results as data, but that is no guarantee, so review its changes.

## 🔁 GitHub code scanning

To scan another repository on every push, save this in it as `.github/workflows/sast.yml`:

```yaml
name: SAST
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: pip install git+https://github.com/ysraelll/AI-Vulnerability-Scanner-SAST.git
      - run: ai-sast . --exclude tests --format sarif --output results.sarif
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: results.sarif
```

## 📊 Accuracy

On the OWASP Benchmark for Python, at medium severity and above:

| | Vulnerable files found | False alarms |
|---|---|---|
| Five types both tools check: this scanner | 127 of 127 | 26 |
| Five types both tools check: Bandit | 121 of 127 | 63 |
| Path traversal, held-out files: this scanner | 36 of 36 | 3 |

These are generated test files, so expect lower scores on real projects. See [the full results and caveats](benchmarks/RESULTS.md).

On six real open-source projects (1,253 files) it reports 42 findings at medium severity and above. Read by hand, most were risky patterns that visitors did not appear able to reach, and none was a confirmed vulnerability. See [the review](benchmarks/REAL_PROJECTS.md).

## ⚠️ Limits

- Python only. It follows data between files through functions, static methods and class methods, but not through normal methods of objects or attributes such as `self.name`.
- It does not see web addresses that are connected to code outside Python, for example in an OpenAPI file.
- It does not judge regular expressions, so input checked with `re.fullmatch()` is still reported.
- The risk score is a fixed formula for sorting files, not a trained model or a probability.
- A clean result does not prove that code is safe. Known misses are listed in `tests/test_known_gaps.py`.

## 🧪 Tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

GitHub runs them on Python 3.11 to 3.14 for every pull request and every push to `main`.

## 📜 License
MIT License.
