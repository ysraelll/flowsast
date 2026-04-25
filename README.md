# 🛡️ Professional AI Vulnerability Scanner (SAST)

A professional-grade Static Application Security Testing (SAST) tool that combines **Abstract Syntax Tree (AST) Analysis**, **Machine Learning**, and **Local LLM Synthesis** to identify security vulnerabilities in Python code.

---

## 🚀 Features

- **🧩 Multi-Layered Static Analysis Pipeline**:
    - **Deep SAST**: Uses Python's `ast` module to detect dangerous patterns and security anti-patterns.
    - **ML Classification**: A feature-based ML model predicts the probability of a file containing security vulnerabilities.
    - **Local LLM Synthesis**: Uses **Ollama (gemma4)** to analyze findings and generate professional security reports, including risk assessment and remediation steps.

- **📂 Intelligent Ingestion**: Recursively scans entire directories or individual `.py` files.
- **📜 Professional Reporting**: Generates Markdown reports based on security industry standards.

---

## 🛠️ Architecture

```mermaid
graph TD
    A[User Input: File/Directory] --> B[File Ingestion]
    B --> C{Analysis Pipeline}
    C --> D[Static Analysis - AST]
    C --> F[ML Classification]
    D --> G[Result Aggregator]
    F --> G
    G --> H[Local LLM Synthesis - Ollama]
    H --> I[Professional Security Report]
    I --> J[User]
```

---

## 📦 Installation

### 1. Prerequisites
- **Python 3.11+**
- **Ollama** (Required for Local LLM reports) - [Download Ollama](https://ollama.com)

### 2. Setup
```bash
# Install dependencies
pip install -r requirements.txt

# Pull the required LLM model (default: gemma4)
ollama pull gemma4
```

### 3. Usage
**Scan a single file with the default model:**
```bash
python cli.py mal_test.py
```

**Scan a file using a specific Ollama model:**
```bash
python cli.py mal_test.py --model gemma4:31b-cloud
```

**Scan a directory:**
```bash
python cli.py ./src/my_project
```

---

## 🧪 Testing
Run the pipeline tests using `pytest`:
```bash
pytest tests/test_pipeline.py
```

## 📜 License
MIT License.
