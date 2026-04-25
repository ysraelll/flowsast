import os
from typing import List, Dict, Any
import ollama
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class LLMReporter:
    """
    Integrates with Ollama to generate professional vulnerability reports
    and Proof of Concept (PoC) code using local models.
    """

    def __init__(self, model: str = "gemma4"):
        self.model = model
        try:
            # Verify if Ollama is running by attempting to list models
            ollama.list()
            self.use_simulation = False
        except Exception:
            print("[!] Warning: Ollama not found or not running. Reports will be simulated.")
            self.use_simulation = True

    def generate_report(self, file_path: str, code: str, sast_results: List[Dict], dast_results: Dict, ml_score: float) -> str:
        """
        Synthesizes all analysis data and uses Ollama to create a final report.
        """
        # Construct a high-context prompt for the LLM
        prompt = f"""
        Act as a Senior Security Researcher. Analyze the following Python code for vulnerabilities.

        FILE PATH: {file_path}
        CODE:
        ```python
        {code}
        ```

        ANALYSIS DATA:
        - SAST Findings: {sast_results}
        - Dynamic Analysis (DAST) Result: {dast_results}
        - ML Maliciousness Score: {ml_score}

        TASK:
        1. Determine if the code is truly malicious or a false positive.
        2. Explain the vulnerability in detail (how it works, what the impact is).
        3. Provide a safe, minimal Proof of Concept (PoC) to demonstrate the vulnerability.
        4. Suggest a remediation/fix for the code.

        Format the output as a professional Security Assessment Report in Markdown.
        """

        if self.use_simulation:
            return self._simulate_llm_response(prompt, sast_results, ml_score)

        try:
            response = ollama.generate(
                model=self.model,
                prompt=prompt,
                options={"temperature": 0}
            )
            return response['response']
        except Exception as e:
            print(f"[!] Ollama API Error: {e}")
            return f"Error generating report: {str(e)}"

    def _simulate_llm_response(self, prompt: str, sast_results: List[Dict], ml_score: float) -> str:
        """Simulated response for users without Ollama running."""
        if not sast_results and ml_score < 0.2:
            return "# Security Assessment Report\n\n**Verdict**: BENIGN\n\nNo significant vulnerabilities were detected in the provided code."

        main_risk = sast_results[0].get('risk', 'Unknown vulnerability') if sast_results else "Suspicious behavior"
        return f"""# Security Assessment Report

## 🚩 Verdict: MALICIOUS / VULNERABLE
**Confidence Score**: {ml_score:.2f}

## 🔍 Vulnerability Analysis
The analysis detected a high-risk pattern: **{main_risk}**.

Looming danger: This code uses dangerous functions that allow for arbitrary execution or system-level access.

## 🛠 Proof of Concept (PoC)
```python
# Example PoC
import os
os.system('whoami')
```

## 🛡 Remediation
Avoid using `eval()`, `exec()`, or `os.system()`. Use safer alternatives like `subprocess.run()` with `shell=False`.
"""

if __name__ == "__main__":
    # Test the reporter
    reporter = LLMReporter()
    sample_code = "import os; os.system('rm -rf /')"
    sample_sast = [{'risk': 'Shell command injection', 'line': 1}]
    sample_dast = {'status': 'success', 'stdout': '', 'stderr': ''}
    print(reporter.generate_report("test.py", sample_code, sample_sast, sample_dast, 0.85))
