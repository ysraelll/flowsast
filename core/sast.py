import ast
from typing import List, Dict

class StaticAnalyzer:
    """
    Analyzes Python code using Abstract Syntax Trees (AST) to find
    potentially dangerous patterns.
    """

    # Dangerous functions and their associated risks
    DANGEROUS_FUNCTIONS = {
        'eval': 'Arbitrary code execution',
        'exec': 'Arbitrary code execution',
        'os.system': 'Shell command injection',
        'os.popen': 'Shell command injection',
        'subprocess.Popen': 'Shell command injection',
        'subprocess.run': 'Shell command injection',
        'subprocess.call': 'Shell command injection',
        'pickle.loads': 'Unsafe deserialization',
        'yaml.load': 'Unsafe deserialization (if not using SafeLoader)',
    }

    def __init__(self):
        self.findings = []

    def analyze(self, code: str, file_path: str) -> List[Dict]:
        """
        Parses the code into an AST and searches for dangerous patterns.
        """
        self.findings = []
        try:
            tree = ast.parse(code)
            self._visit_tree(tree, file_path)
        except SyntaxError as e:
            self.findings.append({
                'type': 'Syntax Error',
                'file': file_path,
                'line': e.lineno,
                'description': f"Could not parse file: {str(e)}"
            })

        return self.findings

    def _visit_tree(self, tree: ast.AST, file_path: str):
        """Walks the AST to find function calls."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = self._get_func_name(node.func)
                if func_name in self.DANGEROUS_FUNCTIONS:
                    self.findings.append({
                        'type': 'Dangerous Function Call',
                        'file': file_path,
                        'line': node.lineno,
                        'function': func_name,
                        'risk': self.DANGEROUS_FUNCTIONS[func_name]
                    })

    def _get_func_name(self, node: ast.AST) -> str:
        """Resolves the name of the function being called."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            # Handle calls like os.system
            value = self._get_func_name(node.value)
            return f"{value}.{node.attr}" if value else node.attr
        return ""

if __name__ == "__main__":
    # Test the analyzer
    test_code = """
import os
import pickle

def dangerous_func():
    eval("print('hello')")
    os.system("rm -rf /")
    pickle.loads(b"cos\nsystem\n(S'echo hello'\ntR.")
    """
    analyzer = StaticAnalyzer()
    results = analyzer.analyze(test_code, "test.py")
    for r in results:
        print(r)
