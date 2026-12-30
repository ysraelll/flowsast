"""The vulnerability rules: what is detected, how serious it is, how to fix it."""
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high")


@dataclass(frozen=True)
class Rule:
    id: str
    risk: str
    severity: str
    cwe: int
    fix: str

    @property
    def cwe_url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.cwe}.html"


RULES = {rule.id: rule for rule in (
    Rule("EXEC001", "Arbitrary code execution", "high", 95,
         "Do not run strings as code. Use ast.literal_eval() for plain data, or a dict of allowed functions."),
    Rule("CMD001", "Shell command injection", "high", 78,
         "Pass a list of arguments to subprocess.run() and leave shell=False."),
    Rule("DES001", "Unsafe deserialization", "high", 502,
         "Use JSON for untrusted data, or yaml.safe_load() for YAML."),
    Rule("SQL001", "SQL injection", "high", 89,
         "Use query parameters, for example execute('... WHERE id = ?', (user_id,))."),
    Rule("TPL001", "Template injection", "high", 1336,
         "Keep the template text fixed and pass values as variables: render_template_string('{{ name }}', name=name)."),
    Rule("PATH001", "Path traversal", "high", 22,
         "Resolve the path, then check that it is still inside the allowed folder with is_relative_to(). "
         "For uploads, use werkzeug's secure_filename()."),
    Rule("SEC001", "Hardcoded secret", "high", 798,
         "Load it from an environment variable or secret manager, and replace the exposed secret."),
    Rule("TLS001", "TLS certificate check disabled", "high", 295,
         "Remove verify=False. For a private CA, pass verify='/path/to/ca.pem'."),
    Rule("JWT001", "JWT signature not checked", "high", 347,
         "Remove the option that turns verification off, and pass the key and the allowed algorithms."),
    Rule("HASH001", "Weak hash algorithm", "medium", 328,
         "Use SHA-256, or bcrypt/scrypt/argon2 for passwords. If this is not for security, pass usedforsecurity=False."),
    Rule("TMP001", "Insecure temporary file", "medium", 377,
         "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp()."),
    Rule("DBG001", "Flask debug mode enabled", "medium", 489,
         "Turn debug mode off in production: its debugger lets visitors run code."),
)}

# Real function name -> the rule it breaks
DANGEROUS_CALLS = {
    "eval": "EXEC001",
    "exec": "EXEC001",
    "os.system": "CMD001",
    "os.popen": "CMD001",
    "subprocess.Popen": "CMD001",
    "subprocess.run": "CMD001",
    "subprocess.call": "CMD001",
    "subprocess.check_call": "CMD001",
    "subprocess.check_output": "CMD001",
    "subprocess.getoutput": "CMD001",
    "subprocess.getstatusoutput": "CMD001",
    "asyncio.create_subprocess_shell": "CMD001",
    "pickle.load": "DES001",
    "pickle.loads": "DES001",
    "pickle.Unpickler": "DES001",
    "dill.load": "DES001",
    "dill.loads": "DES001",
    "marshal.load": "DES001",
    "marshal.loads": "DES001",
    "yaml.load": "DES001",
    "yaml.load_all": "DES001",
    "yaml.unsafe_load": "DES001",
    "yaml.unsafe_load_all": "DES001",
    "ssl._create_unverified_context": "TLS001",
    "hashlib.md5": "HASH001",
    "hashlib.sha1": "HASH001",
    "hashlib.new": "HASH001",
    "tempfile.mktemp": "TMP001",
}
