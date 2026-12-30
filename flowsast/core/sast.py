import ast
import re
import warnings
from typing import Dict, Iterable, List, Optional, Set, Tuple

from flowsast.core.dataflow import PATH, DataFlow
from flowsast.core.project import Project, SourceFile, Summaries, follow_data
from flowsast.core.rules import DANGEROUS_CALLS, RULES

# Only dangerous when they run the command through a shell
SHELL_OPTIONAL = {
    'subprocess.Popen', 'subprocess.run', 'subprocess.call',
    'subprocess.check_call', 'subprocess.check_output',
}
SHELL_POSITION = 8  # Position of 'shell' when Popen's arguments are not named
SHELL_PROGRAMS = {'sh', 'bash', 'dash', 'zsh', 'ksh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh'}
SHELL_COMMAND_FLAG = re.compile(r'-[a-z]*c|/c|-command', re.I)

# Only dangerous without one of the safe loaders
LOADER_OPTIONAL = {'yaml.load', 'yaml.load_all'}
SAFE_LOADERS = {'yaml.SafeLoader', 'yaml.CSafeLoader', 'yaml.BaseLoader', 'yaml.CBaseLoader'}

SQL_METHODS = {'execute', 'executemany', 'executescript'}
SQL_WORDS = re.compile(r'\b(select|insert|update|delete|drop|alter|create|where|from|values)\b', re.I)
MAX_VARIABLE_HOPS = 2

TEMPLATE_FUNCTIONS = {'flask.render_template_string', 'jinja2.Template'}

HTTP_METHODS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'}

PASSWORD_NAME = re.compile(r'(^|_)(password|passwd|pwd)$', re.I)
KEY_NAME = re.compile(r'(^|_)(secret|secret_key(_\w+)?|api_?key|access_key|private_key|token)$', re.I)
PLACEHOLDER = re.compile(r'your|change.?me|example|placeholder|xxx|\*\*\*|^[<{$%]|\s|://|\.html', re.I)
KNOWN_SECRET = re.compile(
    r'\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}|\bxox[abprs]-[A-Za-z0-9-]{10,}'
    r'|\bsk_live_[A-Za-z0-9]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----')

IGNORE_COMMENT = re.compile(r'#\s*sast:\s*ignore(?:\[([\w\s,]+)\])?', re.I)

# Rules whose danger depends on the input -> the attack that input must carry.
# They are high severity only when the input is known to come from a web request.
ATTACK_OF_RULE = {'CMD001': 'cmd', 'EXEC001': 'code', 'DES001': 'deser', 'SQL001': 'sql', 'TPL001': 'template'}

Aliases = Dict[str, Set[str]]

# Besides SyntaxError, the parser can raise ValueError (null bytes on Python < 3.12)
# or RecursionError/MemoryError (extreme nesting).
PARSER_ERRORS = (SyntaxError, ValueError, RecursionError, MemoryError)


class StaticAnalyzer:
    """
    Analyzes Python code using Abstract Syntax Trees (AST) to find
    potentially dangerous patterns. The code is parsed, never executed.
    """

    def __init__(self):
        self.findings: List[Dict] = []
        # Findings silenced by a '# sast: ignore' comment in the last file
        self.suppressed: List[Dict] = []

    def analyze(self, code: str, file_path: str) -> List[Dict]:
        """Analyzes one file on its own. See analyze_files() for a whole project."""
        [(findings, _)] = analyze_files([(code, file_path)], self)
        return findings

    def prepare(self, code: str, file_path: str):
        """Parses a file and collects the names in it. This comes before finish()."""
        self.findings, self.suppressed = [], []
        self._reported: Set[Tuple[int, int, str]] = set()
        self._file = file_path
        self._lines = code.split('\n')
        self._flow: Optional[DataFlow] = None
        self._tree: Optional[ast.Module] = None
        self.source: Optional[SourceFile] = None  # Stays None if the file cannot be parsed
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')  # e.g. invalid escapes in scanned code
                tree = ast.parse(code)
            # Names are collected first because a function can use a name that
            # is only defined further down the file.
            self._assigned = self._collect_assignments(tree)
            self._star_imports: List[str] = []
            self._aliases = self._collect_imports(tree)
            self._add_assigned_aliases()
            self._collect_scopes(tree)
            self._uses_flask = any(
                target.split('.')[0] == 'flask' for targets in self._aliases.values() for target in targets)
            self._tree = tree
            self.source = SourceFile(file_path, tree, self._aliases, self._star_imports)
        except PARSER_ERRORS as e:
            self._not_analyzed(f"Could not parse file: {e}", getattr(e, 'lineno', None))

    def start_flow(self, project: Project, summaries: Summaries) -> DataFlow:
        def find_function(node: ast.AST) -> Optional[ast.AST]:
            written = self._get_func_name(node)
            if written in self.source.functions:
                names = [written]
            elif written.split('.')[0] in self._aliases:
                names = sorted(self._real_names(node))
            else:
                names = [module + ('' if module.endswith('.') else '.') + written
                         for module in self._star_imports if written]
            for name in names:
                function = project.find_function(name, self.source)
                if function in summaries.owner:  # Not in a file that could not be followed
                    return function
            return None

        self._flow = DataFlow(self._tree, self._file, self._real_names, find_function, summaries)
        return self._flow

    def flow_failed(self, reason: str):
        """The other rules still work, but the scan must not look complete."""
        self._flow = None
        self.flow_incomplete(reason)

    def flow_incomplete(self, reason: str):
        self._not_analyzed(f"Only partly analyzed: {reason}")

    def _not_analyzed(self, description: str, line: Optional[int] = None):
        self.findings.append(
            {'type': 'Syntax Error', 'file': self._file, 'line': line or 0, 'description': description})

    def finish(self) -> List[Dict]:
        """Applies the rules, once the data flow is known."""
        if self._tree is not None:
            try:
                self._visit_tree(self._tree)
            except PARSER_ERRORS as e:
                self._not_analyzed(f"Only partly analyzed: {e}")
        self._hide_secrets()
        self.findings.sort(key=lambda f: f['line'])
        return self.findings

    def _visit_tree(self, tree: ast.AST):
        # Text that stands alone is documentation, where example keys are normal
        self._documentation = {node.value for node in ast.walk(tree) if isinstance(node, ast.Expr)}

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self._check_dangerous_call(node)
                self._check_file_access(node)
                self._check_sql(node)
                self._check_template(node)
                self._check_call_options(node)
            self._check_secrets(node)

    def _report(self, node: ast.AST, rule_id: str, function: Optional[str] = None,
                severity: Optional[str] = None, from_request: bool = False,
                origin: Optional[Tuple[str, int]] = None):
        rule = RULES[rule_id]
        line = node.lineno
        key = (line, node.col_offset, rule_id)
        if key in self._reported:
            return
        self._reported.add(key)
        finding = {
            'type': 'Vulnerability',
            'rule_id': rule.id,
            'risk': rule.risk,
            'severity': severity or rule.severity,
            'cwe': rule.cwe,
            'file': self._file,
            'line': line,
            'column': node.col_offset + 1,
            'function': function,
            'from_request': from_request,
            'input_from': {'file': origin[0], 'line': origin[1]} if origin else None,
            'code': self._line(line).strip()[:200],
            'fix': rule.fix,
        }
        ignored = self._is_ignored(node, rule_id)
        (self.suppressed if ignored else self.findings).append(finding)

    def _hide_secrets(self):
        """Keeps secrets out of reports and CI logs, whichever rule quotes the line."""
        found = [f for f in self.findings + self.suppressed if 'rule_id' in f]
        secret_lines = {f['line'] for f in found if f['rule_id'] == 'SEC001'}
        for finding in found:
            if finding['line'] in secret_lines:
                finding['code'] = '[hidden: line contains a secret]'

    def _line(self, number: int) -> str:
        return self._lines[number - 1] if 0 < number <= len(self._lines) else ''

    def _is_ignored(self, node: ast.AST, rule_id: str) -> bool:
        for number in {node.lineno, node.end_lineno or node.lineno}:
            match = IGNORE_COMMENT.search(self._line(number))
            if match and (match[1] is None or rule_id in re.split(r'[\s,]+', match[1].upper())):
                return True
        return False

    # --- Working out what a name refers to ---------------------------------

    def _collect_imports(self, tree: ast.AST) -> Aliases:
        """
        Maps each imported name to the real names it may refer to, e.g.
        'from os import system as s' gives {'s': {'os.system'}}.

        A name can have several meanings (try/except import fallbacks), so all
        are kept. Scopes are ignored: an import inside one function applies to
        the whole file, which favors a false alarm over a missed call.
        """
        aliases: Aliases = {}

        def add(name: str, target: str):
            aliases.setdefault(name, set()).add(target)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        add(item.asname, item.name)
                    else:
                        # 'import os.path' binds only the name 'os'
                        top_level = item.name.split('.')[0]
                        add(top_level, top_level)
            elif isinstance(node, ast.ImportFrom):
                # Leading dots keep a project's own '.os' distinct from 'os'
                module = '.' * node.level + (node.module or '')
                prefix = module if module.endswith('.') else f"{module}."
                for item in node.names:
                    if item.name == '*':
                        self._star_imports.append(module)
                        for func in DANGEROUS_CALLS:
                            if func.startswith(prefix):
                                add(func[len(prefix):], func)
                    else:
                        add(item.asname or item.name, prefix + item.name)
        return aliases

    @staticmethod
    def _assignments_in(node: ast.AST) -> List[Tuple[str, ast.expr]]:
        """Returns the (variable, value) pairs that one statement assigns."""
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
            targets = [node.target]
        else:
            return []
        return [(target.id, node.value) for target in targets if isinstance(target, ast.Name)]

    def _collect_assignments(self, tree: ast.AST) -> Dict[str, List[ast.expr]]:
        """Maps each variable to every value assigned to it in the file."""
        assigned: Dict[str, List[ast.expr]] = {}
        for node in ast.walk(tree):
            for name, value in self._assignments_in(node):
                assigned.setdefault(name, []).append(value)
        return assigned

    def _values_of(self, name: str, scope: Optional[ast.AST]) -> List[ast.expr]:
        """Finds the values of a variable, looking outward from a function."""
        while scope is not None:
            if (scope, name) in self._scope_values:
                return self._scope_values[scope, name]
            scope = self._outer_scope.get(scope)
        return []

    def _collect_scopes(self, tree: ast.AST):
        """
        Records, per function, the values given to each variable and the items
        put into each list, so that a query or command built in steps can be
        read. Names such as 'query' are often reused for unrelated things in
        other functions, so they must not be mixed.
        """
        self._outer_scope: Dict[ast.AST, ast.AST] = {}
        self._scope_values: Dict[Tuple[ast.AST, str], List[ast.expr]] = {}
        self._scope_of_call: Dict[ast.Call, ast.AST] = {}
        self._list_items: Dict[Tuple[ast.AST, str], List[ast.expr]] = {}

        def add(scope: ast.AST, target: ast.AST, items: List[ast.expr]):
            if isinstance(target, ast.Name):
                self._list_items.setdefault((scope, target.id), []).extend(items)

        pending = [(tree, tree)]
        while pending:
            node, scope = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                self._outer_scope[node] = scope
                scope = node
                for parameter in ast.walk(node.args):
                    if isinstance(parameter, ast.arg):
                        self._scope_values.setdefault((scope, parameter.arg), [])
            pending += [(child, scope) for child in ast.iter_child_nodes(node)]

            for name, value in self._assignments_in(node):
                self._scope_values.setdefault((scope, name), []).append(value)
            if isinstance(node, ast.Call):
                self._scope_of_call[node] = scope
                if isinstance(node.func, ast.Attribute) and node.args:
                    if node.func.attr == 'append':
                        add(scope, node.func.value, node.args[:1])
                    elif node.func.attr == 'extend' and isinstance(node.args[0], (ast.List, ast.Tuple)):
                        add(scope, node.func.value, node.args[0].elts)
            elif isinstance(node, (ast.Assign, ast.AugAssign)) and isinstance(node.value, (ast.List, ast.Tuple)):
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    add(scope, target, node.value.elts)

        for items in self._list_items.values():
            items.sort(key=lambda item: (item.lineno, item.col_offset))

    def _add_assigned_aliases(self):
        """Follows 's = os.system', so that a later 's(x)' is recognized."""
        dangerous_prefixes = set(DANGEROUS_CALLS)
        for func in DANGEROUS_CALLS:
            dangerous_prefixes.add(func.split('.')[0])
        for _ in range(MAX_VARIABLE_HOPS):
            for name, values in self._assigned.items():
                for value in values:
                    targets = self._real_names(value) & dangerous_prefixes
                    if targets - {name}:
                        self._aliases.setdefault(name, set()).update(targets)

    def _real_names(self, node: ast.AST) -> Set[str]:
        """Translates a name used in the code to the real names it may refer to."""
        first, dot, rest = self._get_func_name(node).partition('.')
        return {
            (target + dot + rest).removeprefix('builtins.')
            for target in self._aliases.get(first, {first})
        }

    def _get_func_name(self, node: ast.AST) -> str:
        """Returns the dotted name as written in the code, e.g. 'o.system'."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            # Without a plain name at the start, as in 'load_table().eval()',
            # this is a method on an unknown object, not the builtin 'eval'.
            value = self._get_func_name(node.value)
            return f"{value}.{node.attr}" if value else ""
        if isinstance(node, ast.Call):
            called = self._get_func_name(node.func)
            if called == 'getattr' and len(node.args) >= 2:
                value, attr = self._get_func_name(node.args[0]), self._constant_text(node.args[1])
                return f"{value}.{attr}" if value and attr else ""
            if called in ('__import__', 'importlib.import_module', 'import_module') and node.args:
                return self._constant_text(node.args[0]) or ""
        return ""

    def _constant_text(self, node: ast.AST) -> Optional[str]:
        """Returns the value of a fixed string, including 'sys' + 'tem'."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self._constant_text(node.left), self._constant_text(node.right)
            if left is not None and right is not None:
                return left + right
        return None

    @staticmethod
    def _get_argument(call: ast.Call, keyword: str, position: int) -> Optional[ast.expr]:
        """Finds an argument passed by name or by position."""
        for kw in call.keywords:
            if kw.arg == keyword:
                return kw.value
        return call.args[position] if len(call.args) > position else None

    @staticmethod
    def _has_option(call: ast.Call, name: str, value: bool) -> bool:
        return any(kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is value
                   for kw in call.keywords)

    # --- Rules --------------------------------------------------------------

    def _check_dangerous_call(self, call: ast.Call):
        for name in sorted(self._real_names(call.func)):
            if name in DANGEROUS_CALLS and not self._has_safe_arguments(name, call):
                rule_id = DANGEROUS_CALLS[name]
                if rule_id in ATTACK_OF_RULE:
                    self._report_input(call, rule_id, name)
                else:
                    self._report(call, rule_id, name)
                return

    def _report_input(self, call: ast.Call, rule_id: str, function: str):
        """Reports a call whose danger depends on where its input comes from."""
        from_request = self._from_request(call, rule_id)
        # Fixed or cleaned input cannot be abused, so it is only a note
        harmless = self._is_harmless(call, rule_id) or (
            rule_id in ('CMD001', 'EXEC001') and self._first_argument_is_fixed(call))
        severity = 'high' if from_request else 'low' if harmless else 'medium'
        value = self._flow.first_argument.get(call) if self._flow else None
        self._report(call, rule_id, function, severity, from_request,
                     value.origin if value and ATTACK_OF_RULE[rule_id] in value.tainted else None)

    def _is_harmless(self, call: ast.Call, rule_id: str) -> bool:
        value = self._flow.first_argument.get(call) if self._flow else None
        return value is not None and not value.may_carry(ATTACK_OF_RULE[rule_id])

    def _from_request(self, call: ast.Call, rule_id: str) -> bool:
        value = self._flow.first_argument.get(call) if self._flow else None
        return value is not None and value.surely_carries({ATTACK_OF_RULE[rule_id]})

    def _check_file_access(self, call: ast.Call):
        if self._flow and call in self._flow.file_access:
            function, only_checks, path = self._flow.file_access[call]
            is_known = path.surely_carries(PATH)
            severity = 'high' if is_known and not only_checks else 'medium'
            self._report(call, 'PATH001', function, severity, is_known, path.origin)

    def _has_safe_arguments(self, name: str, call: ast.Call) -> bool:
        """
        True only if the arguments make the call safe. A value that cannot be
        determined, such as shell=some_variable, is treated as dangerous.
        """
        if name in SHELL_OPTIONAL:
            shell = self._get_argument(call, 'shell', SHELL_POSITION)
            no_shell = shell is None or (isinstance(shell, ast.Constant) and not shell.value)
            return no_shell and not self._starts_shell_program(call)
        if name in LOADER_OPTIONAL:
            loader = self._get_argument(call, 'Loader', 1)
            return loader is not None and self._real_names(loader) <= SAFE_LOADERS
        if name.startswith('hashlib.'):
            if self._has_option(call, 'usedforsecurity', False):
                return True
            if name == 'hashlib.new':
                algorithm = self._get_argument(call, 'name', 0)
                text = self._constant_text(algorithm) if algorithm else None
                return (text or '').lower() not in ('md5', 'sha1', 'md4')
        return False

    def _command_items(self, call: ast.Call, command: Optional[ast.expr]) -> Optional[List[ast.expr]]:
        """Returns the items of a command given as a list or as a list variable."""
        if isinstance(command, (ast.List, ast.Tuple)):
            return command.elts
        if isinstance(command, ast.Name):
            return self._list_items.get((self._scope_of_call[call], command.id))
        return None

    def _starts_shell_program(self, call: ast.Call) -> bool:
        """Detects ['sh', '-c', command], which is a shell without shell=True."""
        command = self._get_argument(call, 'args', 0)
        items = self._command_items(call, command) or []
        texts = [self._constant_text(item) or '' for item in items]
        starts = [i for i in range(len(texts) - 2)
                  if re.split(r'[/\\]', texts[i])[-1].lower() in SHELL_PROGRAMS
                  and SHELL_COMMAND_FLAG.fullmatch(texts[i + 1])]
        # In a literal list the program comes first. A variable may hold one
        # command per 'if' branch, so the program can appear later.
        return 0 in starts if isinstance(command, (ast.List, ast.Tuple)) else bool(starts)

    def _first_argument_is_fixed(self, call: ast.Call) -> bool:
        argument = next(iter(call.args), None) or next(
            (kw.value for kw in call.keywords if kw.arg in ('args', 'cmd', 'command')), None)
        items = self._command_items(call, argument)
        if items is not None:
            return all(self._constant_text(item) is not None for item in items)
        return argument is not None and self._constant_text(argument) is not None

    def _check_sql(self, call: ast.Call):
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS and call.args):
            return
        text, is_dynamic = self._describe_string(call.args[0], frozenset(), self._scope_of_call[call])
        if is_dynamic and SQL_WORDS.search(text) and not self._is_harmless(call, 'SQL001'):
            self._report_input(call, 'SQL001', call.func.attr)

    def _check_template(self, call: ast.Call):
        names = self._real_names(call.func) & TEMPLATE_FUNCTIONS
        if not names or not call.args or self._is_harmless(call, 'TPL001'):
            return
        text, is_dynamic = self._describe_string(call.args[0], frozenset(), self._scope_of_call[call])
        # A template of unknown origin is normal, for example one read from a
        # file. Mixing values into fixed template text is not.
        if self._from_request(call, 'TPL001') or (is_dynamic and text.strip()):
            self._report_input(call, 'TPL001', sorted(names)[0])

    def _describe_string(self, node: ast.AST, seen: frozenset, scope: ast.AST) -> Tuple[str, bool]:
        """Returns the fixed text of a string and whether other values are mixed in."""
        if isinstance(node, ast.Constant):
            return str(node.value), False
        if isinstance(node, ast.Name) and node.id in seen:
            return '', False  # 'q = q + x': q itself is already being described
        if isinstance(node, ast.JoinedStr):
            parts = [self._describe_string(v, seen, scope) for v in node.values]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [self._describe_string(node.left, seen, scope), self._describe_string(node.right, seen, scope)]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            parts = [self._describe_string(node.left, seen, scope), ('', True)]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
            parts = [self._describe_string(node.func.value, seen, scope), ('', True)]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'bindparams':
            return self._describe_string(node.func.value, seen, scope)  # Adds values safely, not text
        elif isinstance(node, ast.Call) and node.args and self._get_func_name(node.func).split('.')[-1] == 'text':
            return self._describe_string(node.args[0], seen, scope)  # SQLAlchemy's text(...)
        elif isinstance(node, ast.Name) and len(seen) < MAX_VARIABLE_HOPS and self._values_of(node.id, scope):
            parts = [self._describe_string(v, seen | {node.id}, scope) for v in self._values_of(node.id, scope)]
        else:
            return '', True
        return ' '.join(text for text, _ in parts), any(dynamic for _, dynamic in parts)

    def _check_call_options(self, call: ast.Call):
        if self._has_option(call, 'verify', False):
            names = self._real_names(call.func)
            if (any(n.split('.')[0] in ('requests', 'httpx') for n in names)
                    or (isinstance(call.func, ast.Attribute) and call.func.attr in HTTP_METHODS)):
                self._report(call, 'TLS001', sorted(names)[0] or None)
        written = self._get_func_name(call.func)
        if ((self._uses_flask or written.endswith(('app.run', 'application.run'))) and self._has_option(call, 'debug', True)
                and isinstance(call.func, ast.Attribute) and call.func.attr == 'run'
                and 'asyncio.run' not in self._real_names(call.func)):
            self._report(call, 'DBG001', written or None)
        if 'jwt.decode' in self._real_names(call.func):
            options = next((kw.value for kw in call.keywords if kw.arg == 'options'), None)
            unchecked = isinstance(options, ast.Dict) and any(
                k and self._constant_text(k) == 'verify_signature' and isinstance(v, ast.Constant) and v.value is False
                for k, v in zip(options.keys, options.values))
            if unchecked or self._has_option(call, 'verify', False):
                self._report(call, 'JWT001', 'jwt.decode')

    def _check_secrets(self, node: ast.AST):
        pairs: List[Tuple[Optional[str], Optional[ast.expr]]] = []
        if isinstance(node, ast.Assign):
            pairs = [(self._target_name(t), node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign):
            pairs = [(self._target_name(node.target), node.value)]
        elif isinstance(node, ast.Call):
            pairs = [(kw.arg, kw.value) for kw in node.keywords]
        elif isinstance(node, ast.Dict):
            pairs = [(self._constant_text(k) if k else None, v) for k, v in zip(node.keys, node.values)]
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str) and node not in self._documentation
              and KNOWN_SECRET.search(node.value)):
            self._report(node, 'SEC001')

        for name, value in pairs:
            if name and isinstance(value, ast.Constant) and isinstance(value.value, str):
                if self._looks_like_secret(name, value.value):
                    self._report(value, 'SEC001')

    def _target_name(self, target: ast.expr) -> Optional[str]:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        if isinstance(target, ast.Subscript):  # config['password'] = ...
            return self._constant_text(target.slice)
        return None

    @staticmethod
    def _looks_like_secret(name: str, value: str) -> bool:
        # password = "password" is nearly always a field name, not a secret
        if PLACEHOLDER.search(value) or PASSWORD_NAME.search(value) or KEY_NAME.search(value):
            return False
        if PASSWORD_NAME.search(name):
            return len(value) >= 4
        return bool(KEY_NAME.search(name)) and len(value) >= 8 and any(c.isdigit() for c in value)


def analyze_files(files: Iterable[Tuple[str, str]],
                  analyzer: Optional[StaticAnalyzer] = None) -> List[Tuple[List[Dict], List[Dict]]]:
    """
    Analyzes (code, path) pairs together, following data between them. Returns
    the findings and the suppressed findings of each file, in the same order.
    """
    analyzers = []
    for code, path in files:
        current = analyzer or StaticAnalyzer()
        current.prepare(code, path)
        analyzers.append(current)
    follow_data(analyzers)
    return [(current.finish(), current.suppressed) for current in analyzers]
