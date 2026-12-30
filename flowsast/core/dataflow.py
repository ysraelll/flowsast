"""Follows values through a file, to tell user input from fixed or cleaned text.

The code is never executed. Each function is read statement by statement while
recording what every variable may hold. Two things are tracked per value:

- tainted: the kinds of attack it can carry because it comes from a web request
- unknown: the kinds of attack it might carry because its origin is not known

A value in neither set is harmless: fixed text, a number, or cleaned input.
Cleaning is specific to an attack: shlex.quote() stops shell injection but does
nothing against path traversal.
"""
import ast
import re
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, FrozenSet, List, Optional, Set, Tuple

from flowsast.core.project import has_decorator

# 'path' is climbing out of a folder with '../'. 'abs' is an absolute path,
# which replaces the folder in os.path.join('/data', '/etc/passwd').
PATH = frozenset({'path', 'abs'})
Origin = Optional[Tuple[str, int]]  # File and line where the input enters
ALL = frozenset({'cmd', 'code', 'deser', 'sql', 'template'}) | PATH
NONE: FrozenSet[str] = frozenset()

SAFE_REQUEST_ATTRIBUTES = {
    'method', 'endpoint', 'url_rule', 'blueprint', 'remote_addr', 'is_json', 'is_secure', 'scheme',
    'content_length', 'user', 'session', 'app', 'state', 'registry',
}
WEB_FRAMEWORKS = {'django', 'rest_framework', 'flask', 'fastapi', 'starlette', 'aiohttp', 'sanic', 'pyramid', 'quart'}
ROUTE_DECORATORS = {'route', 'get', 'post', 'put', 'patch', 'delete', 'websocket'}
FLASK_PARAMETER = re.compile(r'<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>')
NEVER_RETURNS = {'flask.abort', 'werkzeug.exceptions.abort', 'sys.exit', 'os._exit', 'os.abort', 'exit', 'quit'}

# Results that cannot carry an attack, whatever goes in
HARMLESS_FUNCTIONS = {'int', 'float', 'bool', 'len', 'ord', 'abs', 'round', 'hash', 'id', 'isinstance', 'uuid.UUID'}
# Cleaning functions and the attacks they stop
CLEANERS = {
    'shlex.quote': frozenset({'cmd'}),
    'os.path.basename': PATH,
    'werkzeug.utils.secure_filename': PATH,
    'werkzeug.secure_filename': PATH,
    'werkzeug.utils.safe_join': PATH,
    'werkzeug.security.safe_join': PATH,
    'flask.safe_join': PATH,
    'django.utils._os.safe_join': PATH,
    'django.utils.text.get_valid_filename': PATH,
}
RESOLVERS = {'os.path.realpath', 'os.path.abspath', 'os.path.normpath'}
PATH_CLASSES = {'pathlib.Path', 'pathlib.PurePath', 'pathlib.PosixPath', 'pathlib.PurePosixPath'}
# The result holds nothing beyond what was passed in, and arguments are not changed
PURE_FUNCTIONS = RESOLVERS | PATH_CLASSES | {
    'str', 'bytes', 'repr', 'list', 'tuple', 'set', 'frozenset', 'sorted', 'reversed', 'min', 'max', 'print',
    'os.path.join', 'os.path.expanduser', 'os.path.dirname', 'os.fspath', 'os.fsdecode', 'os.fsencode',
    'dict', 'enumerate', 'zip', 'iter', 'next', 'copy.copy', 'copy.deepcopy', 're.sub', 'json.loads', 'json.dumps',
    'html.escape', 'markupsafe.escape', 'textwrap.dedent', 'urllib.parse.urlparse', 'urllib.parse.urlsplit',
    'base64.b64encode', 'base64.urlsafe_b64encode', 'urllib.parse.quote', 'urllib.parse.quote_plus',
}
# Decoding can bring back what an earlier check or cleaning step ruled out
DECODERS = {
    'base64.b64decode', 'base64.urlsafe_b64decode', 'bytes.fromhex', 'binascii.unhexlify',
    'urllib.parse.unquote', 'urllib.parse.unquote_plus', 'html.unescape',
}
PURE_METHODS = {
    'capitalize', 'casefold', 'center', 'decode', 'encode', 'expandtabs', 'format', 'join', 'ljust', 'lower',
    'lstrip', 'partition', 'removeprefix', 'removesuffix', 'replace', 'rjust', 'rpartition', 'rsplit', 'rstrip',
    'split', 'splitlines', 'strip', 'swapcase', 'title', 'upper', 'zfill', 'copy', 'items', 'keys', 'values', 'get',
    'joinpath', 'with_suffix', 'with_name', 'as_posix', 'absolute', 'expanduser', 'resolve',
}
PATH_BUILDING_METHODS = {'joinpath', 'with_suffix', 'with_name', 'absolute', 'expanduser', 'resolve'}
CHARACTER_CHECKS = {'isalnum', 'isalpha', 'isdigit', 'isdecimal', 'isnumeric', 'isidentifier'}

# Functions that use a file name -> positions of the file names
FILE_FUNCTIONS = {
    **dict.fromkeys((
        'open', 'io.open', 'codecs.open', 'os.open', 'gzip.open', 'bz2.open', 'lzma.open', 'aiofiles.open',
        'tarfile.open', 'zipfile.ZipFile', 'os.remove', 'os.unlink', 'os.rmdir', 'os.removedirs', 'os.mkdir',
        'os.makedirs', 'os.listdir', 'os.scandir', 'os.chmod', 'shutil.rmtree', 'flask.send_file',
        'fastapi.responses.FileResponse', 'starlette.responses.FileResponse',
        'os.path.exists', 'os.path.isfile', 'os.path.isdir'), (0,)),
    **dict.fromkeys((
        'os.rename', 'os.replace', 'os.link', 'os.symlink', 'shutil.copy', 'shutil.copy2', 'shutil.copyfile',
        'shutil.copytree', 'shutil.move'), (0, 1)),
}
FILE_KEYWORDS = {'file', 'filename', 'path', 'src', 'dst', 'name', 'path_or_file'}
PATH_METHODS = {
    'open', 'read_text', 'read_bytes', 'write_text', 'write_bytes', 'unlink', 'rmdir', 'mkdir', 'touch',
    'iterdir', 'rename', 'replace', 'exists', 'is_file', 'is_dir',
}
# These only reveal whether a file exists
EXISTENCE_CHECKS = {'os.path.exists', 'os.path.isfile', 'os.path.isdir', 'exists', 'is_file', 'is_dir'}

MAX_REPEATED_LOOPS = 3 # Loops nested deeper than this are read once instead of twice
NOT_CONSTANT = object()


@dataclass(frozen=True)
class Value:
    """What a variable or expression may hold."""
    tainted: FrozenSet[str] = NONE
    unknown: FrozenSet[str] = NONE
    const: object = NOT_CONSTANT
    items: Optional[dict] = None  # Contents of a list or dict, while fully known
    is_list: bool = False
    is_path: bool = False         # A pathlib path
    resolved: bool = False        # An absolute path without '..'
    function: Optional[ast.AST] = None
    is_request: bool = False      # The request object itself
    origin: Origin = field(default=None, compare=False)

    @property
    def is_known_input(self) -> bool:
        return 'known' in self.tainted

    def surely_carries(self, attacks: FrozenSet[str]) -> bool:
        return any(KNOWN[attack] in self.tainted for attack in attacks)

    def may_carry(self, attack: str) -> bool:
        return attack in self.tainted or attack in self.unknown

    def without(self, attacks: FrozenSet[str]) -> 'Value':
        marks = {KNOWN[attack] for attack in attacks}
        return replace(self, tainted=self.tainted - attacks - marks, unknown=self.unknown - attacks)

    def summary(self) -> 'Value':
        """The same risks, without the exact contents."""
        return Value(self.tainted, self.unknown, origin=self.origin)

    def opaque(self) -> 'Value':
        """The same user input, mixed with something unknown."""
        return Value(self.tainted, ALL, origin=self.origin)

    def possible(self) -> 'Value':
        """The result of an unseen function that was given this value."""
        return Value(self.tainted - {'known', *KNOWN.values()}, ALL, origin=self.origin)

    def for_other_functions(self) -> FrozenSet[str]:
        """
        The part that is passed on through calls and results. Possible input is
        left out: after a few functions, almost anything is possible.
        """
        if not self.is_known_input:
            return NONE
        return self.tainted - {attack for attack in ALL if KNOWN[attack] not in self.tainted}


HARMLESS = Value()
UNKNOWN = Value(unknown=ALL)
# Two marks of origin that travel with the attacks. Cleaning removes neither.
# 'input': comes from a request, so decoding it can bring an attack back.
# 'known': did so without passing through a function that cannot be seen into.
#          find_user(user_input) may well return a trusted database record.
# 'known path' and so on say the same for one attack. A value can be known user
# input and possibly a dangerous path, without being known as a dangerous path.
KNOWN = {attack: f'known {attack}' for attack in ALL}
FROM_REQUEST = Value(tainted=ALL | {'input', 'known', *KNOWN.values()}, unknown=ALL)
REQUEST = replace(FROM_REQUEST, is_request=True)
Env = Dict[str, Value]


def first_origin(values) -> Origin:
    """Prefers the place where known input enters over a possible one."""
    ranked = sorted((v for v in values if v.origin), key=lambda v: not v.is_known_input)
    return ranked[0].origin if ranked else None


def combine(values) -> Value:
    """A value built out of several others."""
    values = list(values)
    return Value(NONE.union(*(v.tainted for v in values)), NONE.union(*(v.unknown for v in values)),
                 origin=first_origin(values))


def container(items: dict, is_list: bool) -> Value:
    return replace(combine(items.values()), items=items, is_list=is_list)


def same_constant(a: Value, b: Value) -> bool:
    return type(a.const) is type(b.const) and a.const == b.const


def either(a: Value, b: Value) -> Value:
    """A value that is one or the other, depending on the path taken."""
    if a is b:
        return a
    items = None
    if a.items is not None and b.items is not None and a.is_list == b.is_list and a.items.keys() == b.items.keys():
        items = {k: either(v, b.items[k]) for k, v in a.items.items()}
    return Value(
        a.tainted | b.tainted, a.unknown | b.unknown, a.const if same_constant(a, b) else NOT_CONSTANT,
        items, a.is_list and b.is_list, a.is_path or b.is_path, a.resolved and b.resolved,
        a.function if a.function is b.function else None, a.is_request and b.is_request, first_origin((a, b)))


def merge(*envs: Optional[Env]) -> Optional[Env]:
    """Joins the paths that reach the same point. None is a path that ended."""
    alive = [env for env in envs if env is not None]
    if not alive:
        return None
    merged = dict(alive[0])
    for env in alive[1:]:
        for name, value in env.items():
            merged[name] = either(merged[name], value) if name in merged else value
    return merged


class DataFlow:
    """
    Reads one file. Afterwards:

    - first_argument[call] is the Value of a call's first argument. Calls that
      were never reached are absent and must be treated as unknown.
    - file_access[call] is (function name, only checks existence, path) for each
      file operation whose path comes, or may come, from a web request.

    What is learned about functions goes into the summaries, which are shared by
    all files. follow_data() reads a file again when they change.
    """

    def __init__(self, tree: ast.Module, path: str, real_names: Callable[[ast.AST], Set[str]],
                 find_function: Callable[[ast.AST], Optional[ast.AST]], summaries):
        self._real_names = real_names
        self._find_function = find_function
        self._summaries = summaries
        self._tree = tree
        self._path = path
        self.failed = False
        self.functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        summaries.owner.update(dict.fromkeys(self.functions, self))
        self._methods: Dict[str, List[ast.AST]] = {}
        self._changed_globals: Set[str] = set()
        self._uses_fastapi = self._uses_web_framework = False
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._methods.setdefault(item.name, []).append(item)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self._changed_globals.update(node.names)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [node.module or ''] if isinstance(node, ast.ImportFrom) else [i.name for i in node.names]
                packages = {module.split('.')[0] for module in modules}
                self._uses_fastapi |= 'fastapi' in packages
                self._uses_web_framework |= bool(packages & WEB_FRAMEWORKS)

    def read(self):
        """Reads the file with what is known so far about the project's functions."""
        self.first_argument: Dict[ast.Call, Value] = {}
        self.file_access: Dict[ast.Call, Tuple[str, bool, Value]] = {}
        self._waiting: List[Tuple[ast.AST, Env]] = []
        self._run_scope(None, self._tree.body, {}, {})
        while self._waiting:
            function, outer = self._waiting.pop()
            self._run_scope(function, function.body, self._parameter_values(function), outer)

    def _run_scope(self, function: Optional[ast.AST], body: List[ast.stmt], env: Env, outer: Env):
        self._function = function
        self._outer = outer
        self._ever = dict(env)  # Every value each variable has had
        self._loops: List[List[Env]] = []
        self._inner: List[ast.AST] = []
        self._block(body, env)
        # Inner functions run at an unknown time, so they see every value that
        # a variable has had, and lists that may have been changed since.
        visible = dict(outer)
        for name, value in self._ever.items():
            if value.items is not None or name in self._changed_globals:
                value = value.opaque()
            visible[name] = replace(value, const=NOT_CONSTANT)
        self._waiting += [(inner, visible) for inner in self._inner]

    def _parameter_values(self, function: ast.AST) -> Env:
        arguments = function.args
        parameters = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
        parameters += filter(None, (arguments.vararg, arguments.kwarg))
        known = self._summaries
        env = {p.arg: Value(known.parameters.get((function, p.arg), NONE), ALL,
                            origin=known.origins.get((function, p.arg))) for p in parameters}
        if 'request' in env and self._uses_web_framework:  # Django, Starlette and aiohttp pass the request in
            env['request'] = replace(REQUEST, origin=(self._path, function.lineno))
        from_route = replace(FROM_REQUEST, origin=(self._path, function.lineno))

        for decorator in function.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                    and decorator.func.attr in ROUTE_DECORATORS and decorator.args):
                continue
            route = decorator.args[0]
            if not (isinstance(route, ast.Constant) and isinstance(route.value, str)):
                continue
            for converter, name in FLASK_PARAMETER.findall(route.value):
                if name in env:
                    if converter in ('int', 'float', 'uuid', 'any'):  # 'any' lists fixed choices
                        env[name] = HARMLESS
                    elif converter == 'path':
                        env[name] = from_route
                    else:  # Flask does not allow '/' in other parameters
                        env[name] = from_route.without(PATH)
            if self._uses_fastapi:
                self._add_fastapi_parameters(function, env, from_route)
        return env

    @staticmethod
    def _add_fastapi_parameters(function: ast.AST, env: Env, from_route: Value):
        """FastAPI fills every parameter from the request, except dependencies."""
        positional = [*function.args.posonlyargs, *function.args.args]
        defaults = [None] * (len(positional) - len(function.args.defaults)) + function.args.defaults
        for parameter, default in [*zip(positional, defaults),
                                   *zip(function.args.kwonlyargs, function.args.kw_defaults)]:
            annotation = ast.unparse(parameter.annotation) if parameter.annotation else ''
            if annotation in ('int', 'float', 'bool', 'UUID'):
                env[parameter.arg] = HARMLESS
            elif 'Depends' not in annotation + (ast.unparse(default) if default else ''):
                env[parameter.arg] = from_route

    # --- Statements ---------------------------------------------------------

    def _assign_name(self, env: Env, name: str, value: Value):
        env[name] = value
        self._ever[name] = either(self._ever[name], value) if name in self._ever else value

    def _block(self, statements: List[ast.stmt], env: Env) -> Optional[Env]:
        """Runs statements in order. Returns None if the end is never reached."""
        for statement in statements:
            env = self._statement(statement, env)
            if env is None:
                return None
        return env

    def _statement(self, node: ast.stmt, env: Env) -> Optional[Env]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for expression in [*node.decorator_list, *node.args.defaults, *filter(None, node.args.kw_defaults)]:
                self._eval(expression, env)
            if node not in self._inner:
                self._inner.append(node)
            self._assign_name(env, node.name, Value(unknown=ALL, function=node))
        elif isinstance(node, ast.ClassDef):
            for expression in [*node.decorator_list, *node.bases]:
                self._eval(expression, env)
            self._block(node.body, dict(env))
            self._assign_name(env, node.name, UNKNOWN)
        elif isinstance(node, ast.Assign):
            value = self._eval(node.value, env)
            if len(node.targets) > 1 and value.items is not None:
                value = value.opaque()  # Two names for the same list
            for target in node.targets:
                self._assign(target, value, env)
        elif isinstance(node, ast.AnnAssign):
            if node.value:
                self._assign(node.target, self._eval(node.value, env), env)
        elif isinstance(node, ast.AugAssign):
            old, added = self._look(node.target, env), self._eval(node.value, env)
            if isinstance(node.op, ast.Add) and old.items is None:
                self._assign(node.target, self._add(old, added), env)
            else:
                self._assign(node.target, combine([old, added]), env)
        elif isinstance(node, ast.Expr):
            self._eval(node.value, env)
            if isinstance(node.value, ast.Call) and self._real_names(node.value.func) & NEVER_RETURNS:
                return None
        elif isinstance(node, ast.Return):
            if node.value:
                self._add_return(self._eval(node.value, env))
            return None
        elif isinstance(node, ast.Raise):
            for expression in filter(None, (node.exc, node.cause)):
                self._eval(expression, env)
            return None
        elif isinstance(node, (ast.Break, ast.Continue)):
            if self._loops:
                self._loops[-1].append(env)
            return None
        elif isinstance(node, ast.If):
            return self._if(node, env)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            return self._loop(node, env)
        elif isinstance(node, (ast.Try, getattr(ast, 'TryStar', ast.Try))):
            return self._try(node, env)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self._eval(item.context_expr, env)
                if item.optional_vars:
                    self._assign(item.optional_vars, value, env)
            return self._block(node.body, env)
        elif isinstance(node, ast.Match):
            return self._match(node, env)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    env[target.value.id] = self._look(target.value, env).summary()
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                env.pop((item.asname or item.name).split('.')[0], None)
        elif isinstance(node, ast.Assert):
            self._eval(node.test, env)  # Not a check: 'python -O' removes asserts
        return env

    def _if(self, node: ast.If, env: Env) -> Optional[Env]:
        test = self._eval(node.test, env)
        # Both sides are read even if one is switched off now, as with
        # 'if DEBUG:', so that problems inside it are still judged correctly.
        yes = self._block(node.body, self._after_check(node.test, True, dict(env)))
        no = self._block(node.orelse, self._after_check(node.test, False, dict(env)))
        if test.const is NOT_CONSTANT:
            return merge(yes, no)
        return yes if test.const else no

    def _loop(self, node, env: Env) -> Optional[Env]:
        before = env
        self._loops.append([])
        # The second time shows what a value from one round does in the next
        for _ in range(2 if len(self._loops) <= MAX_REPEATED_LOOPS else 1):
            inside = dict(env)
            if isinstance(node, ast.While):
                self._eval(node.test, inside)
                inside = self._after_check(node.test, True, inside)
            else:
                self._assign(node.target, self._any_item(self._look(node.iter, inside)), inside)
            env = merge(env, self._block(node.body, inside), *self._loops[-1])
        self._loops.pop()
        env = merge(before, env)
        return self._block(node.orelse, env) if node.orelse else env

    def _try(self, node: ast.Try, env: Env) -> Optional[Env]:
        # An exception can happen after any statement, so handlers start from
        # a mix of all the states inside the try block.
        any_point, current = dict(env), dict(env)
        for statement in node.body:
            current = self._statement(statement, current)
            if current is None:
                break
            any_point = merge(any_point, current)
        if current is not None:
            current = self._block(node.orelse, current)
        ends = [current]
        for handler in node.handlers:
            inside = dict(any_point)
            if handler.name:
                self._assign_name(inside, handler.name, UNKNOWN)
            ends.append(self._block(handler.body, inside))
        after = merge(*ends)
        if node.finalbody:
            finished = self._block(node.finalbody, merge(any_point, after))
            if finished is None:
                return None
            if after is not None:
                after = self._block(node.finalbody, after)
        return after

    def _match(self, node: ast.Match, env: Env) -> Optional[Env]:
        subject = self._eval(node.subject, env)
        ends = []
        for case in node.cases:
            fits = self._pattern_fits(case.pattern, subject)
            if fits is False:
                continue
            inside = dict(env)
            for part in ast.walk(case.pattern):
                for name in (getattr(part, 'name', None), getattr(part, 'rest', None)):
                    if isinstance(name, str):
                        self._assign_name(inside, name, subject.summary())
            if case.guard:
                self._eval(case.guard, inside)
                inside = self._after_check(case.guard, True, inside)
            ends.append(self._block(case.body, inside))
            if fits and not case.guard:
                return merge(*ends)
        return merge(env, *ends)

    def _pattern_fits(self, pattern: ast.pattern, subject: Value) -> Optional[bool]:
        """True or False when certain, None when it depends on the value."""
        if isinstance(pattern, ast.MatchAs) and pattern.pattern is None:
            return True
        if isinstance(pattern, ast.MatchOr):
            fits = [self._pattern_fits(p, subject) for p in pattern.patterns]
            return True if True in fits else None if None in fits else False
        if (isinstance(pattern, ast.MatchValue) and isinstance(pattern.value, ast.Constant)
                and subject.const is not NOT_CONSTANT):
            return pattern.value.value == subject.const
        return None

    def _assign(self, target: ast.expr, value: Value, env: Env):
        if isinstance(target, ast.Name):
            self._assign_name(env, target.id, value)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, value.summary(), env)
        elif isinstance(target, (ast.Tuple, ast.List)):
            exact = (value.items is not None and value.is_list and len(value.items) == len(target.elts)
                     and not any(isinstance(e, ast.Starred) for e in target.elts))
            for i, element in enumerate(target.elts):
                self._assign(element, value.items[i] if exact else self._any_item(value), env)
        elif isinstance(target, ast.Subscript):
            key = self._eval(target.slice, env).const
            if isinstance(target.value, ast.Name):
                old = self._look(target.value, env)
                if old.items is not None and self._is_key(key) and (not old.is_list or key in old.items):
                    new = container({**old.items, key: value}, old.is_list)
                else:
                    new = combine([old, value])
                self._assign_name(env, target.value.id, new)
            else:
                self._eval(target.value, env)
        elif isinstance(target, ast.Attribute):
            owner = self._eval(target.value, env)
            # box.name = user_input puts user input into the box. The contents of
            # 'self' are not tracked: that would taint the whole object.
            if isinstance(target.value, ast.Name) and target.value.id not in ('self', 'cls') and value.tainted:
                self._assign_name(env, target.value.id, combine([owner, value]).opaque())

    def _add_return(self, value: Value):
        if self._function is not None:
            self._summaries.add_return(self._function, value.for_other_functions(), value.origin)

    # --- Checks: what is known after 'if ...' -------------------------------

    def _after_check(self, test: ast.expr, passed: bool, env: Env) -> Env:
        """Removes the risks that a check rules out on this side of an 'if'."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._after_check(test.operand, not passed, env)
        if isinstance(test, ast.BoolOp):
            # Every part is known only if 'and' passed or 'or' failed
            if isinstance(test.op, ast.And) == passed:
                for part in test.values:
                    env = self._after_check(part, passed, env)
        elif isinstance(test, ast.Compare) and len(test.ops) == 1:
            self._after_comparison(test.left, test.ops[0], test.comparators[0], passed, env)
        elif isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            self._after_method_check(test, passed, env)
        return env

    def _after_comparison(self, left: ast.expr, op: ast.cmpop, right: ast.expr, passed: bool, env: Env):
        if isinstance(op, (ast.NotIn, ast.NotEq)):
            passed = not passed
        if isinstance(op, (ast.In, ast.NotIn)):
            name, _ = self._checked_name(right, env)
            if isinstance(left, ast.Constant) and name:
                if not passed and left.value in ('..', '../'):
                    self._clear(env, name, frozenset({'path'}))
                elif not passed and left.value == '/':
                    self._clear(env, name, PATH)
            elif isinstance(right, ast.Attribute) and right.attr == 'parents':
                name, resolved = self._checked_name(right.value, env)
                if passed and name and resolved:  # base in path.parents
                    self._clear(env, name, PATH)
            else:
                name, _ = self._checked_name(left, env)
                if passed and name and not self._look(right, env).tainted:
                    self._clear(env, name, ALL)  # One of a list of allowed values
        elif isinstance(op, (ast.Eq, ast.NotEq)) and passed:
            for side, other in ((left, right), (right, left)):
                name, _ = self._checked_name(side, env)
                if name and isinstance(other, ast.Constant):
                    self._clear(env, name, ALL)
                elif (isinstance(side, ast.Call) and 'os.path.commonpath' in self._real_names(side.func)
                      and side.args and isinstance(side.args[0], (ast.List, ast.Tuple))):
                    for element in side.args[0].elts:
                        name, resolved = self._checked_name(element, env)
                        if name and resolved:
                            self._clear(env, name, PATH)

    def _after_method_check(self, test: ast.Call, passed: bool, env: Env):
        method = test.func.attr
        if 'os.path.isabs' in self._real_names(test.func) and test.args:
            name, _ = self._checked_name(test.args[0], env)
            if name and not passed:
                self._clear(env, name, frozenset({'abs'}))
            return
        name, resolved = self._checked_name(test.func.value, env)
        if not name:
            return
        if method in CHARACTER_CHECKS and passed:
            self._clear(env, name, ALL)
        elif method in ('startswith', 'is_relative_to') and test.args:
            prefix = self._look(test.args[0], env)
            # Without resolving first, '/data/../etc' also starts with '/data/'
            if passed and resolved and not prefix.tainted:
                self._clear(env, name, PATH)
            elif not passed and method == 'startswith' and prefix.const == '/':
                self._clear(env, name, frozenset({'abs'}))

    def _checked_name(self, node: ast.expr, env: Env) -> Tuple[Optional[str], bool]:
        """Finds the variable in 'x', 'str(x)' or 'x.resolve()', and whether it is resolved."""
        if isinstance(node, ast.Name):
            return node.id, node.id in env and env[node.id].resolved
        if isinstance(node, ast.Call):
            names = self._real_names(node.func)
            if node.args and names & (RESOLVERS | {'str', 'os.fspath'}):
                name, resolved = self._checked_name(node.args[0], env)
                return name, resolved or bool(names & RESOLVERS)
            if isinstance(node.func, ast.Attribute) and node.func.attr == 'resolve':
                return self._checked_name(node.func.value, env)[0], True
        return None, False

    @staticmethod
    def _clear(env: Env, name: str, attacks: FrozenSet[str]):
        if name in env:
            env[name] = replace(env[name].without(attacks), items=None)

    # --- Expressions --------------------------------------------------------

    def _look(self, node: ast.expr, env: Env) -> Value:
        """Reads a value where it cannot be changed, such as 'x' in 'x[0]'."""
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if self._real_names(node) & {'flask.request', 'bottle.request', 'quart.request'}:
                return replace(REQUEST, origin=(self._path, node.lineno))
            return self._outer.get(node.id, UNKNOWN)
        return self._eval(node, env)

    def _eval(self, node: ast.expr, env: Env) -> Value:
        if isinstance(node, ast.Name):
            value = self._look(node, env)
            if value.items is not None:
                # The list now has a second user that may change it later
                value = value.opaque()
                env[node.id] = value
            return value
        if isinstance(node, ast.Constant):
            return Value(const=node.value)
        if isinstance(node, ast.Call):
            return self._call(node, env)
        if isinstance(node, ast.Attribute):
            return self._attribute(node, env)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, env)
        if isinstance(node, ast.BinOp):
            return self._binary(node, env)
        if isinstance(node, ast.JoinedStr):
            text = Value(const='')
            for part in node.values:
                text = self._add(text, self._eval(part, env))
            return text
        if isinstance(node, ast.FormattedValue):
            if node.format_spec:
                self._eval(node.format_spec, env)
            return replace(self._look(node.value, env).summary())
        if isinstance(node, (ast.List, ast.Tuple)):
            values = [self._eval(e, env) for e in node.elts]
            if any(isinstance(e, ast.Starred) for e in node.elts):
                return combine(values)
            return container(dict(enumerate(values)), True)
        if isinstance(node, ast.Dict):
            keys = [self._eval(k, env) if k else UNKNOWN for k in node.keys]
            values = [self._eval(v, env) for v in node.values]
            if all(self._is_key(k.const) for k in keys):
                return container({k.const: v for k, v in zip(keys, values)}, False)
            return combine([*keys, *values])
        if isinstance(node, ast.Set):
            return combine([self._eval(e, env) for e in node.elts])
        if isinstance(node, ast.IfExp):
            test = self._eval(node.test, env)
            yes = self._eval(node.body, self._after_check(node.test, True, dict(env)))
            no = self._eval(node.orelse, self._after_check(node.test, False, dict(env)))
            return either(yes, no) if test.const is NOT_CONSTANT else yes if test.const else no
        if isinstance(node, ast.BoolOp):
            values = [self._eval(v, env) for v in node.values]
            result = values[0]
            for value in values[1:]:
                result = either(result, value)
            return result
        if isinstance(node, ast.Compare):
            return self._compare(node, env)
        if isinstance(node, ast.UnaryOp):
            value = self._eval(node.operand, env)
            if isinstance(node.op, ast.Not):
                return HARMLESS if value.const is NOT_CONSTANT else Value(const=not value.const)
            if isinstance(node.op, ast.USub) and type(value.const) is int:
                return Value(const=-value.const)
            return value.summary()
        if isinstance(node, ast.NamedExpr):
            value = self._eval(node.value, env)
            self._assign(node.target, value, env)
            return value
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self._comprehension(node, env)
        if isinstance(node, ast.Lambda):
            inside = dict(env)
            for parameter in ast.walk(node.args):
                if isinstance(parameter, ast.arg):
                    inside[parameter.arg] = UNKNOWN
            self._eval(node.body, inside)
            return UNKNOWN
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            if node.value:
                self._add_return(self._eval(node.value, env))
            return UNKNOWN
        if isinstance(node, (ast.Await, ast.Starred)):
            return self._eval(node.value, env)
        if isinstance(node, ast.Slice):
            return combine([self._eval(e, env) for e in (node.lower, node.upper, node.step) if e])
        return UNKNOWN

    def _add(self, left: Value, right: Value) -> Value:
        """Text put together with + or an f-string."""
        if isinstance(left.const, str) and isinstance(right.const, str) and len(left.const) + len(right.const) < 10_000:
            return Value(const=left.const + right.const)
        if type(left.const) is int and type(right.const) is int:
            return Value(const=left.const + right.const) if abs(left.const) < 1e15 > abs(right.const) else HARMLESS
        if left.const != '':
            right = right.without(frozenset({'abs'}))  # Not at the start of the path any more
        return combine([left, right])

    def _binary(self, node: ast.BinOp, env: Env) -> Value:
        left, right = self._eval(node.left, env), self._eval(node.right, env)
        if isinstance(node.op, ast.Add):
            return self._add(left, right)
        if type(left.const) is int and type(right.const) is int and abs(left.const) < 1e6 > abs(right.const):
            if isinstance(node.op, ast.Sub):
                return Value(const=left.const - right.const)
            if isinstance(node.op, ast.Mult):
                return Value(const=left.const * right.const)
        if isinstance(node.op, ast.Mod) and isinstance(left.const, str) and not left.const.startswith('%'):
            right = right.without(frozenset({'abs'}))
        return replace(combine([left, right]), is_path=isinstance(node.op, ast.Div) and (left.is_path or right.is_path))

    def _compare(self, node: ast.Compare, env: Env) -> Value:
        values = [self._look(e, env).const for e in (node.left, *node.comparators)]
        if len(values) == 2 and all(type(v) in (int, str) for v in values) and type(values[0]) is type(values[1]):
            a, b = values
            op = type(node.ops[0])
            result = {ast.Eq: a == b, ast.NotEq: a != b, ast.Lt: a < b, ast.LtE: a <= b,
                      ast.Gt: a > b, ast.GtE: a >= b}.get(op)
            if result is not None:
                return Value(const=result)
        return HARMLESS

    def _comprehension(self, node, env: Env) -> Value:
        inside = dict(env)
        for generator in node.generators:
            self._assign(generator.target, self._any_item(self._look(generator.iter, inside)), inside)
            for test in generator.ifs:
                self._eval(test, inside)
                inside = self._after_check(test, True, inside)
        parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        return combine([self._eval(part, inside) for part in parts])

    def _attribute(self, node: ast.Attribute, env: Env) -> Value:
        value = self._look(node.value, env)
        if value.is_path:
            if node.attr in ('name', 'stem', 'suffix'):
                return value.summary().without(PATH)
            return replace(value.summary(), is_path=node.attr == 'parent')
        if value.is_request:
            if node.attr in SAFE_REQUEST_ATTRIBUTES:
                return Value(unknown=ALL - PATH) if node.attr == 'method' else UNKNOWN
            return replace(FROM_REQUEST, origin=(self._path, node.lineno))
        return value.opaque()

    @staticmethod
    def _is_key(key: object) -> bool:
        return type(key) in (str, int, bool)

    @staticmethod
    def _any_item(value: Value) -> Value:
        return combine(value.items.values()) if value.items else value.summary()

    def _subscript(self, node: ast.Subscript, env: Env) -> Value:
        value, index = self._look(node.value, env), self._eval(node.slice, env)
        if isinstance(value.const, str) and type(index.const) is int and abs(index.const) < len(value.const):
            return Value(const=value.const[index.const])
        if value.items is not None and self._is_key(index.const):
            key = index.const
            if value.is_list and type(key) is int and key < 0:
                key += len(value.items)
            if key in value.items:
                return value.items[key]
        return value.summary()

    # --- Calls --------------------------------------------------------------

    def _call(self, node: ast.Call, env: Env) -> Value:
        names = self._real_names(node.func)
        is_method = isinstance(node.func, ast.Attribute)
        receiver = self._look(node.func.value, env) if is_method else self._look(node.func, env)
        if receiver.is_request:
            receiver = replace(receiver, origin=(self._path, node.lineno))
        pure = bool(names & (PURE_FUNCTIONS | HARMLESS_FUNCTIONS | DECODERS | CLEANERS.keys()))
        method = node.func.attr if is_method else None

        # A function that is not known to be pure may change a list it is given
        read = self._look if pure or method in PURE_METHODS else self._eval
        positional = [read(a, env) for a in node.args]
        keywords = {k.arg: read(k.value, env) for k in node.keywords}
        arguments = [*positional, *keywords.values()]

        if arguments:
            first = arguments[0]
            seen = self.first_argument.get(node)
            self.first_argument[node] = either(seen, first) if seen else first
        self._check_file_access(node, names, method, receiver, positional, keywords)

        function = receiver.function if not is_method else self._own_method(node.func)
        skip_self = function is not None and is_method and not has_decorator(function, 'staticmethod')
        if function is None and not pure and not self._is_local(node.func, env):
            function = self._find_function(node.func)
            skip_self = function is not None and has_decorator(function, 'classmethod')
        if function is not None:
            unpacked = any(isinstance(a, ast.Starred) for a in node.args) or None in keywords
            return self._call_own_function(function, skip_self, positional, keywords, unpacked)

        # Flask: request.args.get('page', 1, type=int)
        to_number = any(k.arg == 'type' and self._real_names(k.value) & HARMLESS_FUNCTIONS for k in node.keywords)
        if names & HARMLESS_FUNCTIONS or method in ('hexdigest', 'digest') or method in ('get', 'getlist') and to_number:
            return HARMLESS
        for name in names & CLEANERS.keys():
            return combine(arguments).without(CLEANERS[name])
        if names & DECODERS:
            if all(a.const is not NOT_CONSTANT for a in arguments):
                return HARMLESS
            joined = combine(arguments)
            if not joined.tainted:
                return UNKNOWN
            result = replace(FROM_REQUEST, origin=joined.origin)
            return result if joined.is_known_input else result.possible()
        if names & PURE_FUNCTIONS:
            return self._pure_function(names, positional, arguments)
        if is_method:
            return self._method(node, method, receiver, positional, arguments, env)
        return combine(arguments).possible()

    def _pure_function(self, names: Set[str], positional: List[Value], arguments: List[Value]) -> Value:
        result = combine(arguments)
        if names & PATH_CLASSES:
            return replace(result, is_path=True)
        if names & RESOLVERS:
            return replace(result, resolved=True)
        if 'str' in names and len(positional) == 1 and positional[0].resolved:
            return replace(result, resolved=True)
        return result

    def _method(self, node: ast.Call, method: str, receiver: Value, positional: List[Value],
                arguments: List[Value], env: Env) -> Value:
        name = node.func.value.id if isinstance(node.func.value, ast.Name) else None
        if receiver.items is not None and name:
            known = self._list_or_dict_method(method, name, receiver, positional, env)
            if known is not None:
                return known
        if method == 'get' and arguments:
            # The key chooses the value but does not become part of it
            return combine([receiver.opaque(), *(a.possible() for a in arguments[1:])])
        if method in PURE_METHODS:
            result = combine([receiver, *arguments])
            if receiver.is_path and method in PATH_BUILDING_METHODS:
                return replace(result, is_path=True, resolved=method == 'resolve')
            first = positional[0].const if positional else None
            if method in ('split', 'rsplit') and first == '/' and len(arguments) == 1:
                return result.without(PATH)  # No piece contains a '/'
            if method == 'lstrip' and isinstance(first, str) and '/' in first:
                return result.without(frozenset({'abs'}))
            if method == 'replace' and first == '/' and len(positional) > 1:
                new = positional[1].const
                if isinstance(new, str) and '/' not in new:
                    return result.without(PATH)
            return result
        # box.add(user_input) puts user input into the box
        filled = combine([receiver, *arguments]).opaque()
        if name and name in env and filled.tainted - receiver.tainted:
            self._assign_name(env, name, filled)
        return combine([receiver.opaque(), combine(arguments).possible()])

    def _list_or_dict_method(self, method: str, name: str, receiver: Value,
                             positional: List[Value], env: Env) -> Optional[Value]:
        key = positional[0].const if positional else NOT_CONSTANT
        if receiver.is_list:
            values = list(receiver.items.values())
            if method == 'append' and len(positional) == 1:
                self._assign_name(env, name, container({**receiver.items, len(values): positional[0]}, True))
                return HARMLESS
            index = -1 if not positional else key
            if method == 'pop' and type(index) is int and -len(values) <= index < len(values):
                taken = values.pop(index)
                self._assign_name(env, name, container(dict(enumerate(values)), True))
                return taken
        elif method == 'get' and self._is_key(key):
            if key in receiver.items:
                return receiver.items[key]
            return positional[1] if len(positional) > 1 else Value(const=None)
        if method not in PURE_METHODS:
            self._assign_name(env, name, combine([receiver, *positional]).opaque())
        return None

    def _own_method(self, func: ast.Attribute) -> Optional[ast.AST]:
        """Finds the function behind self.method(), if only one has that name."""
        if isinstance(func.value, ast.Name) and func.value.id in ('self', 'cls'):
            candidates = self._methods.get(func.attr, [])
            return candidates[0] if len(candidates) == 1 else None
        return None

    @staticmethod
    def _is_local(func: ast.expr, env: Env) -> bool:
        """True for a variable, which may only look like an imported name."""
        while isinstance(func, ast.Attribute):
            func = func.value
        return isinstance(func, ast.Name) and func.id in env

    def _call_own_function(self, function: ast.AST, skip_self: bool, positional: List[Value],
                           keywords: Dict[Optional[str], Value], unpacked: bool) -> Value:
        """Passes the arguments on to a function of the project and returns its result."""
        known, details = self._summaries, function.args
        known.add_caller(function, self)
        names = [p.arg for p in (*details.posonlyargs, *details.args)][1 if skip_self else 0:]
        named = {*names, *(p.arg for p in details.kwonlyargs)}
        if unpacked:  # f(*values): which value goes where is not known
            anything = combine([*positional, *keywords.values()])
            passed = [(name, anything) for name in named]
            passed += [(extra.arg, anything) for extra in (details.vararg, details.kwarg) if extra]
        else:
            passed = list(zip(names, positional))
            if details.vararg:
                passed += [(details.vararg.arg, value) for value in positional[len(names):]]
            passed += [(name, value) for name, value in keywords.items() if name in named]
            if details.kwarg:
                passed += [(details.kwarg.arg, value) for name, value in keywords.items() if name not in named]
        for name, value in passed:
            known.add_parameter(function, name, value.for_other_functions(), value.origin)
        return Value(known.returns.get(function, NONE), ALL, origin=known.origins.get(function))

    def _check_file_access(self, node: ast.Call, names: Set[str], method: Optional[str], receiver: Value,
                           positional: List[Value], keywords: Dict[Optional[str], Value]):
        paths: List[Value] = []
        used = None
        for name in sorted(names & FILE_FUNCTIONS.keys()):
            if receiver.function is None:  # Not the project's own function called 'open'
                used = name
                paths = [positional[i] for i in FILE_FUNCTIONS[name] if i < len(positional)]
                paths += [v for k, v in keywords.items() if k in FILE_KEYWORDS]
        if receiver.is_path and method in PATH_METHODS:
            used, paths = method, [receiver]
        elif method == 'save' and positional and positional[0].surely_carries(PATH):  # request.files['f'].save(path)
            used, paths = method, positional[:1]
        if used and any(path.tainted & PATH for path in paths):
            self.file_access[node] = (used, used in EXISTENCE_CHECKS, combine(paths))
