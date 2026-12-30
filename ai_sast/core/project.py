"""Connects the files of a project, so that data can be followed between them."""
import ast
import os
import sys
from typing import Dict, List, Optional, Set, Tuple

MAX_REEXPORTS = 5   # How many files an imported name is followed through
MAX_READS = 12      # How often one file is read again because others changed

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class SourceFile:
    """One file: its place in the project and the functions it defines."""

    def __init__(self, path: str, tree: ast.Module, aliases: Dict[str, Set[str]], star_imports: List[str]):
        self.path = path
        self.aliases = aliases
        self.star_imports = star_imports
        parts = os.path.splitext(os.path.abspath(path))[0].split(os.sep)
        self.is_package = parts[-1] == '__init__'
        self.location = tuple(parts[:-1] if self.is_package else parts)
        self.functions: Dict[str, ast.AST] = {}
        for node in tree.body:
            if isinstance(node, FUNCTIONS):
                self.functions[node.name] = node
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    # Normal methods need an object, whose contents are not tracked
                    if isinstance(item, FUNCTIONS) and has_decorator(item, 'staticmethod', 'classmethod'):
                        self.functions[f'{node.name}.{item.name}'] = item


def has_decorator(function: ast.AST, *names: str) -> bool:
    return any(isinstance(d, ast.Name) and d.id in names for d in function.decorator_list)


class Project:
    """Finds the function that a call in one file refers to in another."""

    def __init__(self):
        self._by_location: Dict[Tuple[str, ...], SourceFile] = {}
        self._by_name: Dict[str, List[SourceFile]] = {}

    def add(self, file: SourceFile):
        self._by_location[file.location] = file

    def connect(self):
        """Works out the names under which each file can be imported."""
        self._by_name.clear()
        packages = {f.location for f in self._by_location.values() if f.is_package}
        for file in self._by_location.values():
            for start in range(1, len(file.location)):
                # An import starts from a folder that is not itself a package
                if file.location[:start] not in packages:
                    self._by_name.setdefault('.'.join(file.location[start:]), []).append(file)

    def find_function(self, name: str, user: SourceFile, depth: int = 0) -> Optional[ast.AST]:
        """
        Finds a function by its full name, such as 'app.tools.run' or, for a
        relative import, '.tools.run'. Returns None if it is not certain.
        """
        if depth > MAX_REEXPORTS:
            return None
        if name in user.functions:
            return user.functions[name]

        without_dots = name.lstrip('.')
        level = len(name) - len(without_dots)
        parts = without_dots.split('.')
        if not level and parts[0] in sys.stdlib_module_names:
            return None
        for length in range(len(parts) - 1, -1 if level else 0, -1):
            file = self._find_file(parts[:length], level, user)
            if file is not None:
                return self._find_in_file('.'.join(parts[length:]), file, depth)
        return None

    def _find_file(self, module: List[str], level: int, user: SourceFile) -> Optional[SourceFile]:
        if level:
            up = level - 1 if user.is_package else level
            return self._by_location.get((*user.location[:len(user.location) - up], *module))
        candidates = self._by_name.get('.'.join(module), [])
        if len(candidates) < 2:
            return candidates[0] if candidates else None
        # Two files share this name, so take the one nearest to the import
        nearness = [len(os.path.commonprefix([c.location, user.location])) for c in candidates]
        best = max(nearness)
        return candidates[nearness.index(best)] if nearness.count(best) == 1 else None

    def _find_in_file(self, name: str, file: SourceFile, depth: int) -> Optional[ast.AST]:
        if name in file.functions:
            return file.functions[name]
        # The file may itself import the function from somewhere else
        first, dot, rest = name.partition('.')
        targets = [target + dot + rest for target in sorted(file.aliases.get(first, ()))]
        targets += [module + ('' if module.endswith('.') else '.') + name for module in file.star_imports]
        for target in targets:
            function = self.find_function(target, file, depth + 1)
            if function is not None:
                return function
        return None


class Summaries:
    """
    What is known about each function in the project: which attacks reach its
    parameters and results from a web request. This only grows, and when it
    does, the files that depend on it are marked to be read again.
    """

    def __init__(self):
        self.parameters: Dict[Tuple[ast.AST, str], frozenset] = {}
        self.returns: Dict[ast.AST, frozenset] = {}
        self.origins: Dict[object, Optional[Tuple[str, int]]] = {}
        self.owner: Dict[ast.AST, object] = {}
        self.callers: Dict[ast.AST, List[object]] = {}
        self.outdated: Dict[object, None] = {}  # Used as an ordered set

    def add_parameter(self, function: ast.AST, name: str, attacks: frozenset, origin):
        if self._grow(self.parameters, (function, name), attacks, origin) and function in self.owner:
            self.outdated[self.owner[function]] = None

    def add_return(self, function: ast.AST, attacks: frozenset, origin):
        if self._grow(self.returns, function, attacks, origin):
            self.outdated.update(dict.fromkeys(self.callers.get(function, ())))

    def add_caller(self, function: ast.AST, flow: object):
        callers = self.callers.setdefault(function, [])
        if flow not in callers:
            callers.append(flow)

    def _grow(self, table: dict, key, attacks: frozenset, origin) -> bool:
        known = table.get(key, frozenset())
        if attacks <= known:
            return False
        table[key] = known | attacks
        self.origins.setdefault(key, origin)
        return True


def follow_data(analyzers: list):
    """Reads all files, then reads again those affected by what others revealed."""
    project, summaries = Project(), Summaries()
    active = {}
    for analyzer in analyzers:
        if analyzer.source is not None:
            project.add(analyzer.source)
            active[analyzer.start_flow(project, summaries)] = analyzer
    project.connect()

    reads = dict.fromkeys(active, 0)
    summaries.outdated.update(dict.fromkeys(active))
    while summaries.outdated:
        flow = next(iter(summaries.outdated))
        del summaries.outdated[flow]
        if flow not in active:
            continue
        reads[flow] += 1
        if reads[flow] > MAX_READS:
            active[flow].flow_incomplete("the data flow between its functions is too complex")
            continue
        try:
            flow.read()
        except RecursionError:
            # Its functions can no longer be followed, so everyone must go back
            # to treating them as unknown.
            active.pop(flow).flow_failed("the code is nested too deeply to follow its data")
            flow.failed = True
            for function in flow.functions:
                summaries.owner.pop(function, None)
                summaries.outdated.update(dict.fromkeys(summaries.callers.get(function, ())))
