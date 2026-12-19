"""Reads the text of an expression in the package's source: its fixed parts, in order, and the places a value is
filled in. The package is read with ``ast`` and never imported."""

from __future__ import annotations

import ast
import itertools
import re
import string
from collections.abc import Mapping
from dataclasses import dataclass, field

from tests.conftest import ROOT

PACKAGE = ROOT / "src" / "iltero_schemas"

# A template: its fixed text and, as None, each place a value is filled in. No two neighbours are alike.
Template = tuple[str | None, ...]

# Alternatives a message may have before it is taken as unread: a guard against a product of branches.
MAX_ALTERNATIVES = 64
# How many names, calls and constants a text is followed through before it is taken as unread: a guard against a name
# that is defined by itself.
MAX_DEPTH = 8
PERCENT_CONVERSION = re.compile(r"%[-#0 +]*\d*(?:\.\d+)?[sdrifxXa%]")
# What a placeholder may stand for: at least one character, none of them a line break or the "; " that joins problems.
PLACEHOLDER = r"(?:(?!; )[^\n])+?"


def has_fixed_text(parts: Template) -> bool:
    """Whether ``parts`` holds fixed text with a letter in it."""
    return fixed_letters(parts) > 0


def fixed_letters(parts: Template) -> int:
    """How many letters the fixed text of ``parts`` holds."""
    return sum(sum(c.isalpha() for c in part) for part in parts if part is not None)


def normalise(parts: list[str | None]) -> Template:
    """``parts`` with neighbouring texts joined, neighbouring placeholders joined and empty texts dropped."""
    out: list[str | None] = []
    for part in parts:
        if part == "":
            continue
        if out and ((part is None and out[-1] is None) or (part is not None and out[-1] is not None)):
            if part is not None:
                out[-1] = (out[-1] or "") + part
            continue
        out.append(part)
    return tuple(out)


def render(template: Template) -> str:
    """The template as text, a placeholder shown as an ellipsis."""
    return "".join("…" if part is None else part for part in template)


def holds(template: Template, text: str) -> bool:
    """Whether ``text`` holds the whole of ``template``, from its first fixed part to its last."""
    pattern = "".join(PLACEHOLDER if part is None else re.escape(part) for part in template)
    return re.search(pattern, text, re.DOTALL) is not None


def fixed_words(template: Template) -> int:
    """How many words the fixed text of ``template`` holds."""
    return sum(len(part.split()) for part in template if part is not None)


@dataclass
class ModuleInfo:
    """One module: what it defines at its top, and what it imports."""

    relative: str
    dotted: str
    tree: ast.Module
    constants: dict[str, ast.expr] = field(default_factory=dict)
    functions: dict[str, ast.FunctionDef] = field(default_factory=dict)
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    module_aliases: dict[str, str] = field(default_factory=dict)


def module_from_source(source: str, relative: str, dotted: str) -> ModuleInfo:
    """The module ``source`` written at ``relative``, which is named ``dotted`` when imported."""
    tree = ast.parse(source)
    info = ModuleInfo(relative=relative, dotted=dotted, tree=tree)
    package = dotted if relative.endswith("__init__.py") else dotted.rpartition(".")[0]
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            info.constants[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            info.constants[node.target.id] = node.value
        elif isinstance(node, ast.FunctionDef):
            info.functions[node.name] = node
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                anchor = package.split(".")[: len(package.split(".")) - (node.level - 1)]
                base = ".".join([*anchor, *([node.module] if node.module else [])])
            for alias in node.names:
                info.imports[alias.asname or alias.name] = (base, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    info.module_aliases[alias.asname] = alias.name
    return info


def package_modules() -> dict[str, ModuleInfo]:
    """Every module of the package, by dotted name."""
    modules: dict[str, ModuleInfo] = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        parts = list(path.relative_to(PACKAGE.parent).with_suffix("").parts)
        dotted = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        info = module_from_source(path.read_text(encoding="utf-8"), path.relative_to(PACKAGE).as_posix(), dotted)
        modules[dotted] = info
    return modules


def function_of(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> ast.FunctionDef | None:
    """The function ``node`` is written in, or None at the top of a module."""
    current = parents.get(node)
    while current is not None:
        if isinstance(current, ast.FunctionDef):
            return current
        current = parents.get(current)
    return None


def parameters(function: ast.FunctionDef) -> set[str]:
    """The names of the parameters of ``function``."""
    arguments = function.args
    names = [a.arg for a in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)]
    names += [a.arg for a in (arguments.vararg, arguments.kwarg) if a is not None]
    return set(names)


def _assigned(function: ast.FunctionDef, name: str) -> list[ast.expr] | None:
    """The values ``name`` is set to in ``function``, or None when it is set in a way a message cannot be read from."""
    values: list[ast.expr] = []
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            values.append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            if node.value is not None:
                values.append(node.value)
        elif isinstance(node, (ast.AugAssign, ast.For, ast.comprehension, ast.NamedExpr, ast.withitem)):
            targets = [getattr(node, "target", None), getattr(node, "optional_vars", None)]
            if any(isinstance(t, ast.Name) and t.id == name for t in targets if t is not None):
                return None
    return values


Bound = Mapping[str, list[Template]]


class Resolver:
    """Reads the text of an expression: its fixed parts and the places a value is filled in."""

    def __init__(self, modules: dict[str, ModuleInfo]) -> None:
        self.modules = modules

    def parts(
        self,
        node: ast.expr,
        module: ModuleInfo,
        function: ast.FunctionDef | None,
        depth: int = 0,
        bound: Bound | None = None,
    ) -> list[Template]:
        """The templates ``node`` can be; an expression that is not read gives a single placeholder.

        ``bound`` gives the texts a call passed to the parameters of ``function``, when ``node`` is a message a
        function builds from its parameters."""
        hole: list[Template] = [(None,)]
        if depth > MAX_DEPTH:
            return hole
        if isinstance(node, ast.Constant):
            return [(node.value,)] if isinstance(node.value, str) else hole
        if isinstance(node, ast.JoinedStr):
            return self._joined(node, module, function, depth, bound)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._product(
                [
                    self.parts(node.left, module, function, depth + 1, bound),
                    self.parts(node.right, module, function, depth + 1, bound),
                ]
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self._percent(node, module, function, depth, bound)
        if isinstance(node, ast.IfExp):
            return [
                *self.parts(node.body, module, function, depth + 1, bound),
                *self.parts(node.orelse, module, function, depth + 1, bound),
            ]
        if isinstance(node, ast.Call):
            return self._call(node, module, function, depth, bound)
        if isinstance(node, ast.Name):
            return self.name(node.id, module, function, depth, bound)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, module, depth)
        if isinstance(node, ast.Attribute):
            return self._attribute(node, module, depth)
        return hole

    def _product(self, choices: list[list[Template]]) -> list[Template]:
        count = 1
        for choice in choices:
            count *= len(choice)
        if count > MAX_ALTERNATIVES:
            return [(None,)]
        return [
            normalise([part for template in combination for part in template])
            for combination in itertools.product(*choices)
        ]

    def _joined(
        self, node: ast.JoinedStr, module: ModuleInfo, function: ast.FunctionDef | None, depth: int, bound: Bound | None
    ) -> list[Template]:
        choices: list[list[Template]] = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                choices.append([(str(value.value),)])
            elif isinstance(value, ast.FormattedValue):
                plain = value.conversion == -1 and value.format_spec is None
                inner = self._module_constant(value.value, module, depth) if plain else None
                name = value.value
                if plain and bound and isinstance(name, ast.Name) and function is not None:
                    if name.id in parameters(function):
                        inner = bound.get(name.id, inner)
                choices.append(inner if inner else [(None,)])
        return self._product(choices)

    def _module_constant(self, node: ast.expr, module: ModuleInfo, depth: int) -> list[Template] | None:
        """The text of a module constant ``node`` names, when it is one that holds fixed text only."""
        if isinstance(node, ast.Name):
            found = self.name(node.id, module, None, depth + 1)
        elif isinstance(node, ast.Attribute):
            found = self._attribute(node, module, depth + 1)
        else:
            return None
        if len(found) == 1 and None not in found[0] and has_fixed_text(found[0]):
            return found
        return None

    def _percent(
        self, node: ast.BinOp, module: ModuleInfo, function: ast.FunctionDef | None, depth: int, bound: Bound | None
    ) -> list[Template]:
        results: list[Template] = []
        for left in self.parts(node.left, module, function, depth + 1, bound):
            if None in left:
                results.append((None,))
                continue
            built: list[str | None] = []
            for index, piece in enumerate(PERCENT_CONVERSION.split("".join(part for part in left if part))):
                if index:
                    built.append(None)
                built.append(piece)
            results.append(normalise(built))
        return results

    def _call(
        self, node: ast.Call, module: ModuleInfo, function: ast.FunctionDef | None, depth: int, bound: Bound | None
    ) -> list[Template]:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            results: list[Template] = []
            for base in self.parts(func.value, module, function, depth + 1, bound):
                if None in base:
                    results.append((None,))
                    continue
                built: list[str | None] = []
                for text, field_name, _spec, _conversion in string.Formatter().parse("".join(p for p in base if p)):
                    built.append(text)
                    if field_name is not None:
                        built.append(None)
                results.append(normalise(built))
            return results
        if isinstance(func, ast.Name) and func.id in module.functions and func.id != getattr(function, "name", None):
            helper = module.functions[func.id]
            returned = [r.value for r in ast.walk(helper) if isinstance(r, ast.Return) and r.value is not None]
            if returned:
                out: list[Template] = []
                for value in returned:
                    out.extend(self.parts(value, module, helper, depth + 1))
                return out
        return [(None,)]

    def name(
        self,
        name: str,
        module: ModuleInfo,
        function: ast.FunctionDef | None,
        depth: int = 0,
        bound: Bound | None = None,
    ) -> list[Template]:
        """The templates a name stands for: a parameter given by a call, a local set once or more, a module constant
        or an imported one."""
        if depth > MAX_DEPTH:
            return [(None,)]
        if function is not None:
            if name in parameters(function):
                return (bound or {}).get(name, [(None,)])
            assigned = _assigned(function, name)
            if assigned is None:
                return [(None,)]
            if assigned:
                return [t for value in assigned for t in self.parts(value, module, function, depth + 1, bound)]
        if name in module.constants:
            return self.parts(module.constants[name], module, None, depth + 1)
        if name in module.imports:
            source, original = module.imports[name]
            other = self.modules.get(source)
            if other is not None and original in other.constants:
                return self.parts(other.constants[original], other, None, depth + 1)
            if other is not None and original in other.imports:
                return self.name(original, other, None, depth + 1)
        return [(None,)]

    def _attribute(self, node: ast.Attribute, module: ModuleInfo, depth: int) -> list[Template]:
        if isinstance(node.value, ast.Name):
            target = module.imports.get(node.value.id)
            dotted = f"{target[0]}.{target[1]}" if target else module.module_aliases.get(node.value.id)
            other = self.modules.get(dotted) if dotted else None
            if other is not None and node.attr in other.constants:
                return self.parts(other.constants[node.attr], other, None, depth + 1)
        return [(None,)]

    def _subscript(self, node: ast.Subscript, module: ModuleInfo, depth: int) -> list[Template]:
        """Every text of a module table (a dict, tuple or list of texts) a subscript reads from, each read in the
        module that owns the table."""
        table = self._table(node.value, module)
        if table is None:
            return [(None,)]
        owner, values = table
        out: list[Template] = []
        for value in values:
            out.extend(self.parts(value, owner, None, depth + 1))
        return out

    def _table(self, node: ast.expr, module: ModuleInfo) -> tuple[ModuleInfo, list[ast.expr]] | None:
        if not isinstance(node, ast.Name):
            return None
        owner = module
        value = module.constants.get(node.id)
        if value is None and node.id in module.imports:
            source, original = module.imports[node.id]
            other = self.modules.get(source)
            if other is not None:
                owner, value = other, other.constants.get(original)
        if isinstance(value, ast.Dict):
            return owner, [v for v in value.values]
        if isinstance(value, (ast.Tuple, ast.List)):
            return owner, list(value.elts)
        return None
