"""Every refusal message the package's source can give, found by reading it with ``ast``.

A refusal message is a template: its fixed text, in order, with a placeholder where a value is filled in. The scan
finds the messages written in these shapes, and nothing else:

- the first argument of an error whose name ends in ``Error``, except the errors of a programmer's own mistake;
- the message of a call to a class that carries one (``MESSAGE_FIELDS``), such as ``RunListProblem``;
- the message given to a function that passes a parameter on as a message, such as ``self.fail(at, "...")``;
- the second part of a ``(where, what)`` pair added to a list of problems, returned or yielded;
- a text added to a list of problems, ``problems.append("...")``;
- a text that is set to a name, returned, yielded, put in a dict or a comprehension, or chosen with ``or``;
- the entries of a module table of sentences, such as ``_SENTENCES``.

A name is followed to the constant it stands for, in its module or an imported one. A message it cannot read is
recorded as unread, with the place, so a review can accept it. ``long_strings`` lists every other text of three or
more words, so a message in a shape this scan does not know cannot go unnoticed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from functools import cache

from tests.refusal_resolver import (
    ModuleInfo,
    Resolver,
    Template,
    fixed_letters,
    function_of,
    has_fixed_text,
    package_modules,
    render,
)
from tests.refusal_vector_texts import LONG_MESSAGE_WORDS

# The errors of a program's own mistake, not of a document: the package refuses a document with the others.
PROGRAMMER_ERRORS = {"TypeError", "KeyError", "AssertionError", "RuntimeError", "NotImplementedError"}
# The calls that add to a list of problems.
PROBLEM_METHODS = {"append", "extend", "add", "insert"}
# The containers a problem pair sits in on its way to the list of problems.
PAIR_CONTAINERS = (
    ast.List,
    ast.Set,
    ast.Tuple,
    ast.ListComp,
    ast.SetComp,
    ast.GeneratorExp,
    ast.IfExp,
    ast.Starred,
    ast.BoolOp,
)
# The variable names a problem pair gives its place by.
PLACE_NAMES = {"where", "at", "place", "path"}
# The classes that carry a message, and the field it is in: a call gives it by keyword or by position.
MESSAGE_FIELDS = {
    "AuditPackageReissueDifference": "problem",
    "CitedFileProblem": "problem",
    "EvaluatorFailure": "detail",
    "Execution": "detail",
    "FileProblem": "message",
    "GapReason": "detail",
    "OtherRecordProblem": "problem",
    "Issue": "message",
    "PropertyResult": "detail",
    "ReissueDifference": "problem",
    "RunListProblem": "problem",
    "RunListReissueDifference": "problem",
    "ServedPartDiffers": "problem",
    "RunProblem": "problem",
    "StatementDifference": "problem",
    "StatementFinding": "sentence",
}
# A list a text is added to is one of problems when its name says so.
PROBLEM_LIST = re.compile(r"problem|refus|differen|note|gap|issue|mistake|found")
# The fewest letters the fixed text of a message holds: a template with fewer is a fragment of a message built
# elsewhere, such as a unit or a label.
MINIMUM_LETTERS = 8
# The modules whose loose texts are not messages: the compiler writes the text of a program, and the others write
# vector files and schema files. The backstop reads the vector module that writes the docs table.
LOOSE_TEXT_SKIPPED = ("compiler/", "vectors/", "schema_files.py")
BACKSTOP_SKIPPED = ("compiler/", "vectors/")
BACKSTOP_READ = ("vectors/folder_table.py",)
# A module table holds sentences when its name says so; each of its values is a message.
SENTENCE_TABLE = re.compile(r"SENTENCES|PROBLEMS|MESSAGES|REFUSALS|DIFFERENCES")


@dataclass(frozen=True)
class Unread:
    """A place where a refusal message is given but its text cannot be read from the source: the module, the function
    it is written in and the source text of the call or pair."""

    file: str
    function: str
    source: str


@dataclass
class Scan:
    """The refusal messages of a set of modules, each by its key, the fragments of messages built elsewhere, and each
    place a message could not be read with the number of times it is written."""

    messages: dict[str, Template] = field(default_factory=dict)
    fragments: dict[str, Template] = field(default_factory=dict)
    unread: dict[Unread, int] = field(default_factory=dict)


def _error_name(call: ast.Call) -> str | None:
    func = call.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if name is None or not name.endswith("Error") or name in PROGRAMMER_ERRORS:
        return None
    return name


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _call_name(call: ast.Call) -> str | None:
    func = call.func
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None


def _is_problem_pair(node: ast.Tuple, parents: dict[ast.AST, ast.AST]) -> str | None:
    """How a two-element tuple is a (where, what) pair of a list of problems: "added problems" or "added" to a list
    of them, or "returned" in one (or yielded); None for any other tuple."""
    child: ast.AST = node
    parent = parents.get(child)
    while isinstance(parent, PAIR_CONTAINERS) or isinstance(parent, ast.comprehension):
        child, parent = parent, parents.get(parent)
    if isinstance(parent, ast.Call):
        func = parent.func
        if child in parent.args and isinstance(func, ast.Attribute) and func.attr in PROBLEM_METHODS:
            return "added problems" if "problem" in ast.unparse(func.value) else "added"
        return None
    if isinstance(parent, ast.Assign) and any(PROBLEM_LIST.search(ast.unparse(t)) for t in parent.targets):
        return "returned"
    return "returned" if isinstance(parent, (ast.Return, ast.Yield, ast.YieldFrom)) else None


def _rewraps_an_error(arg: ast.expr, parents: dict[ast.AST, ast.AST]) -> bool:
    """Whether ``arg`` is the text of the error just caught, ``str(error)``: that text is counted where it was
    raised."""
    if not (
        isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "str" and len(arg.args) == 1
    ):
        return False
    caught = arg.args[0]
    current = parents.get(arg)
    while current is not None:
        if isinstance(current, ast.ExceptHandler) and isinstance(caught, ast.Name) and current.name == caught.id:
            return True
        current = parents.get(current)
    return False


def _names_a_place(node: ast.expr) -> bool:
    """Whether ``node`` is the first part of a (where, what) pair: a dotted path, a text with a value in it, or a
    name that says where. A plain word is a label or a code, not a place."""
    if isinstance(node, ast.Name):
        return node.id in PLACE_NAMES
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and "." in node.value
    return isinstance(node, ast.JoinedStr)


def _has_words(templates: list[Template]) -> bool:
    """Whether some template holds fixed text with a space in it: a sentence, not a reason code."""
    return any(part is not None and re.search(r"\s", part) for template in templates for part in template)


def _positional_fields(modules: dict[str, ModuleInfo]) -> dict[str, list[str]]:
    """The fields of each message class, in the order a call gives them by position, those of a base class first."""
    classes = {n.name: n for m in modules.values() for n in m.tree.body if isinstance(n, ast.ClassDef)}

    def fields_of(name: str) -> list[str]:
        node = classes[name]
        inherited = [
            f for base in node.bases if isinstance(base, ast.Name) and base.id in classes for f in fields_of(base.id)
        ]
        own = [s.target.id for s in node.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
        return [*inherited, *own]

    return {name: fields_of(name) for name in MESSAGE_FIELDS if name in classes}


# A function is named by its class, or by an empty text at the top of a module, and its own name.
HelperKey = tuple[str, str]


@dataclass
class _Helper:
    """A function that builds a refusal message from its parameters: where each parameter is (by position and by
    name), and the message arguments of each refusal it makes, one list for each."""

    module: ModuleInfo
    function: ast.FunctionDef
    parameters: list[tuple[int, str]] = field(default_factory=list)
    sites: list[list[ast.expr]] = field(default_factory=list)


def _names_in(node: ast.AST) -> set[str]:
    """The names a text is made of: not those given to a call, which makes its own text, except ``str`` and
    ``format``."""
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Call):
        func = node.func
        if not (
            (isinstance(func, ast.Name) and func.id == "str")
            or (isinstance(func, ast.Attribute) and func.attr == "format")
        ):
            return set()
    return {name for child in ast.iter_child_nodes(node) for name in _names_in(child)}


def _is_super_init(call: ast.Call) -> bool:
    """Whether ``call`` is ``super().__init__(...)``."""
    func = call.func
    return (
        isinstance(func, ast.Attribute)
        and func.attr == "__init__"
        and isinstance(func.value, ast.Call)
        and isinstance(func.value.func, ast.Name)
        and func.value.func.id == "super"
    )


class _ModuleScan:
    """One module's scan: its parents, its refusal helpers and what it adds to the scan."""

    def __init__(self, scan: Scan, module: ModuleInfo, resolver: Resolver, fields: dict[str, list[str]]) -> None:
        self.others: dict[str, _ModuleScan] = {}
        self.scan = scan
        self.module = module
        self.resolver = resolver
        self.fields = fields
        self.parents = {child: parent for parent in ast.walk(module.tree) for child in ast.iter_child_nodes(parent)}
        self.classes = {n.name for n in module.tree.body if isinstance(n, ast.ClassDef)}
        self.helpers = self._refusal_helpers()

    def _class_of(self, node: ast.AST) -> str:
        """The name of the class ``node`` is written in, or an empty text."""
        current = self.parents.get(node)
        while current is not None:
            if isinstance(current, ast.ClassDef):
                return current.name
            current = self.parents.get(current)
        return ""

    def _message_arguments(self, call: ast.Call) -> list[ast.expr]:
        """The arguments of a refusal call that can carry its message: all of an error's, the field of a class."""
        if _error_name(call) is not None or (_is_super_init(call) and self._class_of(call).endswith("Error")):
            return [arg for arg in call.args if not _is_none(arg)]
        name = _call_name(call)
        if name in MESSAGE_FIELDS and name in self.fields:
            field_name = MESSAGE_FIELDS[name]
            index = self.fields[name].index(field_name)
            found = [k.value for k in call.keywords if k.arg == field_name]
            given = found or ([call.args[index]] if index < len(call.args) else [])
            return [arg for arg in given if not _is_none(arg)]
        return []

    def _refusal_helpers(self) -> dict[HelperKey, _Helper]:
        """The functions whose refusal messages are made from their parameters, by class and name."""
        helpers: dict[HelperKey, _Helper] = {}
        for function in (n for n in ast.walk(self.module.tree) if isinstance(n, ast.FunctionDef)):
            arguments = function.args
            names = [a.arg for a in (*arguments.posonlyargs, *arguments.args)]
            offset = 1 if names[:1] in (["self"], ["cls"]) else 0
            sites: list[list[ast.expr]] = []
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and (given := self._message_arguments(node)):
                    sites.append(given)
                elif isinstance(node, ast.Tuple) and len(node.elts) == 2 and _is_problem_pair(node, self.parents):
                    if _names_a_place(node.elts[0]):
                        sites.append([node.elts[1]])
            used = {n for site in sites for arg in site for n in _names_in(arg)}
            named = [(i, n) for i, n in enumerate(names[offset:]) if n in used]
            kept = [site for site in sites if any(_names_in(arg) & {n for _i, n in named} for arg in site)]
            if named and kept:
                key = (self._class_of(function), function.name)
                helpers.setdefault(key, _Helper(self.module, function, named, [])).sites.extend(kept)
        return helpers

    def _helper_call(self, call: ast.Call, function: ast.FunctionDef | None) -> _Helper | None:
        """The refusal helper that ``call`` calls, if it calls one: a function or a class of this module or an
        imported one, a method of its own class, or a function of an imported module."""
        func = call.func
        if isinstance(func, ast.Name):
            return self._named_helper(self, func.id) or self._imported_helper(func.id)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in ("self", "cls"):
                return self.helpers.get((self._class_of(call), func.attr))
            source, original = self.module.imports.get(func.value.id, ("", ""))
            other = self.others.get(f"{source}.{original}") or self.others.get(
                self.module.module_aliases.get(func.value.id, "")
            )
            return self._named_helper(other, func.attr) if other is not None else None
        return None

    @staticmethod
    def _named_helper(scan: _ModuleScan, name: str) -> _Helper | None:
        """The helper a module has for the function called ``name``, or for the class called that: its ``__init__``."""
        return scan.helpers.get(("", name)) or scan.helpers.get((name, "__init__"))

    def _imported_helper(self, name: str) -> _Helper | None:
        source, original = self.module.imports.get(name, ("", ""))
        other = self.others.get(source)
        return self._named_helper(other, original) if other is not None else None

    def _in_a_helper(self, node: ast.AST, function: ast.FunctionDef | None) -> bool:
        """Whether ``node`` is a refusal message written inside a helper, whose text is given where it is called."""
        if function is None:
            return False
        helper = self.helpers.get((self._class_of(function), function.name))
        return helper is not None and any(node in site for site in helper.sites)

    def _add(self, templates: list[Template], node: ast.AST, function: ast.FunctionDef | None, counted: bool) -> None:
        kept = [template for template in templates if has_fixed_text(template)]
        for template in kept:
            key = f"{self.module.relative}: {render(template)}"
            if fixed_letters(template) < MINIMUM_LETTERS:
                self.scan.fragments[key] = template
            else:
                self.scan.messages[key] = template
        if counted and len(kept) < len(templates):
            self._unread(node, function)

    def _unread(self, node: ast.AST, function: ast.FunctionDef | None) -> None:
        unread = Unread(self.module.relative, function.name if function is not None else "", ast.unparse(node)[:100])
        self.scan.unread[unread] = self.scan.unread.get(unread, 0) + 1

    def run(self) -> None:
        for node in ast.walk(self.module.tree):
            function = function_of(node, self.parents)
            if isinstance(node, ast.Call):
                self._call(node, function)
            elif isinstance(node, ast.Tuple) and len(node.elts) == 2 and (how := _is_problem_pair(node, self.parents)):
                self._pair(node, function, how)
            elif (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr):
                skipped = self.module.relative.startswith(LOOSE_TEXT_SKIPPED)
                if not skipped and not isinstance(self.parents.get(node), (ast.Expr, ast.JoinedStr)):
                    self._loose_text(node, function)
        for name, value in self.module.constants.items():
            if SENTENCE_TABLE.search(name):
                self._table(value)

    def _call(self, node: ast.Call, function: ast.FunctionDef | None) -> None:
        arguments = self._message_arguments(node)
        if arguments:
            # A helper's own message is read where the helper is called: here it may hold only placeholders.
            counted = not self._in_a_helper(arguments[0], function)
            found = [self.resolver.parts(arg, self.module, function) for arg in arguments]
            chosen = next((t for t in found if _has_words(t)), found[0])
            if _error_name(node) is not None and _rewraps_an_error(arguments[0], self.parents):
                return
            if len(found) > 1 and not _has_words(chosen):
                if counted:
                    self._unread(node, function)
                return
            self._add(chosen, node, function, counted)
        helper = self._helper_call(node, function)
        if helper is not None:
            self._helper_message(node, helper, function)
        self._listed_text(node, function)

    def _helper_message(self, call: ast.Call, helper: _Helper, function: ast.FunctionDef | None) -> None:
        """The messages a call of a refusal helper gives: the helper's own, read with the call's arguments."""
        bound: dict[str, list[Template]] = {}
        for index, name in helper.parameters:
            given = call.args[index] if index < len(call.args) else None
            if given is None:
                given = next((k.value for k in call.keywords if k.arg == name), None)
            if given is not None and not self._in_a_helper(given, function):
                bound[name] = self.resolver.parts(given, self.module, function)
        for site in helper.sites:
            found = [self.resolver.parts(arg, helper.module, helper.function, bound=bound) for arg in site]
            chosen = next((t for t in found if _has_words(t)), found[0])
            if _has_words(chosen):
                self._add(chosen, call, function, True)
            elif any(None in template for templates in bound.values() for template in templates):
                self._unread(call, function)

    def _listed_text(self, node: ast.Call, function: ast.FunctionDef | None) -> None:
        """A text added to a list of problems, ``problems.append("...")``."""
        func = node.func
        if not (isinstance(func, ast.Attribute) and func.attr in PROBLEM_METHODS and node.args):
            return
        if not PROBLEM_LIST.search(ast.unparse(func.value)):
            return
        arg = node.args[0]
        for text in arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]:
            if isinstance(text, ast.Tuple) or _rewraps_an_error(text, self.parents):
                continue  # a pair is read as one, and a caught error's text is counted where it was raised
            if isinstance(text, ast.Name) and text.id in PLACE_NAMES:
                continue
            if isinstance(text, ast.Call):
                continue  # a call's result is read where its function builds it
            if isinstance(text, (ast.Starred, ast.GeneratorExp, ast.ListComp)):
                continue  # a list made elsewhere, read where it is made
            self._add_if_words(text, function, report="problem" in ast.unparse(func.value))

    def _pair(self, node: ast.Tuple, function: ast.FunctionDef | None, how: str) -> None:
        what = node.elts[1]
        if _rewraps_an_error(what, self.parents):
            return
        found = self.resolver.parts(what, self.module, function)
        in_a_helper = self._in_a_helper(what, function)
        if _has_words(found):
            self._add(found, node, function, how.startswith("added") and not in_a_helper)
        elif (
            not in_a_helper
            and how in ("added problems", "returned")
            and not isinstance(what, ast.Constant)
            and _names_a_place(node.elts[0])
        ):
            self._unread(node, function)

    def _loose_text(self, node: ast.expr, function: ast.FunctionDef | None) -> None:
        """A text that is set, returned, put in a table or chosen among others: where it goes is not read, so it is
        taken as a message."""
        top: ast.expr = node
        parent = self.parents.get(top)
        while isinstance(parent, (ast.JoinedStr, ast.BinOp, ast.IfExp)):
            top, parent = parent, self.parents.get(parent)
        in_a_tuple = isinstance(parent, ast.Tuple) and (
            isinstance(self.parents.get(parent), (ast.Return, ast.Assign))
            or (len(parent.elts) == 2 and parent.elts[1] is top and not isinstance(parent.elts[0], ast.Constant))
        )
        kinds = (ast.Assign, ast.AnnAssign, ast.Return, ast.Yield, ast.ListComp, ast.GeneratorExp, ast.BoolOp)
        if isinstance(parent, kinds) or in_a_tuple or (isinstance(parent, ast.Dict) and top in parent.values):
            self._add_if_words(top, function, report=False)

    def _add_if_words(self, node: ast.expr, function: ast.FunctionDef | None, report: bool) -> None:
        """Take ``node`` as a message when it holds words; report it as unread when it is an expression with a value
        that is not read, if ``report`` says to."""
        found = self.resolver.parts(node, self.module, function)
        if _has_words(found):
            self._add(found, node, function, False)
        elif report and not isinstance(node, (ast.Constant, ast.JoinedStr)) and any(None in t for t in found):
            self._unread(node, function)

    def _table(self, value: ast.expr) -> None:
        """Each value of a module table of sentences: a dict, a call with keywords, a list or a tuple."""
        if isinstance(value, ast.Dict):
            entries = [v for v in value.values]
        elif isinstance(value, ast.Call):
            entries = [k.value for k in value.keywords]
        elif isinstance(value, (ast.Tuple, ast.List)):
            entries = list(value.elts)
        else:
            return
        for entry in entries:
            self._add(self.resolver.parts(entry, self.module, None), entry, None, False)


def scan_modules(modules: dict[str, ModuleInfo]) -> Scan:
    """Every refusal message template of ``modules``, keyed by its module and its text."""
    resolver = Resolver(modules)
    fields = _positional_fields(modules)
    scan = Scan()
    scans = {dotted: _ModuleScan(scan, module, resolver, fields) for dotted, module in modules.items()}
    for each in scans.values():
        each.others = scans
        each.run()
    return scan


@cache
def scan_package() -> Scan:
    """Every refusal message template of the package."""
    return scan_modules(package_modules())


def _normal(text: str) -> str:
    """``text`` with each place a ``format`` or ``%`` value goes shown as an ellipsis, as a template is."""
    return re.sub(r"\{[^{}]*\}|%[sdr]", "…", text)


@dataclass(frozen=True)
class LongString:
    """A text of three or more words that is not a refusal message found by the scan, and what it is used as."""

    key: str
    kind: str


def _kind(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str:
    """What the text is used as: the call or keyword it is an argument of, or the statement it is in."""
    parent = parents.get(node)
    while isinstance(parent, (ast.JoinedStr, ast.BinOp, ast.IfExp, ast.Tuple, ast.List, ast.Set, ast.Starred)):
        parent = parents.get(parent)
    if isinstance(parent, ast.keyword):
        return f"keyword {parent.arg}"
    if isinstance(parent, ast.Call):
        return f"argument of {_call_name(parent) or 'a call'}"
    return type(parent).__name__ if parent is not None else "module"


def _top_strings(module: ModuleInfo, parents: dict[ast.AST, ast.AST]) -> list[ast.expr]:
    """The text expressions of ``module`` outside docstrings, each as a whole: a text joined from several, an
    f-string or a choice between texts is one."""
    tops: dict[int, ast.expr] = {}
    for node in ast.walk(module.tree):
        if not (isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str))):
            continue
        if isinstance(parents.get(node), (ast.Expr, ast.JoinedStr)):
            continue
        top: ast.expr = node
        parent = parents.get(top)
        while isinstance(parent, (ast.JoinedStr, ast.BinOp, ast.IfExp)):
            top, parent = parent, parents.get(parent)
        tops[id(top)] = top
    return list(tops.values())


def long_strings(
    modules: dict[str, ModuleInfo], scan: Scan, minimum_words: int = LONG_MESSAGE_WORDS
) -> list[LongString]:
    """Every text of ``minimum_words`` or more, outside docstrings and the compiler, that the scan did not take as a
    refusal message, in a stable order, and every fragment of a message built elsewhere.

    A text is taken as a message when its whole text, with each value shown as an ellipsis, is a message of its own
    module. A constant set at the top of a module is also taken when any module gives it as a message."""
    resolver = Resolver(modules)
    own: dict[str, set[str]] = {}
    for key, template in {**scan.messages, **scan.fragments}.items():
        own.setdefault(key.partition(": ")[0], set()).add(_normal(render(template)))
    everywhere = set().union(*own.values()) if own else set()
    found: dict[str, LongString] = {key: LongString(key, "a fragment") for key in scan.fragments}
    for module in modules.values():
        if module.relative.startswith(BACKSTOP_SKIPPED) and module.relative not in BACKSTOP_READ:
            continue
        parents = {child: parent for parent in ast.walk(module.tree) for child in ast.iter_child_nodes(parent)}
        for top in _top_strings(module, parents):
            function = function_of(top, parents)
            at_the_top = function is None and isinstance(parents.get(top), (ast.Assign, ast.AnnAssign))
            known = everywhere if at_the_top else own.get(module.relative, set())
            for template in resolver.parts(top, module, function):
                text = _normal(render(template))
                if len(text.split()) < minimum_words or not has_fixed_text(template) or text in known:
                    continue
                key = f"{module.relative}: {text}"
                found[key] = LongString(key, _kind(top, parents))
    return [found[key] for key in sorted(found)]
