"""The scan of refusal messages finds each shape it claims to, reports what it cannot read, and holds a message in
full only when a text has all of its fixed parts, in order."""

from __future__ import annotations

import ast

from tests.refusal_folders import folder_of
from tests.refusal_messages import Scan, _rewraps_an_error, long_strings, scan_modules
from tests.refusal_resolver import fixed_words, holds, module_from_source
from tests.refusal_vector_texts import held_in_full


def _scan(source: str) -> Scan:
    return scan_modules({"example": module_from_source(source, "example.py", "example")})


def _keys(source: str) -> list[str]:
    return sorted(_scan(source).messages)


def test_a_constant_message_of_a_raised_error_is_found() -> None:
    assert _keys('def f() -> None:\n    raise ValueError("the value is not a count")\n') == [
        "example.py: the value is not a count"
    ]


def test_a_message_with_a_value_filled_in_keeps_its_fixed_parts_around_a_placeholder() -> None:
    assert _keys('def f(n: int) -> None:\n    raise ValueError(f"{n} is more than the {n} allowed items")\n') == [
        "example.py: … is more than the … allowed items"
    ]


def test_an_error_a_programmer_causes_is_not_a_refusal_message() -> None:
    assert _keys('def f() -> None:\n    raise TypeError("called with a record of the wrong kind")\n') == []


def test_a_message_held_in_a_module_constant_is_found_where_the_constant_is_raised() -> None:
    source = 'NOT_GIVEN = "the attestation is not given"\n\ndef f() -> None:\n    raise ValueError(NOT_GIVEN)\n'
    assert _keys(source) == ["example.py: the attestation is not given"]


def test_the_second_part_of_a_pair_added_to_a_list_of_problems_is_found() -> None:
    source = (
        "def f() -> list[tuple[str, str]]:\n    problems = []\n"
        '    problems.append(("a.b", "is not what the file says"))\n    return problems\n'
    )
    assert _keys(source) == ["example.py: is not what the file says"]


def test_a_text_added_to_a_list_of_problems_is_found() -> None:
    source = (
        "def f() -> list[str]:\n    problems: list[str] = []\n"
        '    problems.append("names a file that is not given")\n    return problems\n'
    )
    assert _keys(source) == ["example.py: names a file that is not given"]


def test_the_message_of_a_class_that_carries_one_is_found() -> None:
    source = (
        "class RunListProblem:\n    reason: str\n    problem: str\n\n"
        "def f() -> RunListProblem:\n"
        '    return RunListProblem("run_abandoned", "the run was abandoned before its end")\n'
    )
    assert _keys(source) == ["example.py: the run was abandoned before its end"]


def test_a_message_given_to_a_function_that_passes_it_on_is_read_where_it_is_given() -> None:
    source = (
        'def refuse(what: str) -> None:\n    raise ValueError(f"{what} is not an object")\n\n'
        'def g() -> None:\n    refuse("the report\'s database")\n'
    )
    assert "example.py: the report's database is not an object" in _keys(source)


def test_a_text_a_function_that_answers_a_problem_returns_is_found() -> None:
    source = (
        "def f(x: int) -> str | None:\n    if x:\n"
        '        return "names another stage than the evaluation"\n    return None\n'
    )
    assert _keys(source) == ["example.py: names another stage than the evaluation"]


def test_the_values_of_a_table_of_sentences_are_found() -> None:
    assert _keys('_SENTENCES = {"a": "the first sentence is here", "b": "the second sentence is here"}\n') == [
        "example.py: the first sentence is here",
        "example.py: the second sentence is here",
    ]


def test_a_message_that_cannot_be_read_is_reported_as_unread() -> None:
    source = "def f(problems: list[str]) -> None:\n    for problem in problems:\n        raise ValueError(problem)\n"
    scan = _scan(source)
    assert scan.messages == {}
    assert [(u.file, u.source) for u in scan.unread] == [("example.py", "ValueError(problem)")]


def test_a_message_holds_when_a_text_has_every_fixed_part_in_order() -> None:
    assert holds(("the ", None, " is not a count"), "error: the width is not a count, so")


def test_a_message_does_not_hold_when_a_fixed_part_is_missing() -> None:
    assert not holds(("the ", None, " is not a count"), "the width is not a number")


def test_a_message_does_not_hold_when_its_fixed_parts_are_out_of_order() -> None:
    assert not holds(("the ", None, " is not a count"), "is not a count the width")


def test_a_placeholder_stands_for_at_least_one_character() -> None:
    assert not holds(("the ", None, " is not a count"), "the  is not a count")


def test_a_placeholder_does_not_reach_across_a_line_break_or_a_semicolon() -> None:
    assert not holds(("the ", None, " is not a count"), "the width\nis not a count")
    assert not holds(("the ", None, " is not a count"), "the width; is not a count")


def test_a_message_that_starts_with_a_placeholder_needs_a_character_before_its_text() -> None:
    assert not holds((None, " is missing"), " is missing")


def test_a_message_of_fewer_than_six_fixed_words_is_not_held_by_a_case_outside_its_folder() -> None:
    template = ("the width is a count",)
    assert fixed_words(template) == 5
    assert not held_in_full("example.py: the width is a count", template, "new: nowhere")


def test_a_message_of_six_fixed_words_is_not_held_by_a_folder_that_does_not_exist_when_no_case_has_it() -> None:
    template = ("a sentence no vector case anywhere ever holds",)
    assert fixed_words(template) >= 6
    assert not held_in_full("example.py: a sentence no vector case anywhere ever holds", template)


def test_the_vector_folder_of_a_module_is_the_longest_matching_rule_or_none() -> None:
    assert folder_of("scanners/common/pin.py") is None
    assert folder_of("opa/output.py") == "opa_output"
    assert folder_of("bundle/build.py") == "new: bundles_invalid"


def test_a_helper_called_from_another_module_gives_its_message_with_the_text_it_was_called_with() -> None:
    helper = module_from_source(
        'def refuse(what: str) -> None:\n    raise ValueError(f"{what} is not a count")\n', "helper.py", "helper"
    )
    caller = module_from_source(
        'from helper import refuse\n\ndef f() -> None:\n    refuse("the width of the image")\n',
        "caller.py",
        "caller",
    )
    keys = sorted(scan_modules({"helper": helper, "caller": caller}).messages)
    assert "caller.py: the width of the image is not a count" in keys


def test_a_template_made_with_a_percent_sign_or_the_format_method_keeps_its_fixed_parts() -> None:
    source = (
        "def f(n: int) -> None:\n"
        '    raise ValueError("%s is more than the allowed items" % n)\n'
        "def g(n: int) -> None:\n"
        '    raise ValueError("{} is more than the allowed names".format(n))\n'
    )
    assert _keys(source) == [
        "example.py: … is more than the allowed items",
        "example.py: … is more than the allowed names",
    ]


def test_a_table_of_sentences_read_through_a_subscript_gives_each_of_its_sentences() -> None:
    source = (
        'SENTENCES = {"a": "the first file is not given", "b": "the second file is not given"}\n'
        "def f(kind: str) -> None:\n    raise ValueError(SENTENCES[kind])\n"
    )
    assert _keys(source) == ["example.py: the first file is not given", "example.py: the second file is not given"]


def test_a_table_imported_from_another_module_is_read_in_the_module_that_owns_it() -> None:
    owner = module_from_source(
        'PREFIX = "the file"\nSENTENCES = {"a": PREFIX + " is not given"}\n', "owner.py", "owner"
    )
    user = module_from_source(
        "from owner import SENTENCES\n\ndef f(kind: str) -> None:\n    raise ValueError(SENTENCES[kind])\n",
        "user.py",
        "user",
    )
    assert "user.py: the file is not given" in scan_modules({"owner": owner, "user": user}).messages


def test_a_reason_code_given_with_the_text_of_a_caught_error_is_reported_as_unread() -> None:
    source = (
        "def f(data: bytes) -> None:\n    try:\n        g(data)\n    except ValueError as error:\n"
        '        raise ValueError("not_readable", str(error)) from error\n'
    )
    scan = _scan(source)
    assert scan.messages == {}
    assert [(u.function, n) for u, n in scan.unread.items()] == [("f", 1)]


def test_the_text_of_the_error_just_caught_is_recognised_as_a_re_wrap() -> None:
    tree = ast.parse("try:\n    pass\nexcept ValueError as error:\n    raise ValueError(str(error))\n")
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    calls = [
        n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "str"
    ]
    assert _rewraps_an_error(calls[0], parents)
    other = ast.parse("def f(value):\n    return str(value)\n")
    other_parents = {child: parent for parent in ast.walk(other) for child in ast.iter_child_nodes(parent)}
    plain = [n for n in ast.walk(other) if isinstance(n, ast.Call)][0]
    assert not _rewraps_an_error(plain, other_parents)


def test_a_list_is_taken_as_a_list_of_problems_by_its_name() -> None:
    named = (
        'def f() -> None:\n    differences: list[str] = []\n    differences.append("names a file that is not given")\n'
    )
    other = 'def f() -> None:\n    names: list[str] = []\n    names.append("names a file that is not given")\n'
    assert _keys(named) == ["example.py: names a file that is not given"]
    assert _keys(other) == []


def test_a_text_of_three_words_that_is_not_a_scanned_message_is_listed_by_the_backstop() -> None:
    modules = {
        "example": module_from_source('def f() -> None:\n    show("a part of a document")\n', "example.py", "example")
    }
    assert [text.key for text in long_strings(modules, scan_modules(modules))] == ["example.py: a part of a document"]


def test_a_text_is_compared_with_the_messages_of_its_own_module_and_as_a_whole() -> None:
    own = module_from_source(
        'def f() -> None:\n    raise ValueError("the width is not a count")\n\ndef g() -> str:\n'
        '    return "the width is not a count"\n',
        "own.py",
        "own",
    )
    elsewhere = module_from_source(
        'def f() -> str:\n    x = "the width is not a count"\n    return x\n', "other.py", "other"
    )
    modules = {"own": own, "other": elsewhere}
    assert long_strings({"own": own}, scan_modules({"own": own})) == []
    assert [text.key for text in long_strings(modules, scan_modules({"own": own}))] == [
        "other.py: the width is not a count"
    ]


def test_a_part_of_a_message_is_not_a_message_when_the_whole_text_is_not() -> None:
    modules = {
        "example": module_from_source(
            'def f(n: int) -> None:\n    raise ValueError("the " + "width" + " is a count")\n', "example.py", "example"
        )
    }
    assert long_strings(modules, scan_modules(modules)) == []


def test_a_template_with_too_few_letters_is_a_fragment_not_a_message() -> None:
    scan = _scan('def f() -> str:\n    return "at "\n')
    assert scan.messages == {}
