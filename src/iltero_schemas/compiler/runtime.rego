# Runtime shared by every compiled assertion. It is copied verbatim into each
# generated module after the assertion's own rules, so a module is complete
# on its own. Evaluation is three-valued: every expression yields a result
# {"status": "true" | "false" | "unknown", "predicates": [...]} and, when the
# status is "unknown", an "unknown" entry {"path", "reason"} naming the most
# pressing operand that could not be resolved (see _reason_rank), not the first.

# A value no evaluation input can contain, used to tell "absent" from "null".
_missing := {"__iltero_missing": true}

# A marker's reason is copied into evidence only when it is a short
# lower-case token; anything else is reported as "unspecified".
_reason_token_max := 64

_reason_chars := {c | some c in split("abcdefghijklmnopqrstuvwxyz0123456789_", "")}

_reason_token(value) if {
	is_string(value)
	count(value) > 0
	count(value) <= _reason_token_max
	substring(value, 0, 1) != "_"
	not startswith(value, "0")
	every c in split(value, "") {
		c in _reason_chars
	}
}

# The two non-value nodes an input may carry, and the reason each yields.
_sentinel_reason(node) := "redacted" if {
	is_object(node)
	node.__redacted == true
} else := node.reason if {
	is_object(node)
	node.__unknown == true
	_reason_token(node.reason)
} else := "unspecified" if {
	is_object(node)
	node.__unknown == true
}

_unknown_value(name, reason) := {"known": false, "path": name, "reason": reason}

# Resolve the names in `segments` under `root`: known with its value, or
# unknown with the reason of the first sentinel met, or path_missing.
_resolve(root, name, segments) := _unknown_value(name, reason) if {
	reason := _sentinel_reason(root)
} else := {"known": true, "path": name, "value": root} if {
	count(segments) == 0
} else := _unknown_value(name, "path_missing") if {
	not is_object(root)
} else := _unknown_value(name, reason) if {
	hits := [i |
		some i in numbers.range(0, count(segments) - 1)
		_sentinel_reason(object.get(root, array.slice(segments, 0, i + 1), _missing))
	]
	count(hits) > 0
	reason := _sentinel_reason(object.get(root, array.slice(segments, 0, hits[0] + 1), _missing))
} else := _unknown_value(name, "path_missing") if {
	object.get(root, segments, _missing) == _missing
} else := {"known": true, "path": name, "value": object.get(root, segments, _missing)}

# A dotted path from the input root.
lookup(name) := _resolve(input, name, split(name, "."))

# A dotted path from the current collection element, written `item.<...>`.
lookup_item(item, name) := _resolve(item, name, array.slice(split(name, "."), 1, count(split(name, "."))))

# A constant operand, already known.
literal(value) := {"known": true, "value": value}

# The result of an absent `when` guard, and of a `where` clause that is absent.
_true := {"status": "true", "predicates": []}

_comparable(left, right) if {
	is_number(left)
	is_number(right)
}

_comparable(left, right) if {
	is_string(left)
	is_string(right)
}

_member(left, right) if {
	is_array(right)
	left in right
}

# Every operator is total over known values. A subject value of the wrong
# type does not satisfy `equal`, an ordering, `in` or `contains`, so those
# are false; `not_equal` and `not_in` are their exact negations. A reference
# or collection of the wrong shape is a producer defect and is reported as
# unknown before any operator runs (see `predicate` and `exists_of`).
compare("equal", left, right) := left == right

compare("not_equal", left, right) := left != right

compare("greater_than", left, right) if {
	_comparable(left, right)
	left > right
} else := false

compare("greater_than_or_equal", left, right) if {
	_comparable(left, right)
	left >= right
} else := false

compare("less_than", left, right) if {
	_comparable(left, right)
	left < right
} else := false

compare("less_than_or_equal", left, right) if {
	_comparable(left, right)
	left <= right
} else := false

compare("in", left, right) if {
	_member(left, right)
} else := false

compare("not_in", left, right) if {
	not _member(left, right)
} else := false

compare("contains", left, right) if {
	is_array(left)
	right in left
} else := false

# `includes_address_range_at_least_as_wide_as` reads a value that is one address range, or a list of them, and its two
# limits, of IPv4 and of IPv6: each is the narrowest range that counts as wide. Only the number after the slash counts, and a
# smaller number is a wider range. A range is wide enough when it holds its own address written with the width of the
# limit of its family. IPv4 written inside IPv6 (the block ::ffff:0:0/96) counts as the IPv4 range it names.
_prefix_length(limit) := to_number(split(limit, "/")[1])

_limits(operand) := {"ipv4": _prefix_length(operand[0]), "ipv6": _prefix_length(operand[1])}

_is_range(value) if {
	is_string(value)
	net.cidr_is_valid(value)
}

_names_ipv4(value) if net.cidr_contains("0.0.0.0/0", value)

_limit_for(value, limits) := limits.ipv4 if {
	_names_ipv4(value)
	not contains(value, ":")
} else := limits.ipv4 + 96 if {
	_names_ipv4(value)
} else := limits.ipv6

_wide_enough(value, limits) if {
	_is_range(value)
	net.cidr_contains(value, sprintf("%s/%d", [split(value, "/")[0], _limit_for(value, limits)]))
}

# The values a range check reads: the elements of a list, the one value otherwise, none for null.
_range_values(value) := value if {
	is_array(value)
} else := [] if {
	is_null(value)
} else := [value]

compare("includes_address_range_at_least_as_wide_as", left, right) if {
	some value in _range_values(left)
	_wide_enough(value, _limits(right))
} else := false

_status(true) := "true"

_status(false) := "false"

# What an observation records of a value: short scalars and short lists of
# them as they are, everything else by shape, never by content.
_short(value) if {
	is_string(value)
	count(value) <= 128
}

_short(value) if {
	is_number(value)
}

_short(value) if {
	is_boolean(value)
}

_short(value) if {
	is_null(value)
}

_summary(value) := value if {
	_short(value)
} else := value if {
	is_array(value)
	count(value) <= 4
	every element in value {
		_short(element)
	}
} else := {"type": "string", "length": count(value)} if {
	is_string(value)
} else := {"type": "array", "count": count(value)} if {
	is_array(value)
} else := {"type": "object"} if {
	is_object(value)
} else := {"type": "set"}

# A reference operand for `in` / `not_in` must resolve to a list.
_list_operators := {"in", "not_in"}

_shape_unknowns(op, right) := [{"path": right.path, "reason": "not_a_list"}] if {
	op in _list_operators
	right.known
	right.path
	not is_array(right.value)
} else := []

# Which unknown to name when several are met: a value that is not an address range first, then a value that was hidden,
# then any other (a reference that is not a list included), and a value known only after the deployment last. A check
# is postponed until after the deployment only for that last reason, so it never hides a value already known to be
# unreadable. Among equals the first is named.
_reason_rank(reason) := 0 if {
	reason == "not_an_address_range"
} else := 1 if {
	reason == "redacted"
} else := 3 if {
	reason == "known_after_deploy"
} else := 2

_most_pressing(unknowns) := {"path": best.path, "reason": best.reason} if {
	ranks := [_reason_rank(u.reason) | some u in unknowns]
	lowest := min(ranks)
	best := [u | some i, u in unknowns; ranks[i] == lowest][0]
}

# What the observation records of the operand: a reference by path and its
# resolved value, a literal by value.
_expected(right) := {"expected": {"ref": right.path}, "resolved": resolved} if {
	right.path
	resolved := _summary(right.value)
} else := {"expected": {"ref": right.path}, "resolved": null} if {
	right.path
} else := {"expected": _summary(right.value)}

_observation(op, left, right, actual, status) := object.union(
	{"path": left.path, "op": op, "actual": actual, "status": status},
	_expected(right),
)

_is_composite(value) if is_array(value)

_is_composite(value) if is_object(value)

# The markers inside an operand, each named by the operand's path: at any depth, or only as elements of its list. None
# for an operand that is not known, which is named on its own.
_markers_at_any_depth(operand) := [{"path": operand.path, "reason": reason} |
	operand.known
	walk(operand.value, [_, node])
	reason := _sentinel_reason(node)
]

_marker_elements(operand) := [{"path": operand.path, "reason": reason} |
	operand.known
	some element in operand.value
	reason := _sentinel_reason(element)
]

# The operators that look for a value in a list: which operand is the value and which the list.
_lookup_in_list("contains", left, right) := {"value": right, "list": left}

_lookup_in_list(op, left, right) := {"value": left, "list": right} if op in _list_operators

# The value is in the list and holds nothing hidden, so no hidden element can change the answer.
_found(pair) if {
	pair.value.known
	pair.list.known
	count(_markers_at_any_depth(pair.value)) == 0
	pair.value.value in pair.list.value
}

_not_a_list(operand) if {
	operand.known
	not is_array(operand.value)
}

# A hidden element can be any value. A marker deeper inside an element matters only to a value that is itself a list or
# an object, or that is not known.
_hidden_in_list(pair) := _marker_elements(pair.list) if {
	pair.value.known
	not _is_composite(pair.value.value)
} else := _markers_at_any_depth(pair.list)

# What a marker inside a value leaves undecided: the operator would decide as if the hidden value were not there, or were
# equal to another hidden value. Empty when nothing hidden keeps the operator from being decided. One case is left
# unknown though it could be decided: a list or an object that holds something hidden, looked for in a list that holds
# no list or object.
_hidden_unknowns(op, left, right) := unknowns if {
	pair := _lookup_in_list(op, left, right)
	not _not_a_list(pair.list)
	not _found(pair)
	unknowns := array.concat(_markers_at_any_depth(pair.value), _hidden_in_list(pair))
} else := unknowns if {
	op in {"equal", "not_equal"}
	not _differ_whatever_is_hidden(left, right)
	unknowns := array.concat(_markers_at_any_depth(left), _markers_at_any_depth(right))
} else := unknowns if {
	op == "includes_address_range_at_least_as_wide_as"
	left.known
	not compare(op, left.value, right.value)
	unknowns := [{"path": left.path, "reason": reason} |
		some value in _range_values(left.value)
		reason := _range_problem(value)
	]
} else := []

# A list or an object never equals a value that is neither.
_differ_whatever_is_hidden(left, right) if {
	left.known
	right.known
	not _both_composite(left.value, right.value)
}

_both_composite(left, right) if {
	_is_composite(left)
	_is_composite(right)
}

# Why one value of a range check cannot be judged: a marker's reason, or that it is not a range.
_range_problem(value) := _sentinel_reason(value)

_range_problem(value) := "not_an_address_range" if {
	not _sentinel_reason(value)
	not _is_range(value)
}

# Everything that keeps an operator from being decided, of both operands together: a check is postponed until after the
# deployment for one of them only when nothing about the other is already known to be unreadable.
_unknowns(op, left, right) := array.concat(
	[{"path": operand.path, "reason": operand.reason} | some operand in [left, right]; not operand.known],
	array.concat(_shape_unknowns(op, right), _hidden_unknowns(op, left, right)),
)

# What an undecided predicate records of the value read: nothing when either operand could not be resolved.
_undecided_actual(left, right) := _summary(left.value) if {
	left.known
	right.known
} else := null

predicate(op, left, right) := {"status": "unknown", "unknown": unknown, "predicates": [obs]} if {
	unknown := _most_pressing(_unknowns(op, left, right))
	obs := _observation(op, left, right, _undecided_actual(left, right), "unknown")
} else := {"status": status, "predicates": [obs], "decided": [obs]} if {
	status := _status(compare(op, left.value, right.value))
	obs := _observation(op, left, right, _summary(left.value), status)
}

_predicates(results) := [p | some r in results; some p in r.predicates]

_most_pressing_result(results) := _most_pressing(unknowns) if {
	unknowns := [r.unknown | some r in results; r.status == "unknown"]
	count(unknowns) > 0
}

# The predicates that decided a result: a false `all` is decided by its first false
# part, a true `any` by its first true part, and any other decided result by all
# its parts. A reason names the first of them.
_decided(result) := object.get(result, "decided", [])

_all_decided(results) := [p | some r in results; some p in _decided(r)]

_first_decided(results, status) := _decided(firsts[0]) if {
	firsts := [r | some r in results; r.status == status]
}

all_of(results) := {"status": "false", "predicates": _predicates(results), "decided": _first_decided(results, "false")} if {
	some r in results
	r.status == "false"
} else := {"status": "unknown", "unknown": unknown, "predicates": _predicates(results)} if {
	unknown := _most_pressing_result(results)
} else := {"status": "true", "predicates": _predicates(results), "decided": _all_decided(results)}

any_of(results) := {"status": "true", "predicates": _predicates(results), "decided": _first_decided(results, "true")} if {
	some r in results
	r.status == "true"
} else := {"status": "unknown", "unknown": unknown, "predicates": _predicates(results)} if {
	unknown := _most_pressing_result(results)
} else := {"status": "false", "predicates": _predicates(results), "decided": _all_decided(results)}

# A negation flips its result. The predicates that decided it are marked as negated
# (twice negated is not negated), so a reason can say one held where it must not.
_flip(value) := false if {
	value
} else := true

_negated(predicates) := [object.union(p, {"negated": _flip(object.get(p, "negated", false))}) | some p in predicates]

not_of(result) := {"status": "false", "predicates": result.predicates, "decided": _negated(_decided(result))} if {
	result.status == "true"
} else := {"status": "true", "predicates": result.predicates, "decided": _negated(_decided(result))} if {
	result.status == "false"
} else := result

# The elements of a collection lookup, or none when it is unknown or not a list.
# (A set never occurs in JSON input; the branch above keeps `_summary` total.)
elements(collection) := collection.value if {
	collection.known
	is_array(collection.value)
} else := []

_exists_obs(collection, status, matched) := {
	"path": collection.path,
	"op": "exists",
	"expected": null,
	"actual": actual,
	"status": status,
	"matched": matched,
} if {
	collection.known
	actual := _summary(collection.value)
} else := {"path": collection.path, "op": "exists", "expected": null, "actual": null, "status": status, "matched": matched}

exists_of(collection, results) := {"status": "unknown", "unknown": unknown, "predicates": [obs]} if {
	not collection.known
	unknown := {"path": collection.path, "reason": collection.reason}
	obs := _exists_obs(collection, "unknown", null)
} else := {"status": "unknown", "unknown": unknown, "predicates": [obs]} if {
	not is_array(collection.value)
	unknown := {"path": collection.path, "reason": "not_a_list"}
	obs := _exists_obs(collection, "unknown", null)
} else := {"status": "true", "predicates": [obs], "decided": [obs]} if {
	matched := count([r | some r in results; r.status == "true"])
	matched > 0
	obs := _exists_obs(collection, "true", matched)
} else := {"status": "unknown", "unknown": unknown, "predicates": [obs]} if {
	unknown := _most_pressing_result(results)
	obs := _exists_obs(collection, "unknown", 0)
} else := {"status": "false", "predicates": [obs], "decided": [obs]} if {
	obs := _exists_obs(collection, "false", 0)
}

# One result for the subject the input describes.
_status_of_check := "pass" if {
	_check.status == "true"
} else := "fail" if {
	_check.status == "false"
} else := "unknown"

status := "not_applicable" if {
	_guard.status == "false"
} else := "unknown" if {
	_guard.status == "unknown"
} else := _status_of_check

_unknown := object.get(_guard, "unknown", null) if {
	_guard.status == "unknown"
} else := object.get(_check, "unknown", null) if {
	_guard.status == "true"
	_check.status == "unknown"
} else := null

# Every predicate observation, tagged with the clause it belongs to and its
# position, so a reason can name one unambiguously.
_clause(result, clause) := [object.union(p, {"clause": clause}) | some p in result.predicates]

_observed := [object.union(p, {"index": i}) |
	some i, p in array.concat(_clause(_guard, "when"), _clause(_check, "assert"))
]

reason := "when: false" if {
	status == "not_applicable"
} else := sprintf("%s: %s", [_unknown.path, _unknown.reason]) if {
	status == "unknown"
} else := "assert: true" if {
	status == "pass"
} else := sprintf("assert: false; %s %s is true, but must be false", [last.path, last.op]) if {
	# Under a negation every part that held decided it; the last one usually states
	# the condition, the ones before it narrow down what it is about.
	decided := _decided(_check)
	object.get(decided[0], "negated", false)
	last := decided[count(decided) - 1]
} else := sprintf("assert: false; %s %s is false", [first.path, first.op]) if {
	first := _decided(_check)[0]
} else := "assert: false"

_when_status := _guard.status if {
	_has_when
} else := null

observations := {
	"when": _when_status,
	"predicates": _observed,
	"unknown": _unknown,
}

# The subject is echoed as its kind and key only, bounded like every observed value.
_subject := {"kind": _summary(object.get(subject, "kind", null)), "key": _summary(object.get(subject, "key", null))} if {
	is_object(input)
	subject := input.subject
	is_object(subject)
} else := null

evaluate := [{
	"subject": _subject,
	"status": status,
	"reason": reason,
	"observations": observations,
}]
