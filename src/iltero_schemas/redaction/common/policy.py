"""What is hidden, and why: the redaction policy.

Five rules, in order of precedence. A tool's own marks (a sensitive or not-yet-known value) are always honoured and
nothing configured can override them. Then a string that holds a value a tool marked sensitive is hidden wherever it
appears. Then a configured exempt path keeps the value there, with a stated reason, though each value inside it is still
judged by the rules after it; then a configured path is hidden; then a value is hidden when its key looks like a
credential or when the value itself looks like one. A value's key can be the name written beside it
(``{"name": "DB_PASSWORD", "value": ...}``) or the name before an ``=`` inside it (``DB_PASSWORD=...``). The policy is
recorded with every run, so what was hidden is itself evidence.

A plan repeats how it was written in places a configured path cannot follow, since a value sits there under a variable's
own name. So the values there are hidden whatever the policy says, and nothing configured can keep them: the settings of
each provider and provisioner, the fixed values in the arguments of a resource the plan does not plan, each fixed
value in the plan's configuration, each variable's default, each root variable's value, the text of a failed check and
any generated configuration (``HIDDEN_PLAN_PLACES``). A fixed value, a default or a root variable's value is hidden
whether or not it is a secret, and its reason (``configuration_value``) does not say which; that reason comes before
the rule that hides a value shaped like a credential. What a resource gets stays in its planned values and its
changes, where the policy's paths apply.

A name an author chose in a plan's configuration, or the name of a root variable it declares, among the values the
plan was run with, is never tested as a credential's key, whatever it is called
(``NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS``): a module named ``secrets`` keeps its resources and their references, and an
argument named ``secret_id`` keeps its references. Everything below a name is judged by every rule, and a name shaped
like a credential's value is still refused.

In the name of a Git branch or tag that an evaluation input holds, text such as ``token=refresh`` is not read as a
credential, because Git allows ``=`` in such a name (``GIT_NAMES_NOT_TESTED_FOR_AN_ASSIGNMENT``). So a secret written
that way in a branch or tag name stays readable in the input; the record's own ``subject.source`` names the branch or
tag as well, and is never redacted. Every other rule still judges the name.

A few settings have a name that reads like a credential's and a value that is one of a few public words, such as
``http_tokens`` (``optional`` or ``required``). Such a value is shown at its own path on the resource types the policy
lists, and only when it is exactly one of those words (``shown_settings``).

Still readable in a plan: an output the project did not mark sensitive (in the prior state too), the id an import names,
the keys of a map, the index keys an author writes in a reference, the descriptions of variables and outputs, the
sources of modules, the names and instance keys of resources, and a value another attribute holds under another path.
Lost to a reader of the record, and not brought back by an exempt path: the values a run gave its inputs, fixed counts,
the inputs of a module, and the configured value of an attribute listed under ``ignore_changes``.

Configured paths name an attribute of a resource, such as ``tags.owner`` or ``ingress[*].cidr_blocks``, and apply to
every resource, before and after, wherever a resource's values appear, and under each value the tool declared
sensitive whole, such as a sensitive output's or root variable's value. A path under ``tags`` or ``tags_all`` hides the
value in both, since the two hold the same tags; an exempt path keeps only the one it names. A policy lists its paths
in code-point order, each once, so its digest does not depend on the order a configuration wrote them in; where two
exempt paths match one value, the first in that order gives the reason.

A build tool may also let one list through when it checks a file it keeps as the pipeline gave it: the ids of the
build's secrets, in its own metadata file, or at ``predicate.invocation.parameters.secrets`` in the decoded statement of
the build's attestation when that statement says it is SLSA (Supply-chain Levels for Software Artifacts) provenance 0.2
(``predicateType`` ``https://slsa.dev/provenance/v0.2``) written by BuildKit (``predicate.buildType``
``https://mobyproject.org/buildkit@v1``). Every reader refuses a file whose list holds anything but the ids
(``models.image.build_secrets``); each id is still checked like any other value. The tool adds this allowance
(``also_exempting``) only when the project's policy neither exempts that path nor hides it or anything inside it. The
allowance hides nothing, so it is never part of the policy a record names, and no reader redacts the kept file again or
looks in it for values to hide.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypeAlias

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.redaction import (
    MAX_POLICY_PATH_LENGTH,
    MAX_POLICY_PATHS,
    ExemptPathRule,
    RedactionPolicyDocument,
)
from iltero_schemas.redaction.common.credentials import (
    ASSIGNMENT,
    CREDENTIAL_WORDS,
    IDENTIFIER_WORDS,
    KEY_FORMAT_WORDS,
    KEY_QUALIFIERS,
    KEY_WORD,
    NAMED_VALUE_PAIRS,
    VALUE_SHAPES,
)
from iltero_schemas.redaction.common.paths import COPIED_ATTRIBUTES, PathPattern, TreePath, parse_path, path_of_copy
from iltero_schemas.redaction.common.shown_settings import SHOWN_SETTINGS
from iltero_schemas.redaction.common.words import TRAILING_DIGITS_PATTERN, WORD_SPLIT

__all__ = [
    "BUILT_IN_REDACTION_POLICY",
    "ExemptPaths",
    "GIT_NAMES_NOT_TESTED_FOR_AN_ASSIGNMENT",
    "HIDDEN_PLAN_PLACES",
    "NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS",
    "POLICY_ID",
    "POLICY_VERSION",
    "REUSE_MIN_CHARS",
    "RedactionPolicy",
    "policy_from_document",
]

POLICY_ID = "iltero.redaction"
# The version of the policy's rules and of ``redact()``, which applies them, so the policy's digest names both. It stays
# "1" until the first release; after it, any change to what ``redact()`` hides or reports moves it.
POLICY_VERSION = "1"
# A marked string shorter than this is too common a word (a port, "true") to hide by equality.
REUSE_MIN_CHARS = 8

# The places of a plan whose values are hidden whatever the policy says. A name here is part of what identifies the
# policy, so a record names a new digest when a place is added or removed.
HIDDEN_PLAN_PLACES: tuple[str, ...] = (
    "a provider's settings",
    "a provisioner's settings",
    "the fixed values in the arguments of a resource the plan does not plan",
    "a fixed value in the configuration",
    "a variable's default in the configuration",
    "a root variable's value",
    "the text of a problem a failed check lists",
    "the configuration a plan generates",
)

# The names an author chose in a plan's configuration, and the names of the declared root variables, which are never
# tested as a credential's key. Part of what identifies the policy, like the places above.
NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS: tuple[str, ...] = (
    "the name of a module call",
    "the name of a variable",
    "the name of an output",
    "the name of an argument of a resource or a module call",
    "the name of a root variable the configuration declares, among the values a plan was run with",
)

# The names of Git branches and tags in which text such as ``token=refresh`` is not read as a credential. Part of what
# identifies the policy, like the names above. ``git_names`` finds them in an input.
GIT_NAMES_NOT_TESTED_FOR_AN_ASSIGNMENT: tuple[str, ...] = (
    "the branch or tag an evaluation input's source names",
    "the Git reference of a pipeline definition an evaluation input's environment allows",
    "the Git reference of a pipeline definition a verified source in an evaluation input names",
    "the Git reference a build's verified attestation in an evaluation input names",
)

# Paths whose values a policy keeps, each with the reason it keeps them.
ExemptPaths: TypeAlias = tuple[tuple[PathPattern, str], ...]


@dataclass(frozen=True)
class RedactionPolicy:
    """The rules a run redacted with; recorded by id, version and digest.

    Both lists are kept in code-point order of their path text, each path once, and at most ``MAX_POLICY_PATHS`` paths
    of at most ``MAX_POLICY_PATH_LENGTH`` characters each; a policy built otherwise raises ``ValueError``.
    """

    additional_paths: tuple[PathPattern, ...]
    exempt_paths: ExemptPaths

    def __post_init__(self) -> None:
        additional = tuple(sorted(self.additional_paths, key=lambda pattern: pattern.text))
        exempt = tuple(sorted(self.exempt_paths, key=lambda rule: rule[0].text))
        for texts in ([pattern.text for pattern in additional], [pattern.text for pattern, _ in exempt]):
            if len(set(texts)) != len(texts):
                raise ValueError("a redaction policy names each additional and each exempt path once")
            if len(texts) > MAX_POLICY_PATHS or any(len(text) > MAX_POLICY_PATH_LENGTH for text in texts):
                raise ValueError(
                    f"a redaction policy names at most {MAX_POLICY_PATHS} additional and {MAX_POLICY_PATHS} exempt "
                    f"paths, each at most {MAX_POLICY_PATH_LENGTH} characters long"
                )
        object.__setattr__(self, "additional_paths", additional)
        object.__setattr__(self, "exempt_paths", exempt)

    def as_dict(self) -> dict[str, Any]:
        """Every input of every rule, so the digest changes whenever what is hidden would."""
        return {
            "id": POLICY_ID,
            "version": POLICY_VERSION,
            "credential_words": sorted(CREDENTIAL_WORDS),
            "key_qualifiers": sorted(KEY_QUALIFIERS),
            "key_format_words": sorted(KEY_FORMAT_WORDS),
            "identifier_words": sorted(IDENTIFIER_WORDS),
            "key_word": KEY_WORD,
            "named_value_pairs": [list(pair) for pair in NAMED_VALUE_PAIRS],
            "assignment_pattern": ASSIGNMENT.pattern,
            # How a key is split into words, and the digits dropped from each word's end.
            "word_split_pattern": WORD_SPLIT.pattern,
            "trailing_digits_pattern": TRAILING_DIGITS_PATTERN,
            "value_shapes": [{"name": name, "pattern": pattern.pattern} for name, pattern in VALUE_SHAPES],
            "reuse_min_chars": REUSE_MIN_CHARS,
            # The attributes that hold one value twice, hidden in both.
            "copied_attributes": dict(COPIED_ATTRIBUTES),
            # The places of a plan whose fixed values are hidden whatever the policy says.
            "hidden_plan_places": list(HIDDEN_PLAN_PLACES),
            # The names of a plan's configuration that are not tested as a credential's key.
            "names_not_tested_as_credential_keys": list(NAMES_NOT_TESTED_AS_CREDENTIAL_KEYS),
            # The names of Git branches and tags in which text such as token=refresh is not read as a credential.
            "git_names_not_tested_for_an_assignment": list(GIT_NAMES_NOT_TESTED_FOR_AN_ASSIGNMENT),
            # The settings named like a credential whose value is shown when it is one of a few public words.
            "shown_settings": [setting.as_dict() for setting in SHOWN_SETTINGS],
            "additional_paths": [pattern.text for pattern in self.additional_paths],
            "exempt_paths": [{"path": pattern.text, "reason": reason} for pattern, reason in self.exempt_paths],
        }

    @property
    def digest(self) -> str:
        return digest_of(self.as_dict())

    def identity(self) -> dict[str, str]:
        return {"id": POLICY_ID, "version": POLICY_VERSION, "digest": self.digest}

    def document(self) -> RedactionPolicyDocument:
        """The policy as a record writes it out."""
        return RedactionPolicyDocument(
            id=POLICY_ID,
            version=POLICY_VERSION,
            additional_paths=[pattern.text for pattern in self.additional_paths],
            exempt_paths=[ExemptPathRule(path=pattern.text, reason=reason) for pattern, reason in self.exempt_paths],
        )

    def is_additional_path(self, relative: TreePath) -> bool:
        """Whether a configured path names the attribute path, or the one that holds the same value a second time."""
        places = [place for place in (relative, path_of_copy(relative)) if place is not None]
        return any(pattern.matches(place) for pattern in self.additional_paths for place in places)

    def also_exempting(self, paths: ExemptPaths) -> RedactionPolicy:
        """This policy, with ``paths`` added to what it exempts, each with its reason."""
        return RedactionPolicy(self.additional_paths, self.exempt_paths + paths)

    def exempt_reason(self, relative: TreePath) -> str | None:
        """The stated reason when the attribute path is exempt, else None."""
        for pattern, reason in self.exempt_paths:
            if pattern.matches(relative):
                return reason
        return None


# The built-in policy: the rules every policy holds, with no path a project added or exempted.
BUILT_IN_REDACTION_POLICY = RedactionPolicy((), ())


def policy_from_document(document: RedactionPolicyDocument) -> RedactionPolicy:
    """The policy a record writes out, rebuilt. Raises ``ValueError`` when the record names a policy this contract does
    not define, or lists a path out of code-point order or twice."""
    if (document.id, document.version) != (POLICY_ID, POLICY_VERSION):
        raise ValueError(
            f"the record names a redaction policy this contract does not define: it defines {POLICY_ID} version "
            f"{POLICY_VERSION}"
        )
    additional = document.additional_paths
    exempt = [rule.path for rule in document.exempt_paths]
    if any(paths != sorted(set(paths)) for paths in (additional, exempt)):
        raise ValueError("the record's redaction policy lists each additional and each exempt path once, in order")
    return RedactionPolicy(
        tuple(parse_path(path) for path in additional),
        tuple((parse_path(rule.path), rule.reason) for rule in document.exempt_paths),
    )
