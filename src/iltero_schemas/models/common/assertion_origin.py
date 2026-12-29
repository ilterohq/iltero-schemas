"""Whose an assertion is: Iltero's, one in Iltero's namespace a server served, an organization's or a project's.

No record, bundle or report holds the answer: a reader works it out from an event. An assertion is Iltero's only when it
is a document this package ships, run as the module compiled from it. A bundle's signature shows which server served the
bundle, not who wrote each assertion in it, so it never makes an assertion Iltero's.
"""

from __future__ import annotations

from typing import Literal

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.models.common.assertion_id import ILTERO_ID_PREFIX
from iltero_schemas.models.common.event import PROJECT_ASSERTION_SOURCES, STARTER_SOURCE, AssuranceEvent

__all__ = ["AssertionOrigin", "assertion_origin"]

# iltero: the document this contract ships. iltero_namespace_served: an assertion in Iltero's namespace from a served
# bundle that is not that document, which a reader never takes for Iltero's. organization: any other namespace, from a
# served bundle. project_files: read from the project's own files.
AssertionOrigin = Literal["iltero", "iltero_namespace_served", "organization", "project_files"]


def assertion_origin(event: AssuranceEvent) -> AssertionOrigin:
    """The origin of the assertion ``event`` evaluated.

    An event is refused unless an assertion named as this package's starter is the shipped document with its shipped
    module, so every other event is from a project's own files or a served bundle. One in Iltero's namespace whose
    document or module is not the shipped one gives ``iltero_namespace_served``.
    """
    provenance = event.provenance
    if provenance.assertion_source in PROJECT_ASSERTION_SOURCES:
        return "project_files"
    if not event.assertion.id.startswith(ILTERO_ID_PREFIX):
        return "organization"
    if provenance.assertion_source == STARTER_SOURCE:
        return "iltero"
    shipped = SHIPPED_ASSERTIONS.get(event.assertion.id)
    assertion = event.assertion
    if (
        shipped is not None
        and (assertion.version, assertion.digest) == (shipped.version, shipped.digest)
        and provenance.ran_module_of(shipped.compiled_digest)
    ):
        return "iltero"
    return "iltero_namespace_served"
