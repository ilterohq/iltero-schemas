"""Whose an assertion is: Iltero's, one in Iltero's namespace a server served, an organization's or a project's.

No record, bundle or report holds the answer: a reader works it out from an event and from the stages whose bundle was
signed with a key of Iltero's own (``kept_bundles.stages_with_bundles_signed_by_iltero``). A bundle's signature shows
which key served the bundle, not who wrote each assertion in it: an operator's key never makes an assertion Iltero's,
and Iltero's own key does so only for an id in Iltero's namespace.
"""

from __future__ import annotations

from collections.abc import Set
from typing import Literal

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.models.common.assertion_id import ILTERO_ID_PREFIX
from iltero_schemas.models.common.event import PROJECT_ASSERTION_SOURCES, STARTER_SOURCE, AssuranceEvent

__all__ = ["AssertionOrigin", "assertion_origin"]

# iltero: the document this contract ships, or an assertion in Iltero's namespace from a bundle signed with a key of
# Iltero's own. iltero_namespace_served: an assertion in Iltero's namespace from a served bundle that is neither, which
# a reader never takes for Iltero's. organization: any other namespace, from a served bundle. project_files: read from
# the project's own files.
AssertionOrigin = Literal["iltero", "iltero_namespace_served", "organization", "project_files"]


def assertion_origin(event: AssuranceEvent, stages_signed_by_iltero: Set[str]) -> AssertionOrigin:
    """The origin of the assertion ``event`` evaluated.

    ``stages_signed_by_iltero`` is ``kept_bundles.stages_with_bundles_signed_by_iltero`` of the record the event
    belongs to: the stages whose kept bundle verified under a key listed in Iltero's own trust file, never one an
    operator's file added. It applies only to the events of that record. Pass an empty set for a run the tool opened and
    wherever no bundle was verified. The bundle the event names must be a served one, so a scanner's result is never
    Iltero's through the stage's signature.

    An event is refused unless an assertion named as this package's starter is the shipped document with its shipped
    module, so every other event is from a project's own files or a served bundle. One in Iltero's namespace whose
    document or module is not the shipped one gives ``iltero_namespace_served`` unless its bundle was signed with a key
    of Iltero's own.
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
    bundle = provenance.bundle
    if bundle is not None and bundle.kind == "server" and event.evaluation.stage.value in stages_signed_by_iltero:
        return "iltero"
    return "iltero_namespace_served"
