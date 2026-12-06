# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""The generation statement as SLSA Provenance v1 (SPEC-006, Record Spec 14.3).

A record's attestation in a bundle is an in-toto Statement v1 with the
predicate type ``https://provancelabs.org/attestations/generation/v1``. Its
predicate already has SLSA Provenance v1's shape (``buildDefinition``,
``runDetails``), with four Provance members beside them (``record``,
``modelCall``, ``policies``, ``actor``, ``outcome``) and ``recordedAt`` in
the run metadata. :func:`to_slsa` writes the same Statement as SLSA
Provenance v1, and :func:`from_slsa` reads it back, exactly (the mapping is
one to one):

======================================  ===========================================================
generation/v1                           SLSA Provenance v1 (``https://slsa.dev/provenance/v1``)
======================================  ===========================================================
``_type``, ``subject``                  unchanged
``buildDefinition.buildType``           ``https://provancelabs.org/buildtypes/<record_type>/v1``
 (``<generation>#<record_type>``)
``buildDefinition.externalParameters``  unchanged
``buildDefinition.resolvedDependencies`` unchanged (ResourceDescriptors: ``uri``, ``digest``, ``annotations``)
``record``, ``modelCall``,              ``buildDefinition.internalParameters`` (same names)
``policies``, ``actor``, ``outcome``
``runDetails.metadata.recordedAt``      ``buildDefinition.internalParameters.recordedAt``
``runDetails.builder``                  unchanged id; ``version`` without null members
``runDetails.metadata``                 ``invocationId`` ``provance:record/<record_id>``; ``startedOn``,
                                        ``finishedOn`` when not null
======================================  ===========================================================

The build type's parameters are exactly those members; its page is
published with the Record Spec. provance-verify accepts a record's
attestation in either form (layer ``attestations``): an SLSA one is read
back with :func:`from_slsa` and checked as the generation one is.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
GENERATION_PREDICATE = "https://provancelabs.org/attestations/generation/v1"
BUILD_TYPE_PREFIX = "https://provancelabs.org/buildtypes/"
BUILD_TYPE_SUFFIX = "/v1"
INTERNAL = ("record", "modelCall", "policies", "actor", "outcome")
_BUILDER_VERSION_KEYS = ("provance-api", "git_sha")
_RUN_TIMES = ("startedOn", "finishedOn")


def build_type(record_type: str) -> str:
    return f"{BUILD_TYPE_PREFIX}{record_type}{BUILD_TYPE_SUFFIX}"


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def to_slsa(statement: Mapping[str, Any]) -> dict[str, Any]:
    """The generation Statement as SLSA Provenance v1 (module docstring)."""
    predicate = _map(statement.get("predicate"))
    definition = _map(predicate.get("buildDefinition"))
    run = _map(predicate.get("runDetails"))
    builder = _map(run.get("builder"))
    metadata = _map(run.get("metadata"))
    record = _map(predicate.get("record"))
    return {
        "_type": statement.get("_type"),
        "subject": statement.get("subject"),
        "predicateType": SLSA_PROVENANCE_V1,
        "predicate": {
            "buildDefinition": {
                "buildType": build_type(str(record.get("record_type"))),
                "externalParameters": definition.get("externalParameters"),
                "internalParameters": {**{k: predicate.get(k) for k in INTERNAL},
                                       "recordedAt": metadata.get("recordedAt")},
                "resolvedDependencies": definition.get("resolvedDependencies"),
            },
            "runDetails": {
                "builder": {"id": builder.get("id"),
                            "version": {k: v for k, v in _map(builder.get("version")).items() if v is not None}},
                "metadata": {"invocationId": f"provance:record/{record.get('record_id')}",
                             **{k: metadata[k] for k in _RUN_TIMES if metadata.get(k) is not None}},
            },
        },
    }


def is_provance_slsa(statement: Mapping[str, Any]) -> bool:
    """Whether ``statement`` is SLSA Provenance v1 of a Provance build type."""
    build = str(_map(_map(statement.get("predicate")).get("buildDefinition")).get("buildType"))
    return statement.get("predicateType") == SLSA_PROVENANCE_V1 and build.startswith(BUILD_TYPE_PREFIX) \
        and build.endswith(BUILD_TYPE_SUFFIX)


def from_slsa(statement: Mapping[str, Any]) -> dict[str, Any] | None:
    """The generation Statement an SLSA one was written from, or None when it is not one :func:`to_slsa` writes
    (another build type, or a build type naming another record type than its record)."""
    if not is_provance_slsa(statement):
        return None
    predicate = _map(statement.get("predicate"))
    definition = _map(predicate.get("buildDefinition"))
    internal = _map(definition.get("internalParameters"))
    run = _map(predicate.get("runDetails"))
    builder = _map(run.get("builder"))
    metadata = _map(run.get("metadata"))
    record = _map(internal.get("record"))
    if definition.get("buildType") != build_type(str(record.get("record_type"))) \
            or metadata.get("invocationId") != f"provance:record/{record.get('record_id')}" \
            or set(internal) != {*INTERNAL, "recordedAt"}:
        return None
    version = _map(builder.get("version"))
    return {
        "_type": statement.get("_type"),
        "subject": statement.get("subject"),
        "predicateType": GENERATION_PREDICATE,
        "predicate": {
            "record": internal.get("record"),
            "buildDefinition": {
                "buildType": f"{GENERATION_PREDICATE}#{record.get('record_type')}",
                "externalParameters": definition.get("externalParameters"),
                "resolvedDependencies": definition.get("resolvedDependencies"),
            },
            "runDetails": {
                "builder": {"id": builder.get("id"), "version": {k: version.get(k) for k in _BUILDER_VERSION_KEYS}},
                "metadata": {**{k: metadata.get(k) for k in _RUN_TIMES}, "recordedAt": internal.get("recordedAt")},
            },
            **{k: internal.get(k) for k in INTERNAL if k != "record"},
        },
    }
