# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Verifying a seal on its own: a /convert or /dispatch output, or an export's files.

The seal (from the convert or dispatch response, or the dispatch manifest)
signs the RFC 9162 root over every leaf of the output, in order. A text
file's leaves are its lines, each without its newline; a binary table's
(a ``.parquet`` or ``.xlsx`` file, by its name) are its rows, each read back
as RFC 8785 JSON (provance_verify.tables). Give the files in the order they
were delivered (dispatch: the order of ``locations``), under names that keep
their extension (a /convert Excel output: save the decoded ``content`` as
``.xlsx``).

The seal must be an output's: scope ``export``, ``convert`` or ``dispatch`` and
leaf kind ``line_or_row``, or ``jsonl_line`` on seals stored before SDK-020
(the same leaves; provance_verify.legacy).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from provance_verify import keys as keyset
from provance_verify import legacy, merkle, tables
from provance_verify.bundle import OUTPUT_SCOPES, Report, leaf_kind_problem


def jsonl_lines(body: bytes) -> list[bytes]:
    lines = body.split(b"\n")
    return lines[:-1] if lines and lines[-1] == b"" else lines


def leaves_of(name: str, body: bytes) -> tuple[str, list[bytes]]:
    """A file's seal leaves and their unit (``line`` or ``row``), by its name.

    Raises:
        tables.ReaderMissing: the file is a binary table whose reader is not installed.
        tables.TableError: the file is named as a binary table but is not the export's table.
    """
    fmt = tables.format_of(name)
    if fmt is None:
        return "line", jsonl_lines(body)
    return "row", tables.row_leaves(fmt, body)


def verify_seal(seal: Mapping[str, Any], files: Sequence[tuple[str, bytes]], *,
                trusted_keys: Mapping[str, keyset.TrustedKey]) -> Report:
    """Check a seal's signature and that ``files`` ((name, bytes), in order) are exactly the sealed leaves.

    Raises:
        tables.ReaderMissing: a binary table's reader is not installed (nothing was checked).
    """
    report = Report(checked=["seal", "lines"])
    statement = seal.get("statement") or {}
    check = keyset.verify_block(statement, seal.get("signature"), trusted_keys, signed_at=statement.get("sealed_at"))
    if not check.valid:
        report.fail("seal", f"the seal's signature: {check.reason} (key {check.key_id})")
    if (statement.get("merkle_root"), statement.get("tree_size")) != (seal.get("merkle_root"), seal.get("tree_size")):
        report.fail("seal", "the seal's root is not the one its statement signed")
    if statement.get("scope") not in OUTPUT_SCOPES:
        report.fail("seal", f"a {statement.get('scope')} seal does not seal files: check its evidence bundle instead")
    else:
        problem = leaf_kind_problem(seal)
        if problem:
            report.fail("seal", problem)
    leaves: list[bytes] = []
    counts = {"line": 0, "row": 0}
    for name, body in files:
        try:
            unit, own = leaves_of(name, body)
        except tables.TableError as e:
            report.fail("lines", f"{name} is {e}")
            continue
        leaves.extend(own)
        counts[unit] += len(own)
    hashes = [merkle.leaf_hash(leaf) for leaf in leaves]
    if merkle.root(hashes).hex() != statement.get("merkle_root") or len(hashes) != statement.get("tree_size"):
        report.fail("lines", f"the {len(hashes)} leaf/leaves given are not the {statement.get('tree_size')} "
                             "sealed leaves")
    if report.valid:
        given = " and ".join(f"{n} {unit}(s)" for unit, n in counts.items() if n) or "0 line(s)"
        report.summary.append(f"All {given} are the ones sealed by key {check.key_id} "
                              f"({statement.get('scope')} {statement.get('scope_id')}, sealed {statement.get('sealed_at')}).")
        if statement.get("leaf_kind") == legacy.OUTPUT_LEAF_KIND:
            report.summary.append("The seal says leaf kind jsonl_line, the label output seals had before SDK-020 "
                                  "for the same leaves (lines, and a table's rows).")
    return report
