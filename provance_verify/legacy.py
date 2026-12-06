# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Identifiers and labels in evidence sealed under earlier rules.

Domain (A-218).

Evidence made before 2026-10-22 names its predicate and statement types under the
earlier domain, provancelabs.com. Sealed evidence is append-only and is never
rewritten, so those bundles keep these URIs. A type or predicate URI is an
identifier, not an address: nothing is fetched from it, and the dropped domain is
never contacted. The verifier accepts these identifiers alongside the current
ones; everything else about the bundle is checked exactly as before.

Output seal leaf kind (SDK-020). An export, /convert or /dispatch seal stored
before the API's migration 211 says ``leaf_kind`` ``jsonl_line`` for every leaf,
a binary table's rows included; later seals say ``line_or_row`` for the same
leaves. The label is signed and the seal append-only, so it stays, and the API
never writes it again. Both labels are read by the same rule: each file's
leaves are its lines or its rows, by the file's extension.
"""

from __future__ import annotations

GENERATION_PREDICATE = "https://provancelabs.com/attestations/generation/v1"
OUTPUT_PREDICATE = "https://provancelabs.com/attestations/output/v1"
OUTPUT_LEAF_KIND = "jsonl_line"
