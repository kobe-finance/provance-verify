# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""One ledger record's proof, as provance-api serves it beside a signed item (``build_record_proof``).

A record proof is ``record`` (the record line: ``record_id``, ``position``, ``record_hash`` and the format-2
``record``), ``chain`` (the record's RFC 9162 inclusion path in its chain's tree) and ``checkpoint`` (the
signed, RFC 3161-timestamped checkpoint that holds that tree). Layers ``record`` (the hash recomputes and the
type is the expected one), ``chain``, ``checkpoint`` and ``timestamp``; what the record says about its item is
the caller's to check.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from cryptography import x509

from provance_verify import keys as keyset
from provance_verify import merkle
from provance_verify.bundle import Report, _jcs_hash, check_timestamp, entry_in_root


class RecordProof:
    """What :func:`_check_record_proof` read, with its own report (layers record, chain, checkpoint, timestamp)."""

    def __init__(self, report: Report, chain: Mapping[str, Any], checkpoint: dict[str, Any],
                 checkpoint_statement: Mapping[str, Any], signature: keyset.SignatureResult) -> None:
        self.report, self.chain, self.checkpoint = report, chain, checkpoint
        self.checkpoint_statement, self.signature = checkpoint_statement, signature


def check_record_proof(document: Mapping[str, Any], record_type: str, trusted_keys: Mapping[str, keyset.TrustedKey],
                        tsa_roots: Sequence[x509.Certificate], require_timestamp: bool) -> RecordProof:
    """One ledger record's proof as provance-api's record proofs serve it (Scan attestations and checks, Monitor
    windows, incidents and reports): ``record`` (the line: ``record_id``, ``position``,
    ``record_hash`` and the format-2 ``record``), ``chain`` (its RFC 9162 path in its chain's tree) and
    ``checkpoint`` (signed, timestamped, holding that tree). Layers record (its hash and type), chain, checkpoint
    and timestamp; what the record says is the caller's to check."""
    report = Report()
    line = document.get("record") if isinstance(document.get("record"), Mapping) else {}
    record = line.get("record") if isinstance(line.get("record"), Mapping) else {}
    record_hash = line.get("record_hash")
    if _jcs_hash(record) != record_hash:
        report.fail("record", "the record's content does not match its hash (it was changed)")
    if record.get("record_type") != record_type or record.get("format_version") != 2 \
            or record.get("record_id") != line.get("record_id"):
        report.fail("record", f"not a format-2 {record_type} record")

    chain = document.get("chain") if isinstance(document.get("chain"), Mapping) else {}
    try:
        included = chain.get("chain_id") == record.get("chain_id") and merkle.verify_inclusion(
            merkle.leaf_hash(bytes.fromhex(str(record_hash))), int(line.get("position", -1)),
            int(chain.get("tree_size") or 0), [bytes.fromhex(p) for p in chain.get("path") or []],
            bytes.fromhex(str(chain.get("tree_root"))))
    except (TypeError, ValueError):
        included = False
    if not included:
        report.fail("chain", f"the record is not at position {line.get('position')} of {chain.get('chain_id')}'s "
                             "tree")

    cp = document.get("checkpoint") if isinstance(document.get("checkpoint"), dict) else {}
    cp_statement = cp.get("statement") if isinstance(cp.get("statement"), Mapping) else {}
    cid = cp_statement.get("checkpoint_id")
    check = keyset.verify_block(cp_statement, cp.get("signature"), trusted_keys,
                                signed_at=cp_statement.get("created_at"))
    if not check.valid or cp.get("checkpoint_id") != cid:
        report.fail("checkpoint", f"checkpoint {cid}: signature {check.reason}")
    entries = [e for e in cp.get("chains") or [] if isinstance(e, Mapping) and e.get("chain_id") == chain.get("chain_id")]
    if len(entries) != 1:
        report.fail("checkpoint", f"checkpoint {cid} does not hold {chain.get('chain_id')} once")
    for entry in entries:
        if (entry.get("tree_size"), entry.get("tree_root")) != (chain.get("tree_size"), chain.get("tree_root")) \
                or entry.get("tenant_id") != record.get("tenant_id"):
            report.fail("checkpoint", f"checkpoint {cid} pins another tree of {chain.get('chain_id')}")
        if not entry_in_root(entry, cp_statement):
            report.fail("checkpoint", f"checkpoint {cid}: {entry.get('chain_id')} is not in its signed root")
    check_timestamp(f"checkpoint {cid}", cp, tsa_roots, require_timestamp, report)
    return RecordProof(report, chain, cp, cp_statement, check)


def merge_report(report: Report, other: Report, prefix: str = "", label: str = "") -> None:
    """Add ``other``'s failures to ``report`` (each layer renamed ``prefix + layer``) and its new warnings."""
    for layer, failures in other.failures.items():
        for failure in failures:
            report.fail(prefix + layer, label + failure)
    report.warnings.extend(label + w for w in other.warnings if label + w not in report.warnings)
