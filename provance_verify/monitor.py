"""Check a Monitor event proof offline (MON-006, WP-M9, A-550 §4.4).

``GET /v1/monitor/events/{id}/proof`` proves that one runtime event was
recorded as stored, without the rest of its hour: the event in its canonical
form, its leaf index and RFC 9162 audit path, and the hour's signed
``monitor_window`` seal. Each hour's seal covers that system's events of the
hour, ordered by ``(received_at, event_id)``. Each leaf is the event's
``event_sha256``: the SHA-256 of the event's RFC 8785 form, as 32 bytes. The
seal lists no leaves, because an hour may hold millions.

Layers, in order:

1. ``event``: the event is a ``monitor-event/1`` object whose RFC 8785 SHA-256
   is ``event_sha256``, and its system is the window's.
2. ``inclusion``: the proof's leaf is ``event_sha256``, and the audit path
   includes it at ``leaf_index`` in a tree of ``tree_size`` whose root is the
   seal's ``merkle_root``.
3. ``seal``: the seal statement is a ``monitor_window`` seal of
   ``record_hash`` leaves, of the system's chain ``monitor:<system id>``, for
   the scope ``<system id>/<window start>``, naming the same size and root.
   Its signature verifies with the user's key set, at its ``sealed_at``.

A proof of format ``provance-monitor-event-proof`` version 1 also carries the
seal's ledger record, its RFC 9162 path in its chain's tree, and the first
checkpoint that covers it (statement, signature, RFC 3161 token, and this
chain's entry with its path in the checkpoint tree). Four more layers then run:

4. ``record``: the seal record's RFC 8785 SHA-256 is its ``record_hash``;
   it is a ``seal`` record on ``monitor:<system id>`` whose subject is this
   window's seal (scope id, size and root).
5. ``chain``: the record is at ``position`` of the chain's tree under
   ``tree_root``.
6. ``checkpoint``: the checkpoint is signed, holds this chain once with that
   tree, and its entry is in the signed root.
7. ``timestamp``: the checkpoint's RFC 3161 token, against ``--tsa-cert``
   (a warning without it, a failure with ``--require-timestamp``).

An older proof (no ``format``) names the checkpoint only, so the seal's place
on the chain and its time are not checked, and a warning says so.

North star: $100B. We're going to make it. All Work Works!
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from provance_verify import keys as keyset
from provance_verify import merkle
from provance_verify.bundle import BundleError, Report, _jcs_hash, check_timestamp, entry_in_root
from provance_verify.jcs import canonicalize

EVENT_SCHEMA = "monitor-event/1"
SEAL_SCOPE = "monitor_window"
SEAL_LEAF_KIND = "record_hash"
SEAL_STATEMENT_TYPE = "https://provancelabs.org/provenance/seal/v1"
CHAIN_PREFIX = "monitor:"
LAYERS = ("event", "inclusion", "seal")
PROOF_FORMAT = "provance-monitor-event-proof"
PROOF_FORMAT_VERSION = 1
ANCHORED_LAYERS = LAYERS + ("record", "chain", "checkpoint", "timestamp")


def is_monitor_event_proof(document: Any) -> bool:
    """Whether ``document`` is a Monitor event proof (an event, a proof and a monitor_window seal)."""
    return isinstance(document, Mapping) and isinstance(document.get("event"), Mapping) \
        and isinstance(document.get("proof"), Mapping) and isinstance(document.get("seal"), Mapping) \
        and document["seal"].get("scope") == SEAL_SCOPE


def _window_start(value: Any) -> str | None:
    """The window start as the seal's scope id writes it (RFC 3339, UTC, whole seconds), or None."""
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hex32(value: Any) -> bytes | None:
    try:
        raw = bytes.fromhex(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return raw if raw is not None and len(raw) == 32 else None


def verify_monitor_event_proof(document: Mapping[str, Any], *, trusted_keys: Mapping[str, Any],
                               tsa_roots: Sequence[Any] = (), require_timestamp: bool = False) -> Report:
    """Check a Monitor event proof (module docstring); every layer runs.

    Raises:
        BundleError: ``document`` is not a Monitor event proof, or names a format this verifier cannot read.
    """
    if not is_monitor_event_proof(document):
        raise BundleError("not a Monitor event proof")
    anchored = "format" in document
    if anchored and (document.get("format"), document.get("format_version")) != (PROOF_FORMAT, PROOF_FORMAT_VERSION):
        raise BundleError(f"unsupported Monitor event proof format {document.get('format')} "
                          f"{document.get('format_version')}")
    report = Report(checked=list(ANCHORED_LAYERS if anchored else LAYERS))
    event, proof, seal = document["event"], document["proof"], document["seal"]
    window = document.get("window") if isinstance(document.get("window"), Mapping) else {}
    system_id = event.get("system_id")

    # 1. event
    try:
        digest = hashlib.sha256(canonicalize(dict(event))).hexdigest()
    except (TypeError, ValueError):
        digest = None
    if event.get("schema") != EVENT_SCHEMA:
        report.fail("event", f"the event is not a {EVENT_SCHEMA} event")
    if digest is None or digest != document.get("event_sha256"):
        report.fail("event", "the event's RFC 8785 SHA-256 is not event_sha256: the event was changed")
    if not isinstance(system_id, str) or window.get("system_id") != system_id:
        report.fail("event", "the event's system is not the window's")

    # 2. inclusion
    leaf, root = _hex32(proof.get("leaf")), _hex32(seal.get("merkle_root"))
    try:
        index, size = int(proof.get("leaf_index")), int(proof.get("tree_size"))
        path = [bytes.fromhex(p) for p in proof.get("path") or []]
    except (TypeError, ValueError):
        index = size = -1
        path = []
    if leaf is None or proof.get("leaf") != document.get("event_sha256"):
        report.fail("inclusion", "the proof's leaf is not this event's event_sha256")
    elif root is None or size != seal.get("tree_size") or not merkle.verify_inclusion(
            merkle.leaf_hash(leaf), index, size, path, root):
        report.fail("inclusion", f"the event is not leaf {index} of the window's {seal.get('tree_size')} events "
                                 "under the sealed root")

    # 3. seal
    statement = seal.get("statement") if isinstance(seal.get("statement"), Mapping) else {}
    start = _window_start(window.get("window_start"))
    expected = {
        "type": SEAL_STATEMENT_TYPE, "scope": SEAL_SCOPE, "leaf_kind": SEAL_LEAF_KIND,
        "chain_id": f"{CHAIN_PREFIX}{system_id}", "scope_id": f"{system_id}/{start}",
        "tree_size": seal.get("tree_size"), "merkle_root": seal.get("merkle_root"),
    }
    wrong = [k for k, v in expected.items() if statement.get(k) != v]
    if start is None or wrong:
        report.fail("seal", "the seal statement is not this system's monitor_window seal of this hour with this "
                            f"root ({', '.join(wrong) or 'window_start'})")
    if seal.get("chain_id") not in (None, expected["chain_id"]) or seal.get("scope_id") not in (None,
                                                                                                expected["scope_id"]):
        report.fail("seal", "the seal's chain or scope id is not the statement's")
    check = keyset.verify_block(dict(statement), seal.get("signature"), trusted_keys,
                                signed_at=statement.get("sealed_at"))
    if not check.valid:
        report.fail("seal", f"the seal signature does not verify ({check.reason})")

    if anchored:
        _check_anchor(report, document, seal, statement, expected["chain_id"], trusted_keys, tsa_roots,
                      require_timestamp)
    else:
        report.warnings.append(
            "The seal's place on the system's chain and its RFC 3161 time are not in this proof (it names "
            f"checkpoint {(document.get('checkpoint') or {}).get('sequence', 'none')}); the organisation's evidence "
            "bundle checks both, and a newer proof (format provance-monitor-event-proof) carries them.")
    if report.valid:
        report.summary.append(
            f"Monitor event {event.get('event_id')} of system {system_id}, received {event.get('received_at')}, is "
            f"leaf {index} of {size} in the hour sealed from {start} (signed by key {check.key_id}, "
            f"sealed {statement.get('sealed_at')}).")
    return report


def _check_anchor(report: Report, document: Mapping[str, Any], seal: Mapping[str, Any], statement: Mapping[str, Any],
                  chain_id: str, trusted_keys: Mapping[str, Any], tsa_roots: Sequence[Any],
                  require_timestamp: bool) -> None:
    """Layers record, chain, checkpoint and timestamp of a format-1 proof (module docstring, 4 to 7)."""
    holder = document.get("seal_record") if isinstance(document.get("seal_record"), Mapping) else {}
    try:
        record = json.loads(holder.get("record_jcs") or "")
    except (TypeError, ValueError):
        record = None
    record = record if isinstance(record, Mapping) else {}
    record_hash = holder.get("record_hash")
    if _jcs_hash(record) != record_hash:
        report.fail("record", "the seal record's content does not match its hash (it was changed)")
    subject = record.get("subject") if isinstance(record.get("subject"), Mapping) else {}
    if record.get("record_type") != "seal" or record.get("chain_id") != chain_id \
            or record.get("record_id") != holder.get("record_id") \
            or holder.get("record_id") != seal.get("ledger_record_id", holder.get("record_id")) \
            or (subject.get("kind"), subject.get("id"), subject.get("version"), subject.get("sha256")) != (
                f"{SEAL_SCOPE}_seal", statement.get("scope_id"), statement.get("tree_size"),
                statement.get("merkle_root")):
        report.fail("record", "the seal record is not this window seal's record on the system's chain")

    cp = document.get("checkpoint") if isinstance(document.get("checkpoint"), dict) else None
    chain = document.get("chain_proof") if isinstance(document.get("chain_proof"), Mapping) else None
    if cp is None or chain is None:
        for layer in ("chain", "checkpoint"):
            report.fail(layer, "no checkpoint covers the seal's record yet (the next hourly checkpoint will)")
        if require_timestamp:
            report.fail("timestamp", "no checkpoint, so no timestamp")
        return
    try:
        included = chain.get("chain_id") == chain_id and merkle.verify_inclusion(
            merkle.leaf_hash(bytes.fromhex(str(record_hash))), int(chain.get("position", -1)),
            int(chain.get("tree_size") or 0), [bytes.fromhex(p) for p in chain.get("path") or []],
            bytes.fromhex(str(chain.get("tree_root"))))
    except (TypeError, ValueError):
        included = False
    if not included:
        report.fail("chain", f"the seal record is not at position {chain.get('position')} of {chain_id}'s tree")

    cp_statement = cp.get("statement") if isinstance(cp.get("statement"), Mapping) else {}
    cid = cp_statement.get("checkpoint_id")
    check = keyset.verify_block(cp_statement, cp.get("signature"), trusted_keys,
                                signed_at=cp_statement.get("created_at"))
    if not check.valid or cp.get("checkpoint_id") != cid:
        report.fail("checkpoint", f"checkpoint {cid}: signature {check.reason}")
    entries = [e for e in cp.get("chains") or [] if isinstance(e, Mapping) and e.get("chain_id") == chain_id]
    if len(entries) != 1:
        report.fail("checkpoint", f"checkpoint {cid} does not hold {chain_id} once")
    for entry in entries:
        if (entry.get("tree_size"), entry.get("tree_root")) != (chain.get("tree_size"), chain.get("tree_root")) \
                or entry.get("tenant_id") != record.get("tenant_id"):
            report.fail("checkpoint", f"checkpoint {cid} pins another tree of {chain_id}")
        if not entry_in_root(entry, cp_statement):
            report.fail("checkpoint", f"checkpoint {cid}: {chain_id} is not in its signed root")
    check_timestamp(f"checkpoint {cid}", cp, tsa_roots, require_timestamp, report)
