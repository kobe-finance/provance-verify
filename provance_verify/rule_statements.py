# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Signed rule releases and rule pack versions (PACK-006, Record Spec 9.21), checked offline.

Provance's rule library holds two signed statement types (no new crypto:
Ed25519 over the RFC 8785 form of the statement, a detached signature block
whose key is taken from **your** key set by ``key_id``):

- a **rule release** (``https://provancelabs.org/rules/release/v1``): an
  imported catalogue version. It pins the import file's SHA-256, the rule
  count and ``rules_sha256``, the SHA-256 of the RFC 8785 form of every
  rule's digest view in position order (``rule_ref``, ``control_id``,
  ``position``, ``title``, ``text_sha256``, ``parent_ref``, ``group_path``,
  ``applicability``);
- a **rule pack version** (``https://provancelabs.org/rules/pack-version/v1``):
  a versioned selection of rules from one release. It names its release (id,
  source, version, ``rules_sha256``) and lists every member (position, rule
  id, rule ref, parameters).

A saved statement is a JSON object::

    {"statement": {...}, "signature": {...},
     "statement_sha256": "<optional unsigned copy>",
     "rules": [<digest views>, ...]      (a release; optional)
     "members": [<members>, ...]         (a pack version; optional)
     "release": {<a saved release>}}     (a pack version; optional)

Only ``statement`` and ``signature`` are needed. Layers:

1. signature  the statement is a release or a pack version, signed by a key
              in your key set at the statement's ``created_at``;
2. statement  it names what it must: a release its id, source, version,
              file SHA-256, rule count and ``rules_sha256``; a pack version
              its id, pack, version, file SHA-256, release and members (in
              position order, positions 0 to n-1, unique rule refs);
3. content    the unsigned parts agree with what was signed: the
              ``statement_sha256`` copy; a release's ``rules`` hash to
              ``rules_sha256`` and are ``rule_count`` many; a pack version's
              ``members`` are exactly the signed members;
4. release    (a pack version given with its release) the release verifies
              on its own (layers 1 to 3), is the one the pack version names
              (id, source, version, ``rules_sha256``) and, when it carries
              its rules, holds every member's rule ref.

What this proves: Provance's key signed this release or pack version, and
the rules or members given are exactly the ones it signed. It does not prove
that a rule's text is the catalogue publisher's (only its SHA-256 is pinned)
or that the release is published for use (its status is not signed).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from provance_verify import keys as keyset
from provance_verify.bundle import Report
from provance_verify.jcs import JCSError, canonicalize

RELEASE_STATEMENT = "https://provancelabs.org/rules/release/v1"
PACK_VERSION_STATEMENT = "https://provancelabs.org/rules/pack-version/v1"
STATEMENT_TYPES = (RELEASE_STATEMENT, PACK_VERSION_STATEMENT)
LAYERS = ("signature", "statement", "content", "release")
DIGEST_FIELDS = ("rule_ref", "control_id", "position", "title", "text_sha256", "parent_ref", "group_path",
                 "applicability")
MEMBER_FIELDS = ("position", "rule_id", "rule_ref", "parameters")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _sha256(value: Any) -> str | None:
    try:
        return hashlib.sha256(canonicalize(value)).hexdigest()
    except (JCSError, ValueError):
        return None


def is_rule_statement(document: Any) -> bool:
    """Whether ``document`` is a saved rule release or pack version statement."""
    return isinstance(document, Mapping) and isinstance(document.get("statement"), Mapping) \
        and document["statement"].get("type") in STATEMENT_TYPES and "signature" in document


def rules_sha256(rules: Sequence[Mapping[str, Any]]) -> str | None:
    """``rules_sha256`` of digest views: SHA-256 of the RFC 8785 form of the list, in position order."""
    try:
        ordered = sorted(rules, key=lambda r: r["position"])
    except (KeyError, TypeError):
        return None
    return _sha256([dict(r) for r in ordered])


def _check_release_statement(statement: Mapping[str, Any], fail: Callable[[str, str], None]) -> None:
    source = _map(statement.get("source"))
    if not statement.get("release_id") or not source.get("key") or not statement.get("version"):
        fail("statement", "the release statement does not name its release, source and version")
    if not _SHA256.match(str(statement.get("file_sha256"))) or not _SHA256.match(str(statement.get("rules_sha256"))):
        fail("statement", "the release statement does not pin its file and rules SHA-256")
    if not isinstance(statement.get("rule_count"), int) or isinstance(statement.get("rule_count"), bool) \
            or statement["rule_count"] < 0:
        fail("statement", "the release statement does not give its rule count")


def _members_well_formed(members: Any) -> bool:
    if not isinstance(members, list) or not all(isinstance(m, Mapping) and set(m) == set(MEMBER_FIELDS)
                                                for m in members):
        return False
    refs = [m["rule_ref"] for m in members]
    return [m["position"] for m in members] == list(range(len(members))) and len(set(refs)) == len(refs) \
        and all(isinstance(r, str) and r for r in refs) and all(isinstance(m["parameters"], Mapping) for m in members)


def _check_pack_statement(statement: Mapping[str, Any], fail: Callable[[str, str], None]) -> None:
    release = _map(statement.get("release"))
    if not statement.get("pack_version_id") or not statement.get("pack_key") \
            or not isinstance(statement.get("version"), int) or isinstance(statement.get("version"), bool):
        fail("statement", "the pack version statement does not name its pack version, pack and version")
    if not _SHA256.match(str(statement.get("file_sha256"))):
        fail("statement", "the pack version statement does not pin its file SHA-256")
    if not release.get("release_id") or not release.get("source_key") or not release.get("version") \
            or not _SHA256.match(str(release.get("rules_sha256"))):
        fail("statement", "the pack version statement does not name its release with its rules SHA-256")
    if not _members_well_formed(statement.get("members")):
        fail("statement", "the pack version's members are not listed in position order (0 to n-1) with "
                                 "unique rule refs and their parameters")


def _check_one(document: Mapping[str, Any], trusted_keys: Mapping[str, keyset.TrustedKey], report: Report,
               *, label: str = "") -> Mapping[str, Any]:
    """Layers 1 to 3 of one saved statement; failures are reported with ``label`` before them."""
    statement = _map(document.get("statement"))
    kind = statement.get("type")

    def fail(layer: str, message: str) -> None:
        report.fail(layer, f"{label}{message}")

    check = keyset.verify_block(dict(statement), document.get("signature"), trusted_keys,
                                signed_at=statement.get("created_at"))
    if kind not in STATEMENT_TYPES:
        fail("signature", "this is not a rule release or rule pack version statement")
    if not check.valid:
        fail("signature", f"the statement's signature: {check.reason} (key {check.key_id})")
    if kind == RELEASE_STATEMENT:
        _check_release_statement(statement, fail)
    elif kind == PACK_VERSION_STATEMENT:
        _check_pack_statement(statement, fail)

    if "statement_sha256" in document and document["statement_sha256"] != _sha256(dict(statement)):
        fail("content", "statement_sha256 is not the SHA-256 of the signed statement")
    if kind == RELEASE_STATEMENT and "rules" in document:
        rules = document["rules"]
        if not isinstance(rules, list) or not all(isinstance(r, Mapping) and set(r) == set(DIGEST_FIELDS)
                                                  for r in rules):
            fail("content", "the rules are not a list of digest views")
        elif len(rules) != statement.get("rule_count") or rules_sha256(rules) != statement.get("rules_sha256"):
            fail("content", "the rules do not match the rule count and SHA-256 the release signed")
    if kind == PACK_VERSION_STATEMENT and "members" in document and document["members"] != statement.get("members"):
        fail("content", "the members are not the members the pack version signed")
    return statement


def verify_rule_statement(document: Mapping[str, Any], *,
                          trusted_keys: Mapping[str, keyset.TrustedKey]) -> Report:
    """Check a saved rule release or pack version statement (module docstring)."""
    report = Report(checked=list(LAYERS))
    statement = _check_one(document, trusted_keys, report)
    release_doc = document.get("release")
    if statement.get("type") == PACK_VERSION_STATEMENT and release_doc is not None:
        if not is_rule_statement(release_doc) or release_doc["statement"].get("type") != RELEASE_STATEMENT:
            report.fail("release", "the release given with the pack version is not a saved release statement")
        else:
            inner = Report(checked=list(LAYERS))
            released = _check_one(release_doc, trusted_keys, inner, label="its release: ")
            for messages in inner.failures.values():
                for message in messages:
                    report.fail("release", message)
            named = _map(statement.get("release"))
            if (named.get("release_id"), named.get("source_key"), named.get("version"), named.get("rules_sha256")) \
                    != (released.get("release_id"), _map(released.get("source")).get("key"),
                        released.get("version"), released.get("rules_sha256")):
                report.fail("release", "the release given is not the one the pack version names")
            held = {r.get("rule_ref") for r in release_doc.get("rules") or [] if isinstance(r, Mapping)}
            missing = [m.get("rule_ref") for m in statement.get("members") or []
                       if isinstance(m, Mapping) and m.get("rule_ref") not in held]
            if "rules" in release_doc and missing:
                report.fail("release", f"{len(missing)} member(s) are not rules of the release: "
                                       f"{', '.join(map(str, missing[:5]))}")
    elif release_doc is not None:
        report.fail("release", "only a pack version is given with its release")

    if report.valid:
        key_id = _map(document.get("signature")).get("key_id")
        if statement["type"] == RELEASE_STATEMENT:
            source = _map(statement.get("source"))
            report.summary.extend([
                f"Rule release {statement.get('release_id')} ({source.get('key')} {statement.get('version')}) is "
                f"signed by key {key_id} in your key set (created {statement.get('created_at')}).",
                f"{statement.get('rule_count')} rule(s), rules SHA-256 {statement.get('rules_sha256')}"
                + ("; the rules given match it." if "rules" in document else "; no rules given to check."),
                f"Import file SHA-256 {statement.get('file_sha256')}.",
            ])
        else:
            release = _map(statement.get("release"))
            report.summary.extend([
                f"Rule pack {statement.get('pack_key')} version {statement.get('version')} "
                f"({statement.get('pack_version_id')}) is signed by key {key_id} in your key set "
                f"(created {statement.get('created_at')}).",
                f"{len(statement.get('members') or [])} member(s) from release {release.get('release_id')} "
                f"({release.get('source_key')} {release.get('version')}).",
                "The release given checks out and holds every member." if release_doc is not None
                else "No release given: the members' rules are not checked against it.",
            ])
    return report
