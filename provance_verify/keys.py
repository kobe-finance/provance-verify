# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""The trusted key set, and Ed25519 signatures checked by key id.

The key set is the JSON published at ``GET /v1/engine/provenance/public-key``,
fetched by the person verifying, never taken from the bundle. A signature
names its key by ``key_id``; a key carried in the signed object is never
used. A retired key verifies only what was made before it was retired.

Where the key set comes from, in order (PROV-027):

1. a file the person gives (``--keys``): nothing is fetched;
2. only when asked (``--fetch-keys``): Provance's static mirror
   (:data:`MIRROR_URL`, a copy on provancelabs.org that keeps every retired
   key, so bundles stay verifiable when the API is unavailable), then the
   API itself (:data:`API_URL`). The first source that answers with a valid
   key set is used and named in the result. When a signature names a key id
   that set does not hold, the later sources are asked once, and only the
   keys the first set lacks are added (PROV-039): a key that signs before
   the mirror is refreshed still verifies from the API, and a key the first
   set holds is never replaced.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from provance_verify.jcs import JCSError, canonicalize

ALGORITHM = "Ed25519"
CANONICALIZATION = "RFC 8785 (JCS)"

# Production key set sources for --fetch-keys, in the order they are tried.
MIRROR_URL = "https://provancelabs.org/.well-known/provance/keys.json"
API_URL = "https://api.provancelabs.org/v1/engine/provenance/public-key"
DEFAULT_SOURCES = (MIRROR_URL, API_URL)
FETCH_TIMEOUT_S = 15.0
MAX_KEY_SET_BYTES = 1_000_000


class KeySetError(ValueError):
    """The trusted key set cannot be read."""


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_key: Ed25519PublicKey
    status: str
    retired_at: datetime | None


def key_id_for(raw_public_key: bytes) -> str:
    """Provance's key id: the first 16 hex characters of SHA-256 over the raw 32-byte key."""
    return hashlib.sha256(raw_public_key).hexdigest()[:16]


def load_key_set(path: str | Path) -> dict[str, TrustedKey]:
    """The key set published by Provance (``keys``: current and retired keys), by key id.

    Each key's id is recomputed from the key itself; a mismatch is refused.

    Raises:
        KeySetError: the file is not a key set.
    """
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise KeySetError(f"{path}: cannot read the key set: {exc}") from exc
    return parse_key_set(data, str(path))


def parse_key_set(data: Any, source: str) -> dict[str, TrustedKey]:
    """A decoded key set (the JSON of GET /v1/engine/provenance/public-key), by key id.

    Raises:
        KeySetError: ``data`` is not a key set; ``source`` names where it came from.
    """
    entries = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise KeySetError(f"{source}: no 'keys' list (download GET /v1/engine/provenance/public-key)")
    keys: dict[str, TrustedKey] = {}
    for entry in entries:
        try:
            raw = base64.b64decode(entry["public_key"], validate=True)
            public = Ed25519PublicKey.from_public_bytes(raw)
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise KeySetError(f"{source}: a key cannot be read") from exc
        if entry.get("key_id") != key_id_for(raw):
            raise KeySetError(f"{source}: key {entry.get('key_id')} does not match its public key")
        retired = entry.get("retired_at")
        retired_at = parse_time(retired) if retired else None
        if retired and retired_at is None:
            raise KeySetError(f"{source}: key {entry['key_id']} has an unreadable retired_at "
                              "(an ISO 8601 date and time with a time zone)")
        keys[entry["key_id"]] = TrustedKey(
            key_id=entry["key_id"], public_key=public, status=str(entry.get("status") or "current"),
            retired_at=retired_at,
        )
    return keys


Opener = Callable[..., Any]


def _user_agent() -> str:
    from provance_verify import __version__

    return f"provance-verify/{__version__} (+https://provancelabs.org/evidence)"


USER_AGENT = _user_agent()


def _fetch_one(url: str, *, timeout: float, open_url: Callable[..., Any]) -> dict[str, TrustedKey]:
    """The valid key set at ``url``.

    Raises:
        KeySetError: it cannot be reached, answers with an error, or holds no valid key set.
    """
    if not url.startswith("https://"):
        raise KeySetError(f"{url}: not an https URL")
    # A named User-Agent: the site's CDN refuses Python's default one, so the mirror was never read (PROV-027).
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    try:
        with open_url(request, timeout=timeout) as response:
            body = response.read(MAX_KEY_SET_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise KeySetError(f"{url}: {exc}") from exc
    if len(body) > MAX_KEY_SET_BYTES:
        raise KeySetError(f"{url}: larger than {MAX_KEY_SET_BYTES} bytes")
    try:
        return parse_key_set(json.loads(body), url)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise KeySetError(f"{url}: not JSON: {exc}") from exc


class FetchedKeySet(dict[str, TrustedKey]):
    """A fetched key set that asks its later sources, once, for a key id it does not hold (PROV-039).

    Only keys missing from the set are added; a key it holds is never replaced by another source's entry.
    :attr:`source` names where the keys came from.
    """

    def __init__(self, keys: Mapping[str, TrustedKey], source: str, later: Sequence[str], *, timeout: float,
                 open_url: Callable[..., Any]) -> None:
        super().__init__(keys)
        self._first = source
        self._later = list(later)
        self._timeout = timeout
        self._open_url = open_url
        self.added_from: list[tuple[str, int]] = []
        self.later_failures: list[str] = []

    @property
    def source(self) -> str:
        if not self.added_from:
            return self._first
        return self._first + "".join(f"; {n} key(s) missing there from {url}" for url, n in self.added_from)

    def get(self, key_id: str, default: TrustedKey | None = None) -> TrustedKey | None:  # type: ignore[override]
        if key_id not in self and self._later:
            later, self._later = self._later, []
            for url in later:
                try:
                    found = _fetch_one(url, timeout=self._timeout, open_url=self._open_url)
                except KeySetError as exc:
                    self.later_failures.append(str(exc))
                    continue
                missing = {k: v for k, v in found.items() if k not in self}
                if missing:
                    self.update(missing)
                    self.added_from.append((url, len(missing)))
        return super().get(key_id, default)


def fetch_key_set(sources: Sequence[str] = DEFAULT_SOURCES, *, timeout: float = FETCH_TIMEOUT_S,
                  opener: Opener | None = None) -> tuple[FetchedKeySet, str]:
    """The first valid key set from ``sources`` (https URLs, tried in order), and the URL it came from.

    A source that cannot be reached, answers with an error, or does not hold a
    valid key set is skipped, and the next is tried. The set asks the sources
    after it, once, when a key id it does not hold is looked up
    (:class:`FetchedKeySet`, PROV-039).

    Raises:
        KeySetError: no source gave a valid key set; every source's failure is named.
    """
    if not sources:
        raise KeySetError("no key set source to fetch from")
    open_url = opener or urllib.request.urlopen
    failures: list[str] = []
    for position, url in enumerate(sources):
        try:
            keys = _fetch_one(url, timeout=timeout, open_url=open_url)
        except KeySetError as exc:
            failures.append(str(exc))
            continue
        return FetchedKeySet(keys, url, sources[position + 1:], timeout=timeout, open_url=open_url), url
    raise KeySetError("no key set could be fetched: " + "; ".join(failures))


def parse_time(value: Any) -> datetime | None:
    """An ISO 8601 date and time with a time zone (``Z`` or an offset), or None when ``value`` is anything else.

    A time without a time zone cannot be placed against a key's ``retired_at``,
    so it is unreadable here (the API reports it as ``malformed`` too, SDK-014).
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None and moment.utcoffset() is not None else None


# An Ed25519 signature is 64 bytes (RFC 8032); any other length is malformed, never a bad signature.
SIGNATURE_BYTES = 64


@dataclass(frozen=True)
class SignatureResult:
    valid: bool
    reason: str  # valid | unknown_key | bad_signature | malformed | key_retired
    key_id: str | None = None


def verify_block(data: Mapping[str, Any], block: Any, keys: Mapping[str, TrustedKey],
                 *, signed_at: str | None) -> SignatureResult:
    """A detached Provance signature block over the RFC 8785 form of ``data``.

    The checks, in order, and the reason each gives (the API's own order and
    reasons, SDK-013): the block is an object naming ``Ed25519`` and
    ``RFC 8785 (JCS)``, with a ``value`` that is strict base64 (surrounding
    white space ignored) of 64 bytes and a
    string ``key_id`` (else ``malformed``; there is no other canonicalization
    and no ``public_key`` naming); the key is in ``keys`` (else
    ``unknown_key``); ``data`` has an RFC 8785 form (else ``malformed``); the
    signature verifies (else ``bad_signature``); a retired key's
    ``signed_at`` is a time with a zone (else ``malformed``) not after its
    retirement (else ``key_retired``).
    """
    if not isinstance(block, Mapping) or block.get("algorithm") != ALGORITHM:
        return SignatureResult(False, "malformed")
    if block.get("canonicalization") != CANONICALIZATION:
        return SignatureResult(False, "malformed")
    value = block.get("value")
    if not isinstance(value, str) or not value.strip():
        return SignatureResult(False, "malformed")
    try:
        signature = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        return SignatureResult(False, "malformed")
    if len(signature) != SIGNATURE_BYTES:
        return SignatureResult(False, "malformed")
    key_id = block.get("key_id")
    if not isinstance(key_id, str) or not key_id:
        return SignatureResult(False, "malformed")
    key = keys.get(key_id)
    if key is None:
        return SignatureResult(False, "unknown_key", key_id)
    try:
        message = canonicalize(dict(data))
    except (JCSError, ValueError):
        return SignatureResult(False, "malformed", key_id)
    return _verify(key, signature, message, signed_at)


def verify_bytes(key_id: str, signature: bytes, message: bytes, keys: Mapping[str, TrustedKey],
                 *, signed_at: str | None) -> SignatureResult:
    """An Ed25519 signature over raw bytes (a DSSE envelope's PAE).

    ``signed_at``: when the envelope was signed, as its producer recorded it (spec 5.4); every caller passes
    one, so an envelope of a key retired since is checked against its time, not failed for having none.
    """
    key = keys.get(key_id)
    if key is None:
        return SignatureResult(False, "unknown_key", key_id)
    return _verify(key, signature, message, signed_at)


def _verify(key: TrustedKey, signature: bytes, message: bytes, signed_at: str | None) -> SignatureResult:
    if len(signature) != SIGNATURE_BYTES:  # not an Ed25519 signature at all, as the API reports it (SDK-013)
        return SignatureResult(False, "malformed", key.key_id)
    try:
        key.public_key.verify(signature, message)
    except InvalidSignature:
        return SignatureResult(False, "bad_signature", key.key_id)
    if key.retired_at is not None:
        made = parse_time(signed_at)
        if made is None:  # no time, an unreadable one, or one without a time zone (SDK-014)
            return SignatureResult(False, "malformed", key.key_id)
        if made > key.retired_at:
            return SignatureResult(False, "key_retired", key.key_id)
    return SignatureResult(True, "valid", key.key_id)
