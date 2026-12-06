# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""A minimal DER reader: just enough ASN.1 to check an RFC 3161 token.

It parses definite-length encodings (no indefinite lengths) into nodes that
keep their exact bytes, and writes the DER of a TLV and of a SET OF
(:func:`encode`, :func:`set_of`), so a token's signed attributes can be
checked in their DER form (RFC 5652 §5.4) whatever form they were sent in.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

SEQUENCE = 0x30
SET = 0x31
INTEGER = 0x02
OCTET_STRING = 0x04
OID = 0x06
BOOLEAN = 0x01
GENERALIZED_TIME = 0x18


class DERError(ValueError):
    """The bytes are not the DER this reader understands."""


@dataclass(frozen=True)
class Node:
    """One TLV: its identifier byte, its content, and its exact encoding."""

    tag: int
    content: bytes
    raw: bytes

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def context(self, number: int) -> bool:
        """Whether this is the context-specific tag [number]."""
        return self.tag & 0xC0 == 0x80 and self.tag & 0x1F == number

    def children(self) -> list["Node"]:
        if not self.constructed:
            raise DERError(f"tag 0x{self.tag:02x} is not constructed")
        return parse_all(self.content)


def parse(data: bytes, offset: int = 0) -> tuple[Node, int]:
    """The TLV at ``offset`` and the offset after it."""
    if offset + 2 > len(data):
        raise DERError("truncated")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise DERError("multi-byte tags are not used here")
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DERError("indefinite lengths are BER, not DER")
    else:
        count = first & 0x7F
        if count > 4 or pos + count > len(data):
            raise DERError("bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DERError("truncated content")
    return Node(tag, data[pos:end], data[offset:end]), end


def parse_one(data: bytes) -> Node:
    """Exactly one TLV (no trailing bytes)."""
    node, end = parse(data)
    if end != len(data):
        raise DERError("trailing bytes")
    return node


def parse_all(data: bytes) -> list[Node]:
    nodes, offset = [], 0
    while offset < len(data):
        node, offset = parse(data, offset)
        nodes.append(node)
    return nodes


def encode(tag: int, content: bytes) -> bytes:
    """The DER of one TLV: the tag, the shortest definite length, the content."""
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    length = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def set_of(encodings: list[bytes]) -> bytes:
    """The DER of a SET OF these encoded components: sorted as octet strings, the shorter padded
    with trailing zero octets (X.690 §11.6)."""
    width = max((len(e) for e in encodings), default=0)
    ordered = sorted(encodings, key=lambda e: e.ljust(width, b"\x00"))
    return encode(SET, b"".join(ordered))


def expect(node: Node, tag: int, what: str) -> Node:
    if node.tag != tag:
        raise DERError(f"{what}: expected tag 0x{tag:02x}, found 0x{node.tag:02x}")
    return node


def oid(node: Node) -> str:
    """An OBJECT IDENTIFIER as dotted text."""
    expect(node, OID, "object identifier")
    data = node.content
    if not data:
        raise DERError("empty object identifier")
    if data[-1] & 0x80:
        raise DERError("object identifier ends inside a subidentifier")
    parts: list[int] = []
    value = 0
    for i, byte in enumerate(data):
        if byte == 0x80 and (i == 0 or not data[i - 1] & 0x80):
            raise DERError("object identifier subidentifier with a leading 0x80 octet")
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    first = parts[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return ".".join(str(p) for p in head + parts[1:])


def integer(node: Node) -> int:
    expect(node, INTEGER, "integer")
    return int.from_bytes(node.content, "big", signed=True)


def octets(node: Node) -> bytes:
    return expect(node, OCTET_STRING, "octet string").content


def generalized_time(node: Node) -> datetime:
    """A GeneralizedTime (YYYYMMDDHHMMSS[.fraction]Z) as an aware UTC datetime."""
    try:
        text = expect(node, GENERALIZED_TIME, "generalized time").content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DERError("GeneralizedTime is not ASCII") from exc
    if not text.endswith("Z"):
        raise DERError("GeneralizedTime must be UTC (Z)")
    whole, _, fraction = text[:-1].partition(".")
    if not whole.isdigit() or (fraction and not fraction.isdigit()):
        raise DERError(f"GeneralizedTime {text!r} is not YYYYMMDDHHMMSS[.fraction]Z")
    try:
        moment = datetime.strptime(whole, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError as exc:  # a malformed time is a malformed token, never a crash (SDK-014)
        raise DERError(f"GeneralizedTime {text!r} is not a valid time") from exc
    if fraction:
        moment = moment.replace(microsecond=int((fraction + "000000")[:6]))
    return moment
