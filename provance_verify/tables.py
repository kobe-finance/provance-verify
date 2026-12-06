# Copyright 2026 Provance
# SPDX-License-Identifier: Apache-2.0
"""Binary table outputs (Parquet, Excel): their seal leaves are their rows.

One rule, the producer's (provance-api ``formatter.renderers.table_row_leaves``):

- a file is a binary table by its name's extension: ``.parquet`` is Parquet,
  ``.xlsx`` is Excel (any case); every other file is text, and its leaves are
  its lines;
- a table's leaves are its rows read back from its bytes, each as RFC 8785
  JSON, in row order;
- the file must have the export's schema (Parquet) or its one sheet and
  columns (Excel); a file without them is not the table that was sealed.

A bundle that declares a file's ``format`` must declare the same table format
its name gives (provance_verify.bundle).

Reading Parquet needs pyarrow (``provance-verify[parquet]``) and Excel needs
openpyxl (``provance-verify[xlsx]``); without them :func:`row_leaves` raises
:class:`ReaderMissing`.
"""

from __future__ import annotations

import io
from typing import Any

from provance_verify.jcs import canonicalize

PARQUET = "parquet"
XLSX = "xlsx"
# A table file's extension (lower case) and its format.
EXTENSIONS = {"parquet": PARQUET, "xlsx": XLSX}
NAMES = {PARQUET: "Parquet", XLSX: "Excel"}

# The Excel export's sheet and columns (provance-api formatter.xlsx): one row per turn.
XLSX_SHEET = "conversations"
XLSX_COLUMNS = ("conversation_id", "turn_index", "role", "content")
_XLSX_NUMBER_COLUMNS = frozenset({"turn_index"})


class ReaderMissing(ValueError):
    """The library that reads this table format is not installed (``extra`` names the pip extra)."""

    def __init__(self, fmt: str) -> None:
        super().__init__(f"reading {NAMES[fmt]} rows needs provance-verify[{fmt}]")
        self.extra = fmt


class TableError(ValueError):
    """The bytes are not the export's table of that format."""


def format_of(name: str) -> str | None:
    """The table format a file's name gives (``parquet`` or ``xlsx``), or None for a text file."""
    base = name.rsplit("/", 1)[-1]
    extension = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    return EXTENSIONS.get(extension)


def row_leaves(fmt: str, data: bytes) -> list[bytes]:
    """Every row of a table file of format ``fmt``, read back from its bytes, as its seal leaf.

    Raises:
        ReaderMissing: the format's reader is not installed.
        TableError: the bytes are not the export's table.
    """
    return {PARQUET: _parquet_rows, XLSX: _xlsx_rows}[fmt](data)


def _parquet_schema(pa: Any) -> Any:
    """The Parquet export's schema (provance-api formatter.parquet.SCHEMA)."""
    return pa.schema([
        pa.field("id", pa.string(), nullable=False),
        pa.field("messages", pa.list_(pa.struct([
            pa.field("role", pa.string(), nullable=False),
            pa.field("content", pa.string(), nullable=False),
        ])), nullable=False),
        pa.field("category", pa.string()),
        pa.field("risk_tier", pa.int64()),
        pa.field("complexity", pa.string()),
        pa.field("source", pa.string()),
        pa.field("metadata", pa.string()),
    ])


def _parquet_rows(data: bytes) -> list[bytes]:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as e:
        raise ReaderMissing(PARQUET) from e
    try:
        table = pq.read_table(io.BytesIO(data))
    except Exception as e:  # pyarrow raises several types for a file that is not Parquet
        raise TableError(f"not a readable Parquet file ({type(e).__name__})") from e
    if not table.schema.equals(_parquet_schema(pa), check_metadata=False):
        raise TableError("not the export's Parquet schema")
    return [canonicalize(row) for row in table.to_pylist()]


def _xlsx_value(column: str, value: Any) -> Any:
    if column in _XLSX_NUMBER_COLUMNS:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TableError(f"{column} is not a whole number")
        return value
    if value is None:  # an empty text cell reads back as no value
        return ""
    if not isinstance(value, str):
        raise TableError(f"{column} is not text")
    return value


def _xlsx_rows(data: bytes) -> list[bytes]:
    try:
        from openpyxl import load_workbook
    except ImportError as e:
        raise ReaderMissing(XLSX) from e
    try:
        workbook = load_workbook(io.BytesIO(data), read_only=True, data_only=False)
    except Exception as e:  # openpyxl raises several types for a file that is not a workbook
        raise TableError(f"not a readable Excel workbook ({type(e).__name__})") from e
    try:
        if workbook.sheetnames != [XLSX_SHEET]:
            raise TableError("not the export's sheet")
        rows = workbook[XLSX_SHEET].iter_rows(values_only=True)
        if tuple(next(rows, ())) != XLSX_COLUMNS:
            raise TableError("not the export's columns")
        out = []
        for values in rows:
            if len(values) != len(XLSX_COLUMNS):
                raise TableError("a row without the export's columns")
            out.append(canonicalize({c: _xlsx_value(c, v) for c, v in zip(XLSX_COLUMNS, values)}))
        return out
    finally:
        workbook.close()
