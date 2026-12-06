"""The production key set published in this repository (TRUST-010): a third, independent copy of the keys the
website mirror and the API serve, which browser and offline verifiers can cite."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from provance_verify import keys as keyset

ROOT = Path(__file__).parent.parent
KEYS = ROOT / "keys" / "production.json"


def test_the_published_key_set_loads_and_is_production():
    data = json.loads(KEYS.read_text())
    assert data["environment"] == "production" and data["signer"] == "Provance"
    trusted = keyset.load_key_set(KEYS)
    assert set(trusted) == {k["key_id"] for k in data["keys"]}
    assert [k for k in data["keys"] if k["status"] == "current"] and data["key_id"] in trusted


def test_every_key_id_and_fingerprint_is_listed_in_keys_md():
    doc = (ROOT / "KEYS.md").read_text()
    for key in json.loads(KEYS.read_text())["keys"]:
        fingerprint = hashlib.sha256(base64.b64decode(key["public_key"])).hexdigest()
        assert key["key_id"] == fingerprint[:16]
        row = re.search(rf"^\| `{key['key_id']}` \| `{fingerprint}` \| {key['status']} \|", doc, re.M)
        assert row, f"KEYS.md does not list {key['key_id']} with its fingerprint and status"
