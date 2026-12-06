"""Where the key set comes from (PROV-027): a given file, else (only with --fetch-keys)
Provance's static mirror, then the API. A key id the first set lacks is looked up in the later
sources, once, and only missing keys are added (PROV-039). The network is replaced by a fake opener here.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from provance_verify import cli
from provance_verify import keys as keyset

FIXTURES = Path(__file__).parent.parent / "conformance"
EXPORT = FIXTURES / "export"
KEY_SET = (EXPORT / "provance-keys.json").read_bytes()


class _Response(io.BytesIO):
    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class FakeNetwork:
    """Answers each URL with bytes, or raises the exception it is given; records what was asked."""

    def __init__(self, answers: dict[str, bytes | Exception]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, request: urllib.request.Request, timeout: float) -> Any:
        self.asked.append(request.full_url)
        answer = self.answers.get(request.full_url, urllib.error.URLError("no route to host"))
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)


def _http_error(url: str, code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "error", {}, None)  # type: ignore[arg-type]


def test_the_mirror_is_tried_first():
    net = FakeNetwork({keyset.MIRROR_URL: KEY_SET, keyset.API_URL: KEY_SET})
    keys, source = keyset.fetch_key_set(opener=net)
    assert source == keyset.MIRROR_URL
    assert net.asked == [keyset.MIRROR_URL]
    assert keys == keyset.load_key_set(EXPORT / "provance-keys.json")


@pytest.mark.parametrize("mirror", [
    urllib.error.URLError("timed out"),
    _http_error(keyset.MIRROR_URL, 404),
    b"<html>not found</html>",
    json.dumps({"keys": []}).encode(),
    b"x" * (keyset.MAX_KEY_SET_BYTES + 1),
])
def test_the_api_is_used_when_the_mirror_cannot_be_read(mirror):
    net = FakeNetwork({keyset.MIRROR_URL: mirror, keyset.API_URL: KEY_SET})
    keys, source = keyset.fetch_key_set(opener=net)
    assert source == keyset.API_URL
    assert net.asked == [keyset.MIRROR_URL, keyset.API_URL]
    assert keys


def test_the_mirror_alone_verifies_when_the_api_is_down():
    net = FakeNetwork({keyset.MIRROR_URL: KEY_SET, keyset.API_URL: _http_error(keyset.API_URL, 503)})
    _, source = keyset.fetch_key_set(opener=net)
    assert source == keyset.MIRROR_URL


def test_every_failure_is_named_when_no_source_answers():
    net = FakeNetwork({keyset.MIRROR_URL: _http_error(keyset.MIRROR_URL, 404),
                       keyset.API_URL: _http_error(keyset.API_URL, 503)})
    with pytest.raises(keyset.KeySetError) as exc:
        keyset.fetch_key_set(opener=net)
    assert keyset.MIRROR_URL in str(exc.value) and keyset.API_URL in str(exc.value)


def test_a_key_that_does_not_match_its_id_is_refused_from_the_network():
    tampered = json.loads(KEY_SET)
    tampered["keys"][0]["key_id"] = "0" * 16
    net = FakeNetwork({keyset.MIRROR_URL: json.dumps(tampered).encode(), keyset.API_URL: KEY_SET})
    _, source = keyset.fetch_key_set(opener=net)
    assert source == keyset.API_URL


def test_only_https_sources_are_fetched():
    net = FakeNetwork({"http://example.test/keys.json": KEY_SET})
    with pytest.raises(keyset.KeySetError, match="not an https URL"):
        keyset.fetch_key_set(["http://example.test/keys.json"], opener=net)
    assert net.asked == []


def _bundle_args() -> list[str]:
    return [str(EXPORT / "bundle.zip"), "--tsa-cert", str(EXPORT / "tsa.pem"),
            "--export", str(EXPORT / "export.zip"), "--require-timestamp"]


def test_a_given_file_is_used_and_nothing_is_fetched(monkeypatch, capsys):
    net = FakeNetwork({})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--keys", str(EXPORT / "provance-keys.json")]) == 0
    assert net.asked == []
    assert f"Key set: {EXPORT / 'provance-keys.json'}" in capsys.readouterr().out


def test_the_cli_verifies_with_the_mirror_when_the_api_is_down(monkeypatch, capsys):
    net = FakeNetwork({keyset.MIRROR_URL: KEY_SET, keyset.API_URL: urllib.error.URLError("down")})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--fetch-keys"]) == 0
    assert f"Key set: {keyset.MIRROR_URL}" in capsys.readouterr().out


def test_the_cli_falls_back_to_the_api(monkeypatch, capsys):
    net = FakeNetwork({keyset.MIRROR_URL: _http_error(keyset.MIRROR_URL, 404), keyset.API_URL: KEY_SET})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--fetch-keys", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"][-1] == f"Key set: {keyset.API_URL}"


def test_the_cli_uses_the_sources_given(monkeypatch):
    staging = "https://api.staging.provancelabs.org/v1/engine/provenance/public-key"
    net = FakeNetwork({staging: KEY_SET})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--fetch-keys", "--keys-url", staging]) == 0
    assert net.asked == [staging]


def test_the_cli_answers_2_when_no_key_set_can_be_fetched(monkeypatch, capsys):
    monkeypatch.setattr(urllib.request, "urlopen", FakeNetwork({}))
    assert cli.main([*_bundle_args(), "--fetch-keys"]) == 2
    assert "no key set could be fetched" in capsys.readouterr().err


@pytest.mark.parametrize("args", [
    [],  # neither --keys nor --fetch-keys
    ["--keys", "k.json", "--fetch-keys"],  # both
    ["--keys", "k.json", "--keys-url", "https://example.test/k.json"],  # --keys-url without --fetch-keys
])
def test_the_cli_needs_exactly_one_key_source(args):
    with pytest.raises(SystemExit) as exc:
        cli.main([str(EXPORT / "bundle.zip"), *args])
    assert exc.value.code == 2


def test_every_key_set_request_names_provance_verify():
    """PROV-027: the site's CDN answers Python's default User-Agent with 403, so the mirror was skipped."""
    seen: list[str | None] = []

    def opener(request: urllib.request.Request, timeout: float) -> Any:
        seen.append(request.get_header("User-agent"))
        return _Response(KEY_SET)

    keyset.fetch_key_set(opener=opener)
    assert seen and all(ua and ua.startswith("provance-verify/") for ua in seen)
    assert "Python-urllib" not in keyset.USER_AGENT


# ---------------------------------------------------------------------------
# PROV-039: a key that signs before the mirror is refreshed
# ---------------------------------------------------------------------------


def _other_key_set(status: str = "current", retired_at: str | None = None, *, same_id_as: bytes | None = None) -> bytes:
    """A valid key set holding one key: a new one, or (``same_id_as``) the production key set's own key with another
    status."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    if same_id_as is not None:
        entry = dict(json.loads(same_id_as)["keys"][0])
        entry.update(status=status, retired_at=retired_at)
    else:
        raw = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        entry = {"key_id": keyset.key_id_for(raw), "algorithm": "Ed25519", "public_key": base64.b64encode(raw).decode(),
                 "status": status, "retired_at": retired_at}
    return json.dumps({"keys": [entry]}).encode()


def test_a_key_missing_from_the_mirror_is_taken_from_the_api(monkeypatch, capsys):
    stale = _other_key_set()  # the mirror before keyset:refresh: an older key only
    net = FakeNetwork({keyset.MIRROR_URL: stale, keyset.API_URL: KEY_SET})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--fetch-keys"]) == 0
    assert net.asked == [keyset.MIRROR_URL, keyset.API_URL]  # the API once, however many signatures
    assert f"Key set: {keyset.MIRROR_URL}; 1 key(s) missing there from {keyset.API_URL}" in capsys.readouterr().out


def test_the_later_sources_are_asked_only_for_a_missing_key():
    net = FakeNetwork({keyset.MIRROR_URL: KEY_SET, keyset.API_URL: KEY_SET})
    keys, _ = keyset.fetch_key_set(opener=net)
    key_id = json.loads(KEY_SET)["keys"][0]["key_id"]
    assert keys.get(key_id) is not None and net.asked == [keyset.MIRROR_URL]
    assert keys.get("0" * 16) is None and net.asked == [keyset.MIRROR_URL, keyset.API_URL]
    assert keys.get("1" * 16) is None and net.asked == [keyset.MIRROR_URL, keyset.API_URL]  # asked once only
    assert keys.source == keyset.MIRROR_URL


def test_a_key_the_first_set_holds_is_never_replaced_by_a_later_source():
    # The API says the mirror's key is current; the mirror says retired. The mirror's entry stands.
    retired = _other_key_set("retired", "2026-01-01T00:00:00Z", same_id_as=KEY_SET)
    net = FakeNetwork({keyset.MIRROR_URL: retired, keyset.API_URL: KEY_SET})
    keys, _ = keyset.fetch_key_set(opener=net)
    key_id = json.loads(KEY_SET)["keys"][0]["key_id"]
    keys.get("0" * 16)  # a lookup that asks the API
    assert keys.get(key_id).status == "retired"
    assert net.asked == [keyset.MIRROR_URL, keyset.API_URL]


def test_a_missing_key_stays_unknown_when_the_later_source_cannot_be_read(monkeypatch, capsys):
    net = FakeNetwork({keyset.MIRROR_URL: _other_key_set(), keyset.API_URL: _http_error(keyset.API_URL, 503)})
    monkeypatch.setattr(urllib.request, "urlopen", net)
    assert cli.main([*_bundle_args(), "--fetch-keys"]) == 1
    assert f"Key set: {keyset.MIRROR_URL}" in capsys.readouterr().out
