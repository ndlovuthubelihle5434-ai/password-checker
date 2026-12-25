import pytest
import requests

from passcheck import breach

# SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


class FakeResponse:
    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


def test_split_hash():
    prefix, suffix = breach.split_hash("password")
    assert prefix == "5BAA6"
    assert suffix == SUFFIX


def test_parse_response_found():
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{SUFFIX}:9545824\r\n"
    assert breach.parse_response(body, SUFFIX) == 9545824


def test_parse_response_not_found():
    assert breach.parse_response("ABC:5\r\nDEF:2", SUFFIX) == 0


def test_parse_response_ignores_padding_entries():
    assert breach.parse_response(f"{SUFFIX}:0\r\n", SUFFIX) == 0


def test_check_breach_only_sends_prefix(monkeypatch):
    seen = {}

    def fake_get(url, **kwargs):
        seen["url"] = url
        return FakeResponse(f"{SUFFIX}:42")

    monkeypatch.setattr(breach.requests, "get", fake_get)
    assert breach.check_breach("password") == 42
    assert seen["url"].endswith("/5BAA6")
    assert SUFFIX not in seen["url"]


def test_network_error_is_wrapped(monkeypatch):
    def boom(url, **kwargs):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(breach.requests, "get", boom)
    with pytest.raises(breach.BreachCheckError):
        breach.check_breach("password")
