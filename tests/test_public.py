"""Public acceptance tests for the SIP digest package."""

import pytest

from sip import digest


def _header(
    username="alice",
    realm="sip.example.com",
    nonce="n1",
    nc="00000001",
    qop="auth",
    cnonce="c1",
    response="",
    uri="sip:alice@example.com",
):
    fields = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'nc={nc}',
        f'qop={qop}',
        f'cnonce="{cnonce}"',
        f'response="{response}"',
    ]
    return "Digest " + ", ".join(fields)


def _request(nonce, nc, method, uri, password):
    auth = {
        "username": "alice",
        "realm": "sip.example.com",
        "nonce": nonce,
        "nc": nc,
        "qop": "auth",
        "cnonce": "c1",
    }
    response = digest.compute_response(auth, method, uri, password)
    return {
        "header": _header(nonce=nonce, nc=nc, response=response, uri=uri),
        "method": method,
        "uri": uri,
        "password": password,
    }


def test_parse_auth_reads_fields_and_requires_nonce():
    header = (
        'Digest username="Mufasa", realm="testrealm@host.com", '
        'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", '
        'uri="/dir/index.html", qop=auth, nc=00000001, '
        'cnonce="0a4f113b", '
        'response="6629fae49393a05397450978507c4ef1"'
    )
    auth = digest.parse_auth(header)
    assert auth["username"] == "Mufasa"
    assert auth["realm"] == "testrealm@host.com"
    assert auth["nonce"] == "dcd98b7102dd2f0e8b11d0f600bfb0c093"
    assert auth["nc"] == "00000001"
    assert auth["qop"] == "auth"
    assert auth["response"] == "6629fae49393a05397450978507c4ef1"

    with pytest.raises(ValueError):
        digest.parse_auth(
            'Digest username="Mufasa", realm="testrealm@host.com", '
            "nc=00000001, qop=auth"
        )


def test_check_nonce_is_one_time_and_expires():
    now = 1000.0
    store = {
        "nonces": {"fresh": now + 60.0, "expired": now - 1.0},
        "used": set(),
    }

    assert digest.check_nonce(store, "fresh", now) is True
    assert digest.check_nonce(store, "fresh", now) is False
    assert digest.check_nonce(store, "expired", now) is False


def test_check_nc_rejects_replay_and_accepts_increase():
    store = {}

    assert digest.check_nc("n1", "00000001", store) is True
    assert digest.check_nc("n1", "00000001", store) is False
    assert digest.check_nc("n1", "00000002", store) is True


def test_compute_response_matches_rfc_example():
    auth = {
        "username": "Mufasa",
        "realm": "testrealm@host.com",
        "nonce": "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        "nc": "00000001",
        "cnonce": "0a4f113b",
        "qop": "auth",
    }

    assert (
        digest.compute_response(
            auth,
            "GET",
            "/dir/index.html",
            "Circle Of Life",
        )
        == "6629fae49393a05397450978507c4ef1"
    )


def test_auth_batch_verifies_two_requests_independently():
    now = 1000.0
    first = _request("n1", "00000001", "REGISTER", "sip:alice@example.com", "secret")
    second = _request("n2", "00000001", "REGISTER", "sip:alice@example.com", "secret")
    store = {"nonces": {"n1": now + 60.0, "n2": now + 60.0}, "used": set()}

    result = digest.auth_batch([first, second], store, now)

    assert result["ok"] is True
    assert len(result["results"]) == 2
    assert all(item["ok"] is True for item in result["results"])