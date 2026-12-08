from unittest.mock import patch, MagicMock
import pytest

from touchque.config import Config
from touchque.http_client import HttpClient
from touchque.exceptions import TouchqueAPIException, TouchqueNetworkException


def make_client(**overrides):
    config = Config(api_key="tq_auth_test123", api_secret="shh", **overrides)
    return HttpClient(config)


def fake_response(status_code=200, json_data=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data or {}
    return resp


@patch("touchque.http_client.requests.post")
def test_post_attaches_signed_headers(mock_post):
    mock_post.return_value = fake_response(200, {"ok": True})
    client = make_client()

    result = client.post("/auth/generate-secret", {"externalUsername": "a@b.com"})

    assert result == {"ok": True}
    _, kwargs = mock_post.call_args
    headers = kwargs["headers"]
    assert headers["x-api-key"] == "tq_auth_test123"
    assert len(headers["x-signature"]) == 64  # hex sha256
    assert "x-timestamp" in headers
    assert "x-nonce" in headers


@patch("touchque.http_client.requests.post")
def test_post_two_calls_produce_different_nonces(mock_post):
    mock_post.return_value = fake_response(200, {"ok": True})
    client = make_client()

    client.post("/login/request", {"a": 1})
    client.post("/login/request", {"a": 1})

    nonce1 = mock_post.call_args_list[0].kwargs["headers"]["x-nonce"]
    nonce2 = mock_post.call_args_list[1].kwargs["headers"]["x-nonce"]
    assert nonce1 != nonce2


@patch("touchque.http_client.requests.get")
def test_get_signs_an_empty_body_request(mock_get):
    mock_get.return_value = fake_response(200, {"status": "PENDING"})
    client = make_client()

    result = client.get("/login/status/req_1")

    assert result == {"status": "PENDING"}
    assert len(mock_get.call_args.kwargs["headers"]["x-signature"]) == 64


@patch("touchque.http_client.requests.post")
def test_post_raises_touchque_api_exception_on_4xx(mock_post):
    # NOTE: unlike the Node SDK (which prefers `message` over `error`), this
    # Python client's real implementation (http_client.py) prefers the
    # `error` field over `message` — a genuine, pre-existing cross-language
    # inconsistency (flagged, not fixed here; out of this phase's scope).
    mock_post.return_value = fake_response(401, {"error": "unauthorized", "message": "Invalid API key"})
    client = make_client()

    with pytest.raises(TouchqueAPIException) as exc_info:
        client.post("/auth/generate-secret", {})

    assert "unauthorized" in str(exc_info.value)


@patch("touchque.http_client.requests.post", side_effect=__import__("requests").exceptions.ConnectionError("boom"))
def test_post_wraps_network_errors(mock_post):
    client = make_client()
    with pytest.raises(TouchqueNetworkException, match="Network Error"):
        client.post("/auth/generate-secret", {})


# ── X-Request-Id ─────────────────────────────────────────────────────────────
import re as _re


def _response_with(status_code, json_data, headers=None):
    resp = fake_response(status_code, json_data)
    resp.headers = headers or {}
    return resp


@patch("touchque.http_client.requests.get")
@patch("touchque.http_client.requests.post")
def test_every_request_sends_a_generated_request_id(mock_post, mock_get):
    mock_post.return_value = _response_with(200, {"ok": True})
    mock_get.return_value = _response_with(200, {"ok": True})
    client = make_client()
    client.post("/login/request", {})
    client.get("/login/status/r1")
    first = mock_post.call_args.kwargs["headers"]["X-Request-Id"]
    second = mock_get.call_args.kwargs["headers"]["X-Request-Id"]
    assert _re.fullmatch(r"rq_[a-z2-7]{16}", first)
    assert _re.fullmatch(r"rq_[a-z2-7]{16}", second)
    assert first != second


@patch("touchque.http_client.requests.post")
def test_request_id_provider_is_used_when_valid(mock_post):
    mock_post.return_value = _response_with(200, {"ok": True})
    make_client(request_id=lambda: "req-abc.123_X").post("/x", {})
    assert mock_post.call_args.kwargs["headers"]["X-Request-Id"] == "req-abc.123_X"
    make_client(request_id=lambda: "has space").post("/x", {})
    assert mock_post.call_args.kwargs["headers"]["X-Request-Id"].startswith("rq_")

    def broken():
        raise RuntimeError("no context")
    make_client(request_id=broken).post("/x", {})
    assert mock_post.call_args.kwargs["headers"]["X-Request-Id"].startswith("rq_")


@patch("touchque.http_client.requests.post")
def test_5xx_error_carries_case_code_and_answered_request_id(mock_post):
    mock_post.return_value = _response_with(
        500, {"error": "internal_error", "caseCode": "OR-7K2P-9QXM", "requestId": "body-id"}, {"X-Request-Id": "header-id"})
    with pytest.raises(TouchqueAPIException) as exc_info:
        make_client().post("/login/request", {})
    assert exc_info.value.status == 500
    assert exc_info.value.case_code == "OR-7K2P-9QXM"
    assert exc_info.value.request_id == "header-id"


@patch("touchque.http_client.requests.post")
def test_request_id_falls_back_to_body_then_to_the_id_sent(mock_post):
    client = make_client(request_id=lambda: "mine-1")
    mock_post.return_value = _response_with(502, {"caseCode": "TQ-AAAA-BBBB", "requestId": "body-id"})
    with pytest.raises(TouchqueAPIException) as from_body:
        client.post("/x", {})
    assert from_body.value.request_id == "body-id"
    assert from_body.value.case_code == "TQ-AAAA-BBBB"
    # A 4xx body's requestId is an approval request's id, never the X-Request-Id.
    mock_post.return_value = _response_with(403, {"code": "blocked", "requestId": "login-1"})
    with pytest.raises(TouchqueAPIException) as sent:
        client.post("/x", {})
    assert sent.value.request_id == "mine-1"
    assert sent.value.case_code is None


@patch("touchque.http_client.requests.post", side_effect=__import__("requests").exceptions.ConnectionError("boom"))
def test_network_error_carries_the_id_sent(mock_post):
    with pytest.raises(TouchqueNetworkException) as exc_info:
        make_client(request_id=lambda: "mine-2").post("/x", {})
    assert exc_info.value.request_id == "mine-2"


# ── Cross-language SDK contract fixtures (fixtures/signature-vectors.json) ──
# Generated by the backend from its canonical request signature. Asserted here and in
# the node/go/php suites so every SDK signs identically to the server.
import json
import os

_FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "fixtures", "signature-vectors.json"
)
with open(_FIXTURE_PATH) as _f:
    _SIG_FIXTURE = json.load(_f)


@pytest.mark.parametrize("vec", _SIG_FIXTURE["vectors"], ids=lambda v: v["description"])
def test_signature_matches_backend_vector(vec):
    client = HttpClient(Config(api_key="tq_x", api_secret=_SIG_FIXTURE["secret"]))
    actual = client._sign_request(
        vec["method"], vec["signed_path"], vec["body"], vec["timestamp"], vec["nonce"]
    )
    assert actual == vec["expected_signature"]
