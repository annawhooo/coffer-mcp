"""
Tests for scrubbing the injected header value in vault_http_request when it
differs from the stored secret.

vault_http_request scrubs entry.secret from responses. For two auth types the
value that actually goes on the wire is not entry.secret itself:

- api_key_header stored as "HeaderName: value" sends only the stripped value.
- bearer_token sends entry.secret.strip().

Regression: a target that echoed the request header got the wire value
returned to the caller, because only the stored form ("HeaderName: value", or
the token with its surrounding whitespace) was registered for scrubbing.
"""

from __future__ import annotations

import json
import os

import httpx
import pytest

from coffer_mcp.audit import AuditLogger
from coffer_mcp.store.encrypted_store import CredentialEntry, EncryptedStore
from coffer_mcp.tools.vault_http_request import vault_http_request

API_KEY = "key-abcdef123456"
BEARER = "sk-live-abcdef123456"
ECHO_URL = "https://echo.example/headers"

# Stored api_key_header secrets in "HeaderName: value" form, all sending API_KEY.
API_KEY_SECRETS = [
    pytest.param(f"X-Custom-Key: {API_KEY}", id="single-space"),
    pytest.param(f"X-Custom-Key:{API_KEY}", id="no-space"),
    pytest.param(f"X-Custom-Key:   {API_KEY}  ", id="padded"),
]

# Stored bearer secrets with surrounding whitespace, all sending BEARER.
BEARER_SECRETS = [
    pytest.param(f"{BEARER}\n", id="trailing-newline"),
    pytest.param(f"  {BEARER}  ", id="padded"),
    pytest.param(f"\t{BEARER}\r\n", id="tab-and-crlf"),
]


@pytest.fixture()
def store(tmp_path):
    return EncryptedStore(os.urandom(32), tmp_path / "credentials.json")


@pytest.fixture()
def audit(tmp_path):
    return AuditLogger(tmp_path / "audit.jsonl", hmac_key=b"k" * 32)


def _add(store: EncryptedStore, auth_type: str, secret: str) -> str:
    alias = "echo-cred"
    store.add(
        CredentialEntry(
            alias=alias,
            auth_type=auth_type,
            username="",
            secret=secret,
            allowed_urls=["https://echo.example/*"],
        )
    )
    return alias


def _patch_transport(monkeypatch, handler) -> None:
    """Route every httpx.AsyncClient created by the tool through a mock transport."""
    real_client = httpx.AsyncClient

    class _MockedClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _MockedClient)


def _echo_header(name: str):
    """Build a handler that echoes one request header back as JSON."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"headers": {name: request.headers.get(name)}})

    return handler


def _raise_with(value: str):
    """Build a handler whose transport error message contains value."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"connect failed; request header value was {value}")

    return handler


class TestApiKeyHeaderValueScrubbed:
    """api_key_header stored as 'HeaderName: value': the bare value must be scrubbed."""

    @pytest.mark.parametrize("secret", API_KEY_SECRETS)
    async def test_echoed_header_value_scrubbed(self, store, audit, monkeypatch, secret):
        alias = _add(store, "api_key_header", secret)
        _patch_transport(monkeypatch, _echo_header("X-Custom-Key"))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        assert API_KEY not in result["body"]
        assert json.loads(result["body"]) == {"headers": {"X-Custom-Key": "[REDACTED]"}}

    @pytest.mark.parametrize("secret", API_KEY_SECRETS)
    async def test_error_message_and_audit_scrubbed(
        self, store, audit, monkeypatch, tmp_path, secret
    ):
        alias = _add(store, "api_key_header", secret)
        _patch_transport(monkeypatch, _raise_with(API_KEY))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "error"
        assert API_KEY not in json.dumps(result)
        assert API_KEY not in (tmp_path / "audit.jsonl").read_text()

    async def test_stored_form_still_scrubbed(self, store, audit, monkeypatch):
        """The full 'HeaderName: value' string is still scrubbed as before."""
        secret = f"X-Custom-Key: {API_KEY}"
        alias = _add(store, "api_key_header", secret)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=f"received {secret} ok")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert API_KEY not in result["body"]
        assert secret not in result["body"]

    async def test_bare_key_still_scrubbed(self, store, audit, monkeypatch):
        """A secret with no 'HeaderName:' prefix is sent as X-API-Key and scrubbed."""
        alias = _add(store, "api_key_header", API_KEY)
        _patch_transport(monkeypatch, _echo_header("X-API-Key"))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert API_KEY not in result["body"]
        assert json.loads(result["body"]) == {"headers": {"X-API-Key": "[REDACTED]"}}

    @pytest.mark.parametrize("secret", API_KEY_SECRETS)
    async def test_header_on_the_wire(self, store, audit, monkeypatch, secret):
        """Scrubbing must not change what is sent to the target."""
        alias = _add(store, "api_key_header", secret)
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("X-Custom-Key"))
            return httpx.Response(200, text="ok")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        assert seen == [API_KEY]


class TestWhitespacePaddedBearerScrubbed:
    """bearer_token stored with surrounding whitespace: the stripped token must be scrubbed."""

    @pytest.mark.parametrize("secret", BEARER_SECRETS)
    async def test_echoed_header_token_scrubbed(self, store, audit, monkeypatch, secret):
        alias = _add(store, "bearer_token", secret)
        _patch_transport(monkeypatch, _echo_header("Authorization"))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        assert BEARER not in result["body"]
        assert json.loads(result["body"]) == {"headers": {"Authorization": "Bearer [REDACTED]"}}

    @pytest.mark.parametrize("secret", BEARER_SECRETS)
    async def test_bare_token_scrubbed(self, store, audit, monkeypatch, secret):
        """The token alone (no 'Bearer ' prefix) is scrubbed too."""
        alias = _add(store, "bearer_token", secret)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=f"debug: creds={BEARER} end")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["body"] == "debug: creds=[REDACTED] end"

    @pytest.mark.parametrize("secret", BEARER_SECRETS)
    async def test_error_message_and_audit_scrubbed(
        self, store, audit, monkeypatch, tmp_path, secret
    ):
        alias = _add(store, "bearer_token", secret)
        _patch_transport(monkeypatch, _raise_with(BEARER))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "error"
        assert BEARER not in json.dumps(result)
        assert BEARER not in (tmp_path / "audit.jsonl").read_text()

    async def test_unpadded_token_still_scrubbed(self, store, audit, monkeypatch):
        """A token stored without whitespace is scrubbed as before."""
        alias = _add(store, "bearer_token", BEARER)
        _patch_transport(monkeypatch, _echo_header("Authorization"))

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert BEARER not in result["body"]
        assert json.loads(result["body"]) == {"headers": {"Authorization": "Bearer [REDACTED]"}}

    @pytest.mark.parametrize("secret", BEARER_SECRETS)
    async def test_header_on_the_wire(self, store, audit, monkeypatch, secret):
        """Scrubbing must not change what is sent to the target."""
        alias = _add(store, "bearer_token", secret)
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("Authorization"))
            return httpx.Response(200, text="ok")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        assert seen == [f"Bearer {BEARER}"]
