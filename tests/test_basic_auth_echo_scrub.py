"""
Tests for Basic-auth token scrubbing in vault_http_request.

vault_http_request wipes the credential entry before the request is made, so
by the time the response is sanitized the entry no longer carries the username
or the secret. The Basic token that was actually sent on the wire
(base64("username:password")) must therefore be scrubbed via the runtime
secret list, not via the entry.

Regression: a target that echoed the Authorization header got the full Basic
token returned to the caller whenever len("username:") was not a multiple of
3 (when it is a multiple of 3, base64(password) happens to align inside the
token and was scrubbed by accident).
"""

from __future__ import annotations

import base64
import json
import os
import re

import httpx
import pytest

from coffer_mcp.audit import AuditLogger
from coffer_mcp.store.encrypted_store import CredentialEntry, EncryptedStore
from coffer_mcp.tools.vault_http_request import vault_http_request

PASSWORD = "hunter2-password-xyz"
ECHO_URL = "https://echo.example/headers"

# One username per base64 alignment of the "username:" prefix.
USERNAMES = [
    pytest.param("alice", id="prefix-len-mod3-0"),
    pytest.param("bob", id="prefix-len-mod3-1"),
    pytest.param("user@example.com", id="prefix-len-mod3-2"),
]


def _basic_token(username: str, password: str = PASSWORD) -> str:
    return base64.b64encode(f"{username}:{password}".encode()).decode()


def _decodes_to_password(text: str, password: str = PASSWORD) -> bool:
    """True if any base64-looking run in text decodes to bytes containing the password."""
    needle = password.encode()
    for run in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", text):
        stripped = run.rstrip("=")
        for offset in range(4):
            chunk = stripped[offset:]
            chunk += "=" * (-len(chunk) % 4)
            try:
                decoded = base64.b64decode(chunk)
            except ValueError:
                continue
            if needle in decoded:
                return True
    return False


@pytest.fixture()
def store(tmp_path):
    return EncryptedStore(os.urandom(32), tmp_path / "credentials.json")


@pytest.fixture()
def audit(tmp_path):
    return AuditLogger(tmp_path / "audit.jsonl", hmac_key=b"k" * 32)


def _add_basic(store: EncryptedStore, username: str, password: str = PASSWORD) -> str:
    alias = "basic-echo"
    store.add(
        CredentialEntry(
            alias=alias,
            auth_type="basic_auth",
            username=username,
            secret=password,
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


def _echo_headers(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200, json={"headers": {"Authorization": request.headers.get("authorization")}}
    )


class TestBasicTokenEchoScrubbed:
    """A response that echoes the Authorization header must not return the Basic token."""

    @pytest.mark.parametrize("username", USERNAMES)
    async def test_echoed_header_token_scrubbed(self, store, audit, monkeypatch, username):
        alias = _add_basic(store, username)
        _patch_transport(monkeypatch, _echo_headers)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        body = result["body"]
        assert _basic_token(username) not in body
        assert PASSWORD not in body
        assert not _decodes_to_password(body)
        assert json.loads(body) == {"headers": {"Authorization": "Basic [REDACTED]"}}

    @pytest.mark.parametrize("username", USERNAMES)
    async def test_bare_token_scrubbed(self, store, audit, monkeypatch, username):
        """The token alone (no 'Basic ' prefix) is scrubbed too."""
        alias = _add_basic(store, username)
        token = _basic_token(username)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=f"debug: creds={token} end")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert token not in result["body"]
        assert not _decodes_to_password(result["body"])
        assert result["body"] == "debug: creds=[REDACTED] end"

    async def test_token_scrubbed_when_password_is_short(self, store, audit, monkeypatch):
        """Passwords of 3 chars or fewer are skipped by the literal scrub; the token is not."""
        alias = _add_basic(store, "bob", password="abc")
        _patch_transport(monkeypatch, _echo_headers)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert _basic_token("bob", "abc") not in result["body"]
        assert not _decodes_to_password(result["body"], "abc")


class TestBasicTokenErrorPath:
    """The Basic token must not leak through HTTP error messages or the audit log."""

    @pytest.mark.parametrize("username", USERNAMES)
    async def test_error_message_and_audit_scrubbed(
        self, store, audit, monkeypatch, tmp_path, username
    ):
        alias = _add_basic(store, username)
        token = _basic_token(username)

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"connect failed; request headers were authorization={token}")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "error"
        assert token not in json.dumps(result)
        assert not _decodes_to_password(json.dumps(result))

        audit_text = (tmp_path / "audit.jsonl").read_text()
        assert token not in audit_text
        assert not _decodes_to_password(audit_text)


class TestBasicAuthStillSent:
    """Scrubbing must not change what is sent to the target."""

    async def test_authorization_header_on_the_wire(self, store, audit, monkeypatch):
        alias = _add_basic(store, "bob")
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("authorization"))
            return httpx.Response(200, text="ok")

        _patch_transport(monkeypatch, handler)

        result = await vault_http_request(store, audit, alias, ECHO_URL)

        assert result["status"] == "ok"
        assert seen == [f"Basic {_basic_token('bob')}"]
