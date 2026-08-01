"""Tests for the exec_env auth type and fail-closed type dispatch.

exec_env is a username+secret pair whose only delivery mechanism is
coffer_exec env-var injection. The HTTP and browser tools must reject it
(and any other non-HTTP type) with CREDENTIAL_WRONG_TYPE *before* any
request goes out — previously a web_login credential fell through
vault_http_request's auth-header chain and the request was sent with no
auth headers at all.
"""

import json
import os
import sys

import pytest
from click.testing import CliRunner

from coffer_mcp import cli
from coffer_mcp.audit.logger import AuditLogger
from coffer_mcp.errors import CREDENTIAL_WRONG_TYPE
from coffer_mcp.store.encrypted_store import CredentialEntry, EncryptedStore
from coffer_mcp.tools.vault_exec import vault_exec
from coffer_mcp.tools.vault_http_request import vault_http_request
from coffer_mcp.tools.vault_test import vault_test

PYTHON = sys.executable


@pytest.fixture
def store(tmp_path):
    return EncryptedStore(os.urandom(32), store_path=tmp_path / "credentials.json")


@pytest.fixture
def audit(tmp_path):
    return AuditLogger(tmp_path / "audit.jsonl", hmac_key=os.urandom(32), source="mcp")


def _add(store, auth_type, alias="cred", allowed_commands=None):
    store.add(
        CredentialEntry(
            alias=alias,
            auth_type=auth_type,
            username="user@example.com",
            secret="s3cret-value-123",
            allowed_urls=["https://example.com/*"],
            allowed_commands=allowed_commands or [],
        )
    )


class TestHttpRequestRejectsNonHttpTypes:
    @pytest.mark.asyncio
    async def test_exec_env_rejected(self, store, audit):
        _add(store, "exec_env")
        result = await vault_http_request(store, audit, "cred", "https://example.com/api")
        assert result["code"] == CREDENTIAL_WRONG_TYPE
        assert "exec" in result["message"].lower()

    @pytest.mark.asyncio
    async def test_web_login_rejected_not_sent_unauthenticated(self, store, audit):
        """Regression: web_login used to fall through and fire a no-auth request."""
        _add(store, "web_login")
        result = await vault_http_request(store, audit, "cred", "https://example.com/api")
        assert result["code"] == CREDENTIAL_WRONG_TYPE
        assert "web_login" in result["message"]

    @pytest.mark.asyncio
    async def test_unknown_type_rejected(self, store, audit):
        _add(store, "carrier_pigeon")
        result = await vault_http_request(store, audit, "cred", "https://example.com/api")
        assert result["code"] == CREDENTIAL_WRONG_TYPE

    @pytest.mark.asyncio
    async def test_rejection_is_audited(self, store, audit, tmp_path):
        _add(store, "exec_env")
        await vault_http_request(store, audit, "cred", "https://example.com/api")
        events = [
            json.loads(line)
            for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        denied = [e for e in events if e.get("event_type") == "credential.access_denied"]
        assert denied, "wrong-type rejection must be audited"
        assert denied[-1]["details"]["reason"] == "wrong_auth_type"


class TestVaultTestRejectsNonHttpTypes:
    @pytest.mark.asyncio
    async def test_exec_env_rejected_with_exec_hint(self, store, audit):
        _add(store, "exec_env")
        result = await vault_test(store, audit, "cred")
        assert result["code"] == CREDENTIAL_WRONG_TYPE
        assert "exec" in result["message"].lower()

    @pytest.mark.asyncio
    async def test_web_login_still_points_at_web_login_tool(self, store, audit):
        _add(store, "web_login")
        result = await vault_test(store, audit, "cred")
        assert result["code"] == CREDENTIAL_WRONG_TYPE
        assert "coffer_web_login" in result["message"]

    @pytest.mark.asyncio
    async def test_unknown_type_rejected(self, store, audit):
        _add(store, "carrier_pigeon")
        result = await vault_test(store, audit, "cred")
        assert result["code"] == CREDENTIAL_WRONG_TYPE


class TestExecEnvWorksWithVaultExec:
    @pytest.mark.asyncio
    async def test_exec_env_credential_injects(self, store, audit, tmp_path):
        """The one place exec_env IS valid: allowlisted command injection."""
        script = tmp_path / "child.py"
        script.write_text(
            "import os\n"
            "print('USER=' + os.environ.get('COFFER_USERNAME', 'MISSING'))\n"
            "print('SECRET_LEN=' + str(len(os.environ.get('COFFER_SECRET', ''))))\n",
            encoding="utf-8",
        )
        argv = [PYTHON, str(script)]
        _add(store, "exec_env", allowed_commands=[{"argv": argv, "cwd": None}])
        result = await vault_exec(store, audit, "cred", argv)
        assert result["status"] == "ok"
        assert "USER=user@example.com" in result["stdout"]
        assert "SECRET_LEN=16" in result["stdout"]


class TestReadHiddenLine:
    """Windows piped-stdin regression: stock getpass ignores a piped stdin
    and blocks reading the console keyboard. _read_hidden_line must read
    the pipe directly."""

    def test_piped_stdin_is_read_not_ignored(self, tmp_path):
        import subprocess

        proc = subprocess.run(
            [
                PYTHON,
                "-c",
                "import sys; sys.path.insert(0, 'src'); "
                "from coffer_mcp.cli import _read_hidden_line; "
                "print('GOT=' + _read_hidden_line('p: '))",
            ],
            input="piped-secret\n",
            capture_output=True,
            text=True,
            timeout=30,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )
        assert proc.returncode == 0, proc.stderr
        assert "GOT=piped-secret" in proc.stdout


class TestAddCliPrompts:
    """`coffer add` must not prompt for URL/method allowlists on exec_env."""

    @pytest.fixture
    def runner(self, monkeypatch, store, audit):
        monkeypatch.setattr(cli, "_get_store", lambda: store)
        monkeypatch.setattr(cli, "_get_audit", lambda: audit)
        monkeypatch.setattr(cli, "_read_secret", lambda *a, **k: "app-password-123")
        return CliRunner()

    def _base_args(self, auth_type):
        return [
            "add",
            "--alias",
            "mailer",
            "--auth-type",
            auth_type,
            "--username",
            "me@example.com",
            "--description",
            "test cred",
        ]

    def test_exec_env_skips_url_and_method_prompts(self, runner, store):
        # No input provided: if the URL/method prompts fired, invoke would
        # fail on EOF. Empty allowlists must be stored.
        result = runner.invoke(cli.main, self._base_args("exec_env"))
        assert result.exit_code == 0, result.output
        entry = store.get("mailer")
        assert entry.allowed_urls == []
        assert entry.allowed_methods == []

    def test_exec_env_warns_when_urls_passed_explicitly(self, runner, store):
        result = runner.invoke(
            cli.main,
            self._base_args("exec_env") + ["--allowed-urls", "https://x.example/*"],
        )
        assert result.exit_code == 0, result.output
        assert "ignored for" in result.output
        assert store.get("mailer").allowed_urls == []

    def test_http_type_flags_still_work(self, runner, store):
        result = runner.invoke(
            cli.main,
            self._base_args("bearer_token")
            + ["--allowed-urls", "https://api.example.com/*", "--allowed-methods", "GET,POST"],
        )
        assert result.exit_code == 0, result.output
        entry = store.get("mailer")
        assert entry.allowed_urls == ["https://api.example.com/*"]
        assert entry.allowed_methods == ["GET", "POST"]

    def test_http_type_still_prompts_interactively(self, runner, store):
        result = runner.invoke(
            cli.main,
            self._base_args("bearer_token"),
            input="https://api.example.com/*\nGET\n",
        )
        assert result.exit_code == 0, result.output
        assert "Allowed URL patterns" in result.output
        entry = store.get("mailer")
        assert entry.allowed_urls == ["https://api.example.com/*"]
        assert entry.allowed_methods == ["GET"]
