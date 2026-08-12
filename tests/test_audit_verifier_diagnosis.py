"""Regression tests for false-tamper verdicts from the audit verifier.

Field report (audit_false_tamper_2026-08-12): a healthy-looking log — every
adjacent prev_hash link verifies by hand — was reported as "broken at entry
1 ... (tampered)", and the MCP tool surfaced the break index as
total_events (1) alongside 15 returned events. Root causes covered here:

* verify_chain returned the break position as the entry count.
* A master-key change (coffer rekey / re-run coffer init) changes the audit
  HMAC key, so every pre-change entry fails recomputation and the log
  falsely presents as tampered. rekey_hmac() now re-MACs the chain, and the
  verifier diagnoses a key mismatch instead of claiming tampering.
* The fixed 4KB tail-read window failed to parse a last line longer than
  4KB (long agent_reason / argv), silently restarting the chain at
  "genesis"/evt_000001 mid-file — a self-inflicted broken chain.
"""

import json
import os

import pytest

from coffer_mcp.audit.logger import AuditLogger


@pytest.fixture
def hmac_key():
    return os.urandom(32)


@pytest.fixture
def other_key():
    return os.urandom(32)


def _reload(path, key):
    """Fresh logger instance over an existing log (fresh disk state)."""
    return AuditLogger(path, hmac_key=key)


class TestCountIsAlwaysTotal:
    def test_break_position_not_reported_as_count(self, tmp_path, hmac_key):
        """A broken chain must still report the true entry total; the break
        position belongs in the message only (was: count == break index,
        surfaced by the MCP tool as total_events: 1)."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(5):
            audit.log("credential.used", "api-1")

        # Tamper with entry 3's content without fixing its stored hash.
        lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[2])
        entry["alias"] = "tampered"
        lines[2] = json.dumps(entry)
        (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

        is_valid, count, message = audit.verify_chain()
        assert is_valid is False
        assert count == 5
        assert "entry 3" in message
        assert "tampered" in message

    def test_valid_chain_count_unchanged(self, tmp_path, hmac_key):
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(4):
            audit.log("credential.used", "api-1")
        is_valid, count, _ = audit.verify_chain()
        assert is_valid is True
        assert count == 4


class TestKeyMismatchDiagnosis:
    def test_wrong_key_diagnosed_as_key_mismatch_not_tamper(self, tmp_path, hmac_key, other_key):
        """A log written entirely under another key fails closed, but the
        message must point at the key (rekey / re-init), not claim the file
        was tampered in place."""
        writer = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(3):
            writer.log("credential.used", "api-1")

        verifier = _reload(tmp_path / "audit.jsonl", other_key)
        is_valid, count, message = verifier.verify_chain()
        assert is_valid is False
        assert count == 3
        assert "HMAC key" in message
        assert "rekey" in message.lower()
        assert "not tampered" in message

    def test_key_change_midway_diagnosed_as_prefix(self, tmp_path, hmac_key, other_key):
        """Entries written pre-rekey (old key) followed by post-rekey entries
        (new key): the linkage is intact and only the oldest prefix fails
        recomputation — diagnose a key change, not tampering. This is the
        exact signature the old rekey command used to leave behind."""
        writer = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(3):
            writer.log("credential.used", "api-1")

        # Old buggy behavior: keep appending under the new key without
        # re-MACing what came before.
        continuer = _reload(tmp_path / "audit.jsonl", other_key)
        continuer.log("vault.rekeyed", "*")
        continuer.log("credential.used", "api-1")

        is_valid, count, message = continuer.verify_chain()
        assert is_valid is False
        assert count == 5
        assert "entries 1-3" in message
        assert "key change" in message
        assert "(tampered)" not in message

    def test_unkeyed_log_verified_with_key_is_called_out(self, tmp_path, hmac_key):
        """Entries written by a keyless logger (bare SHA-256) verified under
        a key: report that they were written without an HMAC key."""
        with pytest.warns(UserWarning):
            writer = AuditLogger(tmp_path / "audit.jsonl")
            writer.log("credential.used", "api-1")
            writer.log("credential.used", "api-1")

        verifier = _reload(tmp_path / "audit.jsonl", hmac_key)
        is_valid, count, message = verifier.verify_chain()
        assert is_valid is False
        assert count == 2
        assert "without an HMAC key" in message

    def test_genuine_tamper_still_reported_as_tamper(self, tmp_path, hmac_key):
        """A mid-chain content edit keeps the tamper verdict."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(3):
            audit.log("credential.used", "api-1")

        lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["status"] = "failure"
        lines[1] = json.dumps(entry)
        (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

        is_valid, _, message = audit.verify_chain()
        assert is_valid is False
        assert "entry 2" in message
        assert "tampered" in message


class TestNonGenesisStart:
    def test_front_truncated_log_gets_distinct_message(self, tmp_path, hmac_key):
        """A log whose oldest entries were rotated/deleted starts mid-chain.
        Fail closed, but say what happened instead of a bare prev_hash
        mismatch at entry 1."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        for _ in range(4):
            audit.log("credential.used", "api-1")

        lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        (tmp_path / "audit.jsonl").write_text("\n".join(lines[2:]) + "\n", encoding="utf-8")

        is_valid, count, message = audit.verify_chain()
        assert is_valid is False
        assert count == 2
        assert "does not start at genesis" in message
        assert "evt_000003" in message


class TestRekeyHmac:
    def test_rekey_hmac_roundtrip(self, tmp_path, hmac_key, other_key):
        """Re-MACing preserves every content field and makes the chain verify
        under the new key (including from a fresh logger instance)."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        audit.log("credential.created", "api-1", details={"agent_reason": "setup"})
        audit.log("credential.used", "api-2", "failure", {"status_code": 403})
        before = audit.get_events(limit=10)

        ok, message = audit.rekey_hmac(other_key)
        assert ok is True
        assert "2 entries" in message

        # Same instance verifies under the new key.
        is_valid, count, message = audit.verify_chain()
        assert is_valid is True
        assert count == 2

        # Fresh instance (fresh cached state) also verifies, and can append.
        fresh = _reload(tmp_path / "audit.jsonl", other_key)
        evt = fresh.log("credential.removed", "api-1")
        assert evt.event_id == "evt_000003"
        is_valid, count, _ = fresh.verify_chain()
        assert is_valid is True
        assert count == 3

        # Content untouched — only hash/prev_hash rewritten.
        after = fresh.get_events(limit=10)[1:]  # drop the appended event
        for old, new in zip(before, after):
            for field in ("event_id", "event_type", "alias", "status", "details", "timestamp"):
                assert old[field] == new[field]

    def test_rekey_hmac_old_key_no_longer_verifies(self, tmp_path, hmac_key, other_key):
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        audit.log("credential.used", "api-1")
        assert audit.rekey_hmac(other_key)[0] is True

        old_key_view = _reload(tmp_path / "audit.jsonl", hmac_key)
        is_valid, _, _ = old_key_view.verify_chain()
        assert is_valid is False

    def test_rekey_hmac_refuses_tampered_chain(self, tmp_path, hmac_key, other_key):
        """Re-MACing an unverified chain would launder tampering into a valid
        chain — it must refuse and leave the file untouched."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        audit.log("credential.used", "api-1")
        audit.log("credential.used", "api-1")

        path = tmp_path / "audit.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["alias"] = "tampered"
        lines[0] = json.dumps(entry)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        file_before = path.read_text(encoding="utf-8")

        ok, message = audit.rekey_hmac(other_key)
        assert ok is False
        assert "refusing" in message
        assert path.read_text(encoding="utf-8") == file_before

    def test_rekey_hmac_empty_log(self, tmp_path, hmac_key, other_key):
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        ok, message = audit.rekey_hmac(other_key)
        assert ok is True
        assert "empty" in message
        evt = audit.log("credential.created", "api-1")
        assert evt.prev_hash == "genesis"
        assert audit.verify_chain()[0] is True


class TestLongEntryTailRead:
    def test_entry_longer_than_4kb_does_not_reset_chain(self, tmp_path, hmac_key):
        """A last line longer than the old fixed 4KB tail window used to make
        the next append restart at prev_hash="genesis"/evt_000001, breaking
        the chain mid-file."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        audit.log("credential.used", "api-1")
        long_reason = "why " * 3000  # ~12KB of agent_reason
        big = audit.log("credential.exec", "api-1", details={"agent_reason": long_reason})
        assert big.event_id == "evt_000002"

        nxt = audit.log("credential.used", "api-1")
        assert nxt.event_id == "evt_000003"
        assert nxt.prev_hash == big.hash

        is_valid, count, message = audit.verify_chain()
        assert is_valid is True, message
        assert count == 3

    def test_fresh_instance_after_long_last_line(self, tmp_path, hmac_key):
        """Logger startup (counter + last-hash init) must also cope with a
        long last line."""
        audit = AuditLogger(tmp_path / "audit.jsonl", hmac_key=hmac_key)
        big = audit.log("credential.exec", "api-1", details={"agent_reason": "x" * 9000})

        fresh = _reload(tmp_path / "audit.jsonl", hmac_key)
        nxt = fresh.log("credential.used", "api-1")
        assert nxt.event_id == "evt_000002"
        assert nxt.prev_hash == big.hash
        assert fresh.verify_chain()[0] is True
