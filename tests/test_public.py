"""Public smoke tests for the Opal locking exercise."""

from __future__ import annotations

import hashlib

import pytest

from opallock import (
    STAGES,
    parse_session,
    parse_table,
    profile,
    run_lock,
    token,
)

SID = hashlib.sha256(b"opal-session").hexdigest()[:8]


def session(sp="locking", authority="user1", session_id=SID, write=False):
    return {
        "sp": sp,
        "authority": authority,
        "session_id": session_id,
        "write": write,
    }


def span(ident="00", start=0, length=8, read_lock="locked", write_lock="locked"):
    return {
        "id": ident,
        "start": start,
        "length": length,
        "read_lock": read_lock,
        "write_lock": write_lock,
    }


TABLE = [span("00", 0, 8), span("01", 8, 8, "unlocked", "unlocked")]


def expected_token(rows):
    parts = ["opal-locking"]
    for row in rows:
        parts.append(
            "%s:%08x:%04x:%s:%s"
            % (
                row["id"],
                row["start"],
                row["length"],
                row["read_lock"],
                row["write_lock"],
            )
        )
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def test_profile_and_session_authority():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["spaces"] == ["admin", "locking"]
    assert prof["max_total"] == 65536
    folded = parse_session(session())
    assert folded["session_id"] == SID and folded["sp"] == "locking"
    assert parse_session(session("admin", "admin2", SID, True))["authority"] == "admin2"
    with pytest.raises(ValueError):
        parse_session(session("roaming", "admin1"))
    with pytest.raises(ValueError):
        parse_session(session("admin", "user1"))
    with pytest.raises(ValueError):
        parse_session(session(session_id="0" * 8))


def test_table_slots_and_overlaps():
    folded = parse_table(TABLE)
    assert folded["total"] == 16 and [row["id"] for row in folded["ranges"]] == ["00", "01"]
    with pytest.raises(ValueError):
        parse_table([span("00"), span("02", 8, 8)])
    with pytest.raises(ValueError):
        parse_table([span("00", 0, 8), span("01", 7, 8)])
    with pytest.raises(ValueError):
        parse_table([span("00", 0, 65536)])
    assert parse_table([span("00", 0, 65535), span("01", 65535, 1)])["total"] == 65536


def test_token_covers_locks():
    assert token(TABLE) == expected_token(TABLE)
    assert token(TABLE) == expected_token(TABLE)
    edited = [span("00", 0, 8), span("01", 8, 8, "locked", "unlocked")]
    assert token(edited) != token(TABLE)
    assert len(token(TABLE)) == 64


def test_user_may_not_unlock():
    payload = {
        "session": session("locking", "user1", SID, True),
        "table": TABLE,
        "range_id": "01",
        "read_lock": "unlocked",
        "write_lock": "unlocked",
        "token": expected_token(TABLE),
    }
    out = run_lock(payload)
    assert out["stage"] == "range" and out["state"] == "rejected"
    assert out["session"] == "" and out["unlocked"] is False


def test_admin_commit_unlocks():
    payload = {
        "session": session("locking", "admin1", SID, True),
        "table": TABLE,
        "range_id": "00",
        "read_lock": "unlocked",
        "write_lock": "unlocked",
        "token": expected_token(TABLE),
    }
    out = run_lock(payload)
    assert out["state"] == "committed" and out["unlocked"] is True
    assert out["session"] == SID and out["range"] == "00"
    assert out["stages"] == list(STAGES)