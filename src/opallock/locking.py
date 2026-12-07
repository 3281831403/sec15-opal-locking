"""TCG Opal locking ranges: sessions, authority matrix and commit token."""

from __future__ import annotations

import hashlib

__all__ = (
    "AUTHORITIES",
    "LOCKS",
    "POLICIES",
    "SPACES",
    "STAGES",
    "parse_session",
    "parse_table",
    "profile",
    "run_lock",
    "token",
)

ERROR = "invalid opal locking request"
STAGES = ("session", "authority", "range", "policy", "commit")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
SPACES = ("admin", "locking")
AUTHORITIES = ("admin1", "admin2", "user1", "user2")
LOCKS = ("locked", "unlocked")
HEX = frozenset("0123456789abcdef")
MAX_RANGES = 4
MAX_LENGTH = 0xFFFF
MAX_TOTAL = 0x10000
MAX_LBA = 0xFFFFFFFF
SESSION_FIELDS = frozenset({"sp", "authority", "session_id", "write"})
RANGE_FIELDS = frozenset({"id", "start", "length", "read_lock", "write_lock"})
REQUEST_FIELDS = frozenset(
    {"session", "table", "range_id", "read_lock", "write_lock", "token"}
)


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _count(value, limit, low=0):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= limit:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the locking budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "spaces": list(SPACES),
        "authorities": list(AUTHORITIES),
        "locks": list(LOCKS),
        "max_ranges": MAX_RANGES,
        "max_total": MAX_TOTAL,
    }


def parse_session(session):
    """Fold one locking session and its authority binding."""
    if not isinstance(session, dict) or set(session) != SESSION_FIELDS:
        raise ValueError(ERROR)
    sp = session["sp"]
    if sp not in SPACES:
        raise ValueError(ERROR)
    authority = session["authority"]
    if authority not in AUTHORITIES:
        raise ValueError(ERROR)
    if sp == "admin" and authority not in ("admin1", "admin2"):
        raise ValueError(ERROR)
    session_id = _hex(session["session_id"], 8)
    if session_id == "00000000":
        raise ValueError(ERROR)
    if not isinstance(session["write"], bool):
        raise ValueError(ERROR)
    return {
        "sp": sp,
        "authority": authority,
        "session_id": session_id,
        "write": session["write"],
    }


def parse_table(entries):
    """Fold the locking range table keeping slots ordered and disjoint."""
    if not isinstance(entries, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(entries) <= MAX_RANGES:
        raise ValueError(ERROR)
    ranges = []
    previous_end = 0
    total = 0
    for position, item in enumerate(entries):
        if not isinstance(item, dict) or set(item) != RANGE_FIELDS:
            raise ValueError(ERROR)
        ident = _hex(item["id"], 2)
        if ident != "%02x" % position:
            raise ValueError(ERROR)
        start = _count(item["start"], MAX_LBA)
        length = _count(item["length"], MAX_LENGTH, 1)
        if start < previous_end:
            raise ValueError(ERROR)
        if item["read_lock"] not in LOCKS or item["write_lock"] not in LOCKS:
            raise ValueError(ERROR)
        previous_end = start + length
        total += length
        ranges.append(
            {
                "id": ident,
                "start": start,
                "length": length,
                "read_lock": item["read_lock"],
                "write_lock": item["write_lock"],
            }
        )
    if total > MAX_TOTAL:
        raise ValueError(ERROR)
    return {"ranges": ranges, "total": total}


def token(entries):
    """Fold the range table into the commit token."""
    folded = parse_table(entries)
    parts = ["opal-locking"]
    for item in folded["ranges"]:
        parts.append(
            "%s:%08x:%04x:%s:%s"
            % (
                item["id"],
                item["start"],
                item["length"],
                item["read_lock"],
                item["write_lock"],
            )
        )
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "session": "",
        "range": "",
        "token": "",
        "unlocked": False,
    }


def run_lock(request, policy=DEFAULT_POLICY):
    """Walk session, authority, range, policy and commit."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        session = parse_session(request["session"])
    except (ValueError, TypeError):
        return _reject("session", "session_invalid")
    try:
        if session["sp"] == "admin" and not session["write"]:
            raise ValueError(ERROR)
        if policy == "strict" and session["sp"] != "locking":
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("authority", "authority_invalid")
    try:
        folded = parse_table(request["table"])
        target = None
        for item in folded["ranges"]:
            if item["id"] == request["range_id"]:
                target = item
        if target is None:
            raise ValueError(ERROR)
        if (
            request["read_lock"] == "unlocked" or request["write_lock"] == "unlocked"
        ) and session["authority"] not in ("admin1", "admin2"):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("range", "range_invalid")
    try:
        if policy == "strict" and request["read_lock"] != request["write_lock"]:
            raise ValueError(ERROR)
        if request["read_lock"] not in LOCKS or request["write_lock"] not in LOCKS:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("policy", "policy_invalid")
    try:
        expected = token(request["table"])
        if _hex(request["token"], 64) != expected:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("commit", "token_mismatch")
    return {
        "state": "committed",
        "stage": "commit",
        "reason": "",
        "stages": list(STAGES),
        "session": session["session_id"],
        "range": request["range_id"],
        "token": expected,
        "unlocked": request["read_lock"] == "unlocked"
        and request["write_lock"] == "unlocked",
    }