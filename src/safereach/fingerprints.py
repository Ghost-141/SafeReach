"""Which shim fingerprint each release produced, so a mismatch can say who is behind.

A host whose shim stamp differs from this server's is refused either way. What the
operator should DO depends on direction: a known older stamp means the host is behind
(`doctor --fix`), while a stamp this server has never heard of almost always means the
host was updated by a newer safereach and this agent's copy is the old one. Telling
the operator to `shim-update` in that case would push the older shim back onto the host.

Every release adds its own line here; `tests/test_fingerprints.py` fails a release whose
current fingerprint is missing. Values for 0.1.0–0.5.2 were rebuilt from the tags.
"""

from __future__ import annotations

__all__ = ["KNOWN_FINGERPRINTS", "classify", "describe", "releases_with"]

#: Released version -> the fingerprint its shim reports.
KNOWN_FINGERPRINTS: dict[str, str] = {
    "0.1.0": "bd0ecaad5e00",
    "0.1.1": "bd0ecaad5e00",
    "0.3.0": "1c88f2640482",
    "0.4.0": "1c88f2640482",
    "0.5.0": "230f8a1d93ee",
    "0.5.1": "230f8a1d93ee",
    "0.5.2": "1e1bfc69aca4",
    "0.5.3": "1e1bfc69aca4",
    "0.5.4": "26ae903f0aab",
    "0.5.5": "d802528869b7",
    "0.5.6": "d802528869b7",
    "0.5.7": "d802528869b7",
    "0.6.0": "de741ebd66bb",
    "0.7.0": "de741ebd66bb",
}


def releases_with(fp: str) -> list[str]:
    """The releases whose shim reports ``fp``, oldest first."""
    return [v for v, f in KNOWN_FINGERPRINTS.items() if f == fp]


def classify(found: str, expected: str) -> str:
    """``"current"``, ``"older"`` (a known earlier release) or ``"unknown"``.

    Unknown is treated as newer: the realistic way a host gets a stamp this server does
    not know is a newer safereach updating it. A hand-built or modified shim lands here
    too, and is refused just the same.
    """
    if found == expected:
        return "current"
    if found in KNOWN_FINGERPRINTS.values():
        return "older"
    return "unknown"


def describe(fp: str) -> str:
    """``1e1bfc69aca4 (0.5.2–0.5.3)`` or just the fingerprint when it is not known."""
    versions = releases_with(fp)
    if not versions:
        return fp
    span = versions[0] if len(versions) == 1 else f"{versions[0]}–{versions[-1]}"
    return f"{fp} ({span})"
