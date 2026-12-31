from __future__ import annotations

import pytest

from app.services.devices import describe_ip, describe_user_agent

WEBKIT = "AppleWebKit/537.36 (KHTML, like Gecko)"


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        (
            f"Mozilla/5.0 (Windows NT 10.0) {WEBKIT} Chrome/143.0 Safari/537.36 Edg/143.0",
            "Edge on Windows",
        ),
        (f"Mozilla/5.0 (X11; Linux x86_64) {WEBKIT} Chrome/143.0 Safari/537.36", "Chrome on Linux"),
        (f"Mozilla/5.0 (Linux; Android 16) {WEBKIT} Chrome/143.0 Mobile", "Chrome on Android"),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) Version/26.1 Safari/604.1",
            "Safari on iPhone",
        ),
        ("Mozilla/5.0 (iPhone; CPU like Mac OS X) CriOS/143.0 Safari/604.1", "Chrome on iPhone"),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Version/26 Safari/605",
            "Safari on macOS",
        ),
        ("Something (Windows)", "Windows"),
        ("curl/8.17.0", "an unknown app"),
        ("", "an unknown app"),
        (None, "an unknown app"),
    ],
)
def test_describe_user_agent(agent: str | None, expected: str) -> None:
    assert describe_user_agent(agent) == expected


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("2001:db8::1", "2001:db8::1"),
        ("fe80::1%visit-evil.example", "fe80::1"),
        ("visit evil.example", "unknown"),
        (None, "unknown"),
    ],
)
def test_describe_ip_only_repeats_addresses(ip: str | None, expected: str) -> None:
    assert describe_ip(ip) == expected
