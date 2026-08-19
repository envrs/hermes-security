"""Scope engine tests: matching, normalization, exclusions, authorization."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from core.scope.scope import (
    InvalidScopeError,
    MissingScopeError,
    MissionScope,
    TargetType,
    classify,
    entry_matches,
    parse_entry,
    validate_authorization,
)


def test_parse_domain():
    entry = parse_entry("staging-app.example.test")
    assert entry.type == TargetType.DOMAIN
    assert entry.value == "staging-app.example.test"


def test_parse_domain_normalizes_upper_and_scheme():
    entry = parse_entry("HTTPS://API.EXAMPLE.TEST/")
    assert entry.type == TargetType.URL
    assert entry_matches(entry, "https://api.example.test/login")


def test_parse_cidr():
    entry = parse_entry("10.0.0.0/8")
    assert entry.type == TargetType.CIDR


def test_parse_ip():
    entry = parse_entry("192.168.1.5")
    assert entry.type == TargetType.IP


def test_parse_repository():
    entry = parse_entry("git@github.com:acme/security-demo.git")
    assert entry.type == TargetType.REPOSITORY


def test_classify_url():
    assert classify("https://example.test/path") == TargetType.URL


def test_empty_entry_rejected():
    with pytest.raises(InvalidScopeError):
        parse_entry("   ")


def test_domain_matches_subdomain():
    entry = parse_entry("example.test")
    assert entry_matches(entry, "example.test")
    assert entry_matches(entry, "api.example.test")
    assert not entry_matches(entry, "example.test.evil.com")


def test_wildcard_domain_matches_subdomain_not_apex():
    entry = parse_entry("*.example.test")
    assert entry_matches(entry, "api.example.test")
    assert not entry_matches(entry, "example.test")
    assert not entry_matches(entry, "example.test.evil.com")


def test_cidr_matches():
    entry = parse_entry("10.0.0.0/8")
    assert entry_matches(entry, "10.1.2.3")
    assert not entry_matches(entry, "11.0.0.1")


def test_ip_exact():
    entry = parse_entry("192.168.1.5")
    assert entry_matches(entry, "192.168.1.5")
    assert not entry_matches(entry, "192.168.1.6")


def test_url_matches_hostname():
    entry = parse_entry("https://example.test/")
    assert entry_matches(entry, "https://api.example.test/x")


def test_repository_matches():
    entry = parse_entry("https://github.com/acme/security-demo")
    assert entry_matches(entry, "git@github.com:acme/security-demo.git")
    assert not entry_matches(entry, "git@github.com:acme/other.git")


def test_scope_matches_and_exclusion_wins():
    scope = MissionScope.from_mission(
        {
            "scope": {
                "targets": ["example.test"],
                "exclusions": ["internal.example.test"],
            }
        }
    )
    assert "api.example.test" in scope
    assert "internal.example.test" not in scope


def test_scope_requires_targets():
    with pytest.raises(MissingScopeError):
        MissionScope.from_mission({"scope": {"targets": []}})
    with pytest.raises(MissingScopeError):
        MissionScope.from_mission({})


def test_validate_authorization_ok():
    assert (
        validate_authorization(
            {
                "authorization": {
                    "reference": "AUTH-1",
                    "expires": "2099-01-01",
                }
            }
        )
        is None
    )


def test_validate_authorization_missing_reference():
    assert validate_authorization({"authorization": {"expires": "2099-01-01"}}) == (
        "missing-authorization-reference"
    )


def test_validate_authorization_expired():
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    err = validate_authorization({"authorization": {"reference": "AUTH-1", "expires": yesterday}})
    assert err == "authorization-expired"


def test_validate_authorization_missing():
    assert validate_authorization({}) == "missing-authorization"
