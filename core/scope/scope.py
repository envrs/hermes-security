"""Mission target scope model and matching engine.

Security rule: No mission scope = No execution.

A ``MissionScope`` is built from a mission document and answers one question:
"is this target authorized?" Exclusions always win over inclusions, and
authorization (reference + expiration) is validated separately at decision time.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse

_GIT_SCHEMES = {"git", "ssh", "git+ssh", "git+https", "git+http"}
_WILDCARD_RE = re.compile(r"^\*\.")


class TargetType(str, Enum):
    """Normalized target types supported by the scope model."""

    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"
    REPOSITORY = "repository"
    CLOUD_ACCOUNT = "cloud_account"


SUPPORTED_TYPES = {t.value for t in TargetType}


class ScopeError(Exception):
    """Base error for scope validation and matching failures."""


class MissingScopeError(ScopeError):
    """Raised when a mission has no scope or empty targets."""


class InvalidScopeError(ScopeError):
    """Raised when a scope entry cannot be parsed or normalized."""


@dataclass(frozen=True)
class ScopeEntry:
    """A single normalized scope inclusion or exclusion."""

    type: TargetType
    value: str

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.type.value}:{self.value}"


def normalize_domain(value: str) -> str:
    """Lowercase, strip scheme/path/trailing dot and return the bare hostname."""
    value = value.strip().lower()
    if "://" in value:
        value = urlparse(value).hostname or value
    value = value.rstrip(".").rstrip("/")
    if value.startswith("*."):
        value = value[2:]
    return value


def _normalize_repository(value: str) -> str:
    """Canonicalize a repository reference to ``host/owner/repo``.

    Handles ``https://host/owner/repo``, ``git@host:owner/repo.git`` and
    bare ``owner/repo``.
    """
    value = value.strip().rstrip("/")
    if value.endswith(".git"):
        value = value[:-4]
    if value.startswith("git@"):
        # git@host:owner/repo -> host/owner/repo
        value = value[4:].replace(":", "/", 1)
    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname or ""
        path = parsed.path.strip("/")
        value = f"{host}/{path}"
    return value


def classify(value: str) -> TargetType:
    """Infer the target type for a raw scope string."""
    v = value.strip().lower()
    if not v:
        raise InvalidScopeError("empty scope entry")

    if v.startswith("git@"):
        return TargetType.REPOSITORY
    if "://" in v:
        parsed = urlparse(v)
        host = parsed.hostname or ""
        path = parsed.path.strip("/")
        segments = [s for s in path.split("/") if s]
        if len(segments) >= 2 and "." in host:
            return TargetType.REPOSITORY
        return TargetType.URL

    try:
        ipaddress.ip_address(v)
        return TargetType.IP
    except ValueError:
        pass
    try:
        ipaddress.ip_network(v, strict=False)
        return TargetType.CIDR
    except ValueError:
        pass

    if "/" in v and not v.startswith("*."):
        return TargetType.REPOSITORY
    return TargetType.DOMAIN


def _looks_like_repository(value: str) -> bool:
    """True when a value without a scheme is clearly host/owner/repo shaped."""
    if "/" not in value:
        return False
    parts = value.split("/")
    return len(parts) >= 3 and "." in parts[0]


def parse_entry(value: str, entry_type: TargetType | None = None) -> ScopeEntry:
    """Parse and normalize a single scope entry."""
    kind = entry_type or classify(value)
    raw = value.strip().lower()

    if kind is TargetType.DOMAIN:
        wildcard = raw.startswith("*.")
        normalized = normalize_domain(raw)
        if not normalized:
            raise InvalidScopeError(f"cannot normalize domain {value!r}")
        if wildcard:
            normalized = "*." + normalized
        return ScopeEntry(TargetType.DOMAIN, normalized)
    if kind is TargetType.URL:
        normalized = raw.rstrip("/")
        if "://" not in normalized:
            normalized = "https://" + normalized
        return ScopeEntry(TargetType.URL, normalized)
    if kind is TargetType.REPOSITORY:
        return ScopeEntry(TargetType.REPOSITORY, _normalize_repository(raw))
    if kind is TargetType.IP or kind is TargetType.CIDR:
        ipaddress.ip_network(raw, strict=False)  # validates
        return ScopeEntry(kind, raw)
    if kind is TargetType.CLOUD_ACCOUNT:
        return ScopeEntry(TargetType.CLOUD_ACCOUNT, raw)
    raise InvalidScopeError(f"unsupported scope type {kind} for {value!r}")


def _domain_matches(entry_value: str, target: str) -> bool:
    """Match a domain entry against a target host.

    - ``example.test`` matches ``example.test`` and any subdomain.
    - ``*.example.test`` matches subdomains but not the apex.
    """
    target = normalize_domain(target)
    wildcard = entry_value.startswith("*.")
    base = entry_value[2:] if wildcard else entry_value
    if wildcard:
        return target.endswith("." + base)
    return target == base or target.endswith("." + base)


def _url_matches(entry_value: str, target: str) -> bool:
    entry_host = urlparse(entry_value).hostname or normalize_domain(entry_value)
    target_host = urlparse(target).hostname or normalize_domain(target)
    return _domain_matches(normalize_domain(entry_host or ""), target_host or target)


def _cidr_matches(entry_value: str, target: str) -> bool:
    try:
        net = ipaddress.ip_network(entry_value, strict=False)
    except ValueError:
        return False
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        return False
    return addr in net


def _repository_matches(entry_value: str, target: str) -> bool:
    a = _normalize_repository(entry_value)
    b = _normalize_repository(target)
    if a == b:
        return True
    if "/" in a and not a.startswith("http") and "." not in a.split("/")[0]:
        # bare owner/repo entry matches any host carrying that path
        return a in b.split("/", 1)[1:] or b.endswith(a)
    return False


def entry_matches(entry: ScopeEntry, target: str) -> bool:
    """Match a single normalized entry against a raw target string."""
    kind = entry.type
    if kind is TargetType.DOMAIN:
        return _domain_matches(entry.value, target)
    if kind is TargetType.IP:
        return target.strip().lower() == entry.value
    if kind is TargetType.CIDR:
        return _cidr_matches(entry.value, target)
    if kind is TargetType.URL:
        return _url_matches(entry.value, target)
    if kind is TargetType.REPOSITORY:
        return _repository_matches(entry.value, target)
    if kind is TargetType.CLOUD_ACCOUNT:
        return target.strip().lower() == entry.value
    return False


@dataclass
class MissionScope:
    """Normalized scope for a mission: inclusions + exclusions."""

    targets: list[ScopeEntry] = field(default_factory=list)
    exclusions: list[ScopeEntry] = field(default_factory=list)

    @classmethod
    def from_mission(cls, mission: dict[str, Any]) -> MissionScope:
        """Build and validate a scope from a mission document.

        Raises :class:`MissingScopeError` when there is no scope or no targets.
        """
        scope = mission.get("scope")
        if not scope or not isinstance(scope, dict):
            raise MissingScopeError("mission has no scope")

        targets = scope.get("targets") or []
        if not targets:
            raise MissingScopeError("mission scope has no targets")

        try:
            parsed_targets = [parse_entry(str(t)) for t in targets]
            parsed_exclusions = [parse_entry(str(e)) for e in (scope.get("exclusions") or [])]
        except InvalidScopeError as exc:
            raise InvalidScopeError(f"invalid mission scope: {exc}") from exc

        return cls(targets=parsed_targets, exclusions=parsed_exclusions)

    @property
    def is_empty(self) -> bool:
        return not self.targets

    def matches(self, target: str) -> bool:
        """True if *target* is included and not excluded."""
        for exclusion in self.exclusions:
            if entry_matches(exclusion, target):
                return False
        return any(entry_matches(entry, target) for entry in self.targets)

    def __contains__(self, target: str) -> bool:
        return self.matches(target)


def validate_authorization(
    mission: dict[str, Any],
    now: datetime.datetime | None = None,
) -> str | None:
    """Validate the mission authorization contract.

    Returns an error string, or ``None`` when the mission is authorized.
    """
    auth = mission.get("authorization")
    if not auth or not isinstance(auth, dict):
        return "missing-authorization"
    if not auth.get("reference"):
        return "missing-authorization-reference"
    expires = auth.get("expires")
    if expires:
        now = now or datetime.datetime.now(datetime.timezone.utc)
        try:
            if isinstance(expires, datetime.date):
                expiry = datetime.datetime.combine(
                    expires, datetime.time.min, tzinfo=datetime.timezone.utc
                )
            else:
                expiry = datetime.datetime.fromisoformat(str(expires))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            return "invalid-authorization-expiration"
        if now > expiry:
            return "authorization-expired"
    return None
