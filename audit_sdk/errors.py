"""Typed errors raised by the audit write SDK."""

from __future__ import annotations


class AuditError(Exception):
    """Base class for every failure raised by this SDK."""


class AuditConfigError(AuditError):
    """Raised when mandatory configuration is missing or too weak to be safe."""


class AuditContextError(AuditError):
    """Raised when a record is written without a bound request context or transaction."""


class AuditWhitelistError(AuditError):
    """Raised when the configured field whitelist is empty or malformed."""

