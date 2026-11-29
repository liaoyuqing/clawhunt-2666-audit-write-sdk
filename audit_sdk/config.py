"""Configuration read strictly from environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping

from .errors import AuditConfigError

IP_SALT_ENV = "AUDIT_IP_SALT"
MIN_SALT_LENGTH = 16


def resolve_ip_salt(environ: Mapping[str, str] | None = None) -> str:
    """Return the IP digest salt, refusing to continue without a strong one.

    The salt never has a default value on purpose: a hard-coded default would
    make the digest reversible with a rainbow table, so a missing or short salt
    is a hard failure instead of a silent downgrade.
    """
    source = os.environ if environ is None else environ
    salt = source.get(IP_SALT_ENV)
    if salt is None or not salt.strip():
        raise AuditConfigError(
            f"{IP_SALT_ENV} is not set; audit rows are not written without a digest salt"
        )
    if len(salt) < MIN_SALT_LENGTH:
        raise AuditConfigError(
            f"{IP_SALT_ENV} must be at least {MIN_SALT_LENGTH} characters long"
        )
    return salt

