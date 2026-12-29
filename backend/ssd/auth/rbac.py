"""Roles and permissions. The service layer is the only place these are checked."""
from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    USER = "user"
    PRIVILEGED_USER = "privileged_user"
    ADMIN = "administrator"
    AUDITOR = "auditor"


class Permission(str, Enum):
    CREATE_SECRET = "create_secret"
    REQUEST_SECRET = "request_secret"
    APPROVE_REQUEST = "approve_request"
    VIEW_OWN = "view_own"
    REVOKE_OWN = "revoke_own"
    SHARE_FILES = "share_files"
    RECEIVE_FILES = "receive_files"
    MANAGE_KEYS = "manage_keys"
    VIEW_AUDIT = "view_audit"
    EXPORT_AUDIT = "export_audit"
    GRANT_ACCESS = "grant_access"
    REVOKE_USER_ACCESS = "revoke_user_access"
    VIEW_SECURITY = "view_security"
    MANAGE_NETWORKS = "manage_networks"
    VIEW_ROLES = "view_roles"


_USER = frozenset({
    Permission.CREATE_SECRET, Permission.REQUEST_SECRET, Permission.APPROVE_REQUEST,
    Permission.VIEW_OWN, Permission.REVOKE_OWN, Permission.SHARE_FILES,
    Permission.RECEIVE_FILES, Permission.MANAGE_KEYS,
})

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.USER: _USER,
    Role.PRIVILEGED_USER: _USER,
    # Administrators manage access and read audit. They keep ordinary user rights so they can
    # use the product, but they never get an approval/decrypt bypass on other people's secrets.
    Role.ADMIN: _USER | frozenset({
        Permission.VIEW_AUDIT, Permission.EXPORT_AUDIT, Permission.GRANT_ACCESS,
        Permission.REVOKE_USER_ACCESS, Permission.VIEW_SECURITY, Permission.VIEW_ROLES,
        Permission.MANAGE_NETWORKS,
    }),
    # Auditors are strictly read-only and never decrypt anything.
    Role.AUDITOR: frozenset({Permission.VIEW_AUDIT, Permission.EXPORT_AUDIT, Permission.VIEW_ROLES}),
}

PORTAL_ROLES = frozenset({Role.USER, Role.ADMIN, Role.AUDITOR})
ROLE_LABELS = {Role.USER: "User", Role.PRIVILEGED_USER: "Privileged user",
               Role.ADMIN: "Administrator", Role.AUDITOR: "Auditor"}


def parse_role(value: str) -> Role:
    try:
        return Role(value)
    except ValueError as exc:
        raise ValueError("unknown role") from exc


def permissions_for(roles: list[Role] | tuple[Role, ...] | frozenset[Role]) -> frozenset[Permission]:
    out: set[Permission] = set()
    for r in roles:
        out |= ROLE_PERMISSIONS.get(r, frozenset())
    return frozenset(out)


def has_permission(roles, permission: Permission) -> bool:
    return permission in permissions_for(roles)
