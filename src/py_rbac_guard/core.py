"""Declarative role, permission, and tenant guard."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    roles: tuple[str, ...] = ()
    tenant_id: str = "default"
    permissions: tuple[str, ...] = ()

    def with_role(self, role):
        return Principal(
            self.subject,
            tuple(dict.fromkeys((*self.roles, role))),
            self.tenant_id,
            self.permissions,
        )


class PermissionDenied(PermissionError):
    def __init__(self, message, principal=None, permission=None):
        super().__init__(message)
        self.principal = principal
        self.permission = permission


class RbacGuard:
    def __init__(self, role_permissions=None):
        self.role_permissions = {
            role: set(perms) for role, perms in (role_permissions or {}).items()
        }

    def grant(self, role, permission):
        self.role_permissions.setdefault(role, set()).add(permission)

    def permissions_for(self, principal):
        granted = set(principal.permissions)
        for role in principal.roles:
            granted.update(self.role_permissions.get(role, set()))
        return granted

    def has_role(self, principal, role):
        return role in principal.roles

    def has_permission(self, principal, permission):
        if permission in principal.permissions:
            return True
        return any(permission in self.role_permissions.get(role, set()) for role in principal.roles)

    def require_role(self, principal, role):
        if not self.has_role(principal, role):
            raise PermissionDenied(f"role required: {role}", principal, None)
        return True

    def require_permission(self, principal, permission):
        if not self.has_permission(principal, permission):
            raise PermissionDenied(f"permission required: {permission}", principal, permission)
        return True

    def require_tenant_access(self, principal, tenant_id):
        if tenant_id is None:
            return True
        if str(tenant_id) == principal.tenant_id:
            return True
        if self.has_role(principal, "admin") or self.has_permission(principal, "tenant:*"):
            return True
        raise PermissionDenied("tenant isolation violation", principal, "tenant:access")

    def authorize(self, principal, permission=None, role=None, tenant_id=None):
        if role is not None:
            self.require_role(principal, role)
        if permission is not None:
            self.require_permission(principal, permission)
        self.require_tenant_access(principal, tenant_id)
        return True


DEFAULT_ROLES = {
    "viewer": {"read"},
    "editor": {"read", "write"},
    "admin": {"read", "write", "delete", "tenant:*"},
}
