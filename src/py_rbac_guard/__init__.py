"""Declarative FastAPI RBAC and tenant isolation guard."""

from .app import create_app, current_principal, make_guard_dependency
from .core import PermissionDenied, Principal, RbacGuard

__version__ = "0.1.0"
__all__ = [
    "PermissionDenied",
    "Principal",
    "RbacGuard",
    "create_app",
    "current_principal",
    "make_guard_dependency",
]
