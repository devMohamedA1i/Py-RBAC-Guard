import pytest
from fastapi.testclient import TestClient

from py_rbac_guard import PermissionDenied, Principal, RbacGuard, create_app
from py_rbac_guard.cli import build_parser
from py_rbac_guard.core import DEFAULT_ROLES


@pytest.fixture
def guard():
    return RbacGuard(DEFAULT_ROLES)


def test_role_permissions(guard):
    editor = Principal("ada", ("editor",), "acme")
    assert guard.has_permission(editor, "write")
    assert not guard.has_permission(editor, "delete")
    with pytest.raises(PermissionDenied):
        guard.require_role(editor, "admin")


def test_direct_permission(guard):
    user = Principal("ada", (), "acme", ("reports:export",))
    assert guard.has_permission(user, "reports:export")


def test_tenant_isolation(guard):
    viewer = Principal("ada", ("viewer",), "acme")
    admin = Principal("root", ("admin",), "platform")
    assert guard.require_tenant_access(viewer, "acme")
    with pytest.raises(PermissionDenied):
        guard.require_tenant_access(viewer, "other")
    assert guard.require_tenant_access(admin, "other")


def test_api_requires_auth_and_role():
    app = create_app(DEFAULT_ROLES)
    with TestClient(app) as client:
        assert client.get("/tenants/acme/documents").status_code == 401
        viewer = {"x-user-id": "ada", "x-roles": "viewer", "x-tenant-id": "acme"}
        assert client.get("/tenants/acme/documents", headers=viewer).status_code == 200
        assert (
            client.post("/tenants/acme/documents", json={"t": 1}, headers=viewer).status_code == 403
        )
        wrong_tenant = {"x-user-id": "ada", "x-roles": "viewer", "x-tenant-id": "other"}
        assert client.get("/tenants/acme/documents", headers=wrong_tenant).status_code == 403


def test_cli_defaults():
    args = build_parser().parse_args([])
    assert args.port == 8080
