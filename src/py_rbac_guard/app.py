"""FastAPI dependencies backed by RbacGuard."""

from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException, Request

from .core import PermissionDenied, Principal, RbacGuard


def current_principal(
    x_user_id: str | None = Header(default=None),
    x_roles: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
):
    if not x_user_id:
        raise HTTPException(status_code=401, detail="authenticated principal required")
    roles = tuple(r.strip() for r in (x_roles or "").split(",") if r.strip())
    return Principal(x_user_id, roles, x_tenant_id or "default")


def make_guard_dependency(guard, permission=None, role=None, tenant_param="tenant_id"):
    async def dependency(request: Request, principal: Principal = Depends(current_principal)):  # noqa: B008
        tenant_id = request.path_params.get(tenant_param)
        try:
            guard.authorize(principal, permission=permission, role=role, tenant_id=tenant_id)
        except PermissionDenied as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        request.state.principal = principal
        return principal

    return dependency


def create_app(role_permissions=None):
    guard = RbacGuard(role_permissions)
    app = FastAPI(title="py-rbac-guard demo", version="0.1.0")
    app.state.guard = guard
    read_guard = make_guard_dependency(guard, permission="read")
    write_guard = make_guard_dependency(guard, permission="write")
    documents = {}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/tenants/{tenant_id}/documents")
    async def list_documents(tenant_id: str, principal: Principal = Depends(read_guard)):  # noqa: B008
        return {"tenant": tenant_id, "documents": documents.get(tenant_id, [])}

    @app.post("/tenants/{tenant_id}/documents")
    async def create_document(
        tenant_id: str,
        payload: dict,
        principal: Principal = Depends(write_guard),  # noqa: B008
    ):
        documents.setdefault(tenant_id, []).append(payload)
        return {"tenant": tenant_id, "document": payload}

    return app
