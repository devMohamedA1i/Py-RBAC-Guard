# py-rbac-guard

Declarative role-and-permission guard with strict tenant isolation for multi-tenant FastAPI services.

Built in Python for FastAPI and modern backend engineering—production-ready, async-friendly, and tested offline without external services.

## Problem

Role checks scattered through handlers drift over time and often forget tenant boundaries. This package centralises authorization in one testable guard with FastAPI dependencies.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Run the demo API:

```bash
py-rbac-guard --port 8080
```

3. Call it as a tenant editor:

```bash
curl -s localhost:8080/tenants/acme/documents -H 'x-user-id: ada' -H 'x-roles: editor' -H 'x-tenant-id: acme'
```

## Architecture

`RbacGuard` maps roles to permissions and evaluates direct principal permissions. `authorize` combines role, permission, and tenant checks. Admins and `tenant:*` holders may cross tenants; everyone else must match the resource tenant. `make_guard_dependency` adapts the guard to FastAPI path parameters.

## Usage

```python
from py_rbac_guard import Principal, RbacGuard

guard = RbacGuard({"editor": {"read", "write"}})
ada = Principal("ada", ("editor",), "acme")
guard.authorize(ada, permission="write", tenant_id="acme")
```

CLI flags: `--host` and `--port`. The demo reads `x-user-id`, `x-roles`, and `x-tenant-id` headers; replace `current_principal` with your authentication provider in production.

## License

Apache-2.0. See [LICENSE](LICENSE).
