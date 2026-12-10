"""CLI for py-rbac-guard."""

from __future__ import annotations

import argparse

import uvicorn

from . import __version__
from .app import create_app
from .core import DEFAULT_ROLES


def build_parser():
    p = argparse.ArgumentParser(
        prog="py-rbac-guard",
        description="Run a demo API guarded by roles, permissions, and tenant isolation.",
    )
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    uvicorn.run(create_app(DEFAULT_ROLES), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
