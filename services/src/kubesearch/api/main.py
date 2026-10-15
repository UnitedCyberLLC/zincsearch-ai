"""ASGI entry point: `kubesearch-core`."""

from __future__ import annotations

import os

import uvicorn

from .app import create_app


def build() -> object:
    return create_app(migrate_on_start=os.environ.get("KUBESEARCH_AUTO_MIGRATE", "true").lower() != "false")


def main() -> None:  # pragma: no cover
    # Loopback by default. In a pod set KUBESEARCH_BIND=0.0.0.0 and restrict who can connect with a NetworkPolicy.
    uvicorn.run(build(), host=os.environ.get("KUBESEARCH_BIND", "127.0.0.1"), port=int(os.environ.get("KUBESEARCH_PORT", "8090")), log_level="info")


if __name__ == "__main__":  # pragma: no cover
    main()
