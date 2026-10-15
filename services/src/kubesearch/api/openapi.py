"""Generate docs/api/core-openapi.json from the running application's own schema."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ..config import Settings
from .app import Services, create_app


def build() -> dict:
    # No outside world is touched: the schema comes from the route definitions alone.
    app = create_app(Services(Settings(core_shared_secret="schema-only"), kube=None, zinc=object(), embedder=object()))  # type: ignore[arg-type]
    spec = app.openapi()
    spec["servers"] = [{"url": "/api", "description": "The core API is reached through the KubeSearch server, which authenticates the caller."}]
    spec["info"]["description"] = (
        "Alerts, findings, approvals, the assistant and report ingestion. Paths are served under /api/v1 by the Go server, "
        "which checks the caller's session or API token and forwards a signed identity. Authentication is not part of this schema."
    )
    return spec


def main() -> None:  # pragma: no cover
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/api/core-openapi.json")
    out.write_text(json.dumps(build(), indent=2, sort_keys=True) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":  # pragma: no cover
    main()
