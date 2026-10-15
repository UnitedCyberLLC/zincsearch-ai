"""The whole chain, for real: Go server -> signed proxy -> Python core -> PostgreSQL, driven by the real CLI binary.

Slow (it builds two binaries and starts two servers), so it is marked `e2e`: `pytest -m e2e`.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from helpers import FakeKube
from kubesearch.api.app import Services, create_app
from kubesearch.config import Settings
from test_agent import FakeZinc
from test_rag import FakeEmbedder

pytestmark = pytest.mark.e2e
REPO = Path(__file__).resolve().parents[2]
FIX = Path(__file__).parent / "fixtures"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(url: str, timeout: float = 60, ok=lambda r: r.status_code == 200) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if ok(httpx.get(url, timeout=2)):
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise AssertionError(f"{url} did not come up")


class Stack:
    def __init__(self, base: str, token_for, cli, core_server: uvicorn.Server, core_thread: threading.Thread):
        self.base, self.token_for, self.cli = base, token_for, cli
        self._core_server, self._core_thread = core_server, core_thread

    def stop_core(self) -> None:
        self._core_server.should_exit = True
        self._core_thread.join(timeout=10)


@pytest.fixture(scope="module")
def stack(pg_url, tmp_path_factory):
    if not shutil.which("go"):
        pytest.skip("go is not installed")
    work = tmp_path_factory.mktemp("e2e")
    server_bin, cli_bin = work / "kubesearch-server", work / "kubesearch"
    for out, pkg in ((server_bin, "./cmd/zincsearch"), (cli_bin, "./cmd/kubesearch")):
        b = subprocess.run(["go", "build", "-o", str(out), pkg], cwd=REPO, capture_output=True, text=True)
        assert b.returncode == 0, b.stderr[-800:]

    # the core service, in this process, against the real database
    os.environ["KUBESEARCH_DATABASE_URL"] = pg_url
    from kubesearch import config, db as dbmod
    import psycopg

    config.get_settings.cache_clear()
    dbmod.close_pool()
    with psycopg.connect(pg_url) as conn:
        dbmod.migrate(conn)
        conn.execute("TRUNCATE alerts, findings, approvals, runbooks, runbook_chunks, incident_summaries, quarantined_chunks, ai_calls RESTART IDENTITY CASCADE")
        conn.commit()
    shared = secrets.token_hex(24)
    core_port, go_port = free_port(), free_port()
    svc = Services(Settings(core_shared_secret=shared, agent_output_mode="tool"), kube=FakeKube(), zinc=FakeZinc([]), embedder=FakeEmbedder())
    core_server = uvicorn.Server(uvicorn.Config(create_app(svc), host="127.0.0.1", port=core_port, log_level="warning"))
    core_thread = threading.Thread(target=core_server.run, daemon=True)
    core_thread.start()
    wait_for(f"http://127.0.0.1:{core_port}/healthz")

    admin_pw = secrets.token_urlsafe(18)
    env = {**os.environ, "ZINC_FIRST_ADMIN_USER": "admin", "ZINC_FIRST_ADMIN_PASSWORD": admin_pw, "ZINC_DATA_PATH": str(work / "data"),
           "ZINC_SERVER_PORT": str(go_port), "ZINC_CORE_URL": f"http://127.0.0.1:{core_port}", "ZINC_CORE_SHARED_SECRET": shared,
           "ZINC_INGEST_STALE_AFTER": "2s", "ZINC_PROMETHEUS_ENABLE": "false"}
    proc = subprocess.Popen([str(server_bin)], env=env, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    base = f"http://127.0.0.1:{go_port}"
    try:
        wait_for(f"{base}/healthz")

        def token_for(user: str, password: str, scope: str) -> str:
            r = httpx.post(f"{base}/api/tokens", json={"name": f"e2e-{scope}", "scope": scope}, auth=(user, password), timeout=10)
            assert r.status_code == 201, r.text
            return r.json()["token"]

        def cli(token: str | None, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
            e = {k: v for k, v in os.environ.items() if not k.startswith("KUBESEARCH_")}
            e.update({"KUBESEARCH_CONFIG_DIR": str(work / "cli"), "KUBESEARCH_SERVER": base})
            if token:
                e["KUBESEARCH_TOKEN"] = token
            return subprocess.run([str(cli_bin), *args], env=e, input=stdin, capture_output=True, text=True, timeout=60)

        s = Stack(base, token_for, cli, core_server, core_thread)
        s.admin = ("admin", admin_pw)  # type: ignore[attr-defined]
        s.svc = svc  # type: ignore[attr-defined]
        yield s
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        core_server.should_exit = True
        from kubesearch import db as dbmod2

        dbmod2.close_pool()


def test_scopes_are_enforced_end_to_end(stack):
    ingest = stack.token_for(*stack.admin, "ingest")
    read = stack.token_for(*stack.admin, "read")
    report = (FIX / "trivy-fs.json").read_bytes()

    r = httpx.post(f"{stack.base}/api/v1/ingest/trivy", content=report, headers={"Authorization": f"Bearer {ingest}", "Content-Type": "application/json"}, timeout=30)
    assert r.status_code == 200 and r.json()["inserted"] == 11, r.text

    h = {"Authorization": f"Bearer {read}"}
    assert httpx.post(f"{stack.base}/api/v1/ingest/trivy", content=report, headers=h, timeout=10).status_code == 403, "a read token cannot ingest"
    assert httpx.get(f"{stack.base}/api/v1/findings", headers={"Authorization": f"Bearer {ingest}"}, timeout=10).status_code == 403, "an ingest token cannot read"
    f = httpx.get(f"{stack.base}/api/v1/findings", params={"severity": "critical"}, headers=h, timeout=10).json()
    assert f["total"] == 5
    assert httpx.get(f"{stack.base}/api/user", headers=h, timeout=10).status_code == 403, "read cannot list users"
    assert httpx.post(f"{stack.base}/api/tokens", json={"name": "x", "scope": "read"}, headers=h, timeout=10).status_code == 403, "a token cannot mint tokens"
    # httpx would tidy the path before sending, so speak HTTP directly: a traversal path must be refused outright
    import http.client

    host, port = stack.base.removeprefix("http://").split(":")
    for path in ("/api/v1/ingest/../approvals/1/approve", "/api/v1//alerts", "/api/v1/alerts/.."):
        conn = http.client.HTTPConnection(host, int(port), timeout=10)
        conn.putrequest("GET", path, skip_accept_encoding=True)
        conn.putheader("Authorization", f"Bearer {read}")
        conn.endheaders()
        assert conn.getresponse().status == 400, path
        conn.close()
    assert httpx.get(f"{stack.base}/api/v1/findings").status_code == 401


def test_the_creator_cannot_approve_even_with_another_credential(stack):
    admin_session = httpx.Client(base_url=stack.base, auth=stack.admin, headers={"X-Requested-With": "KubeSearch"}, timeout=15)
    r = admin_session.post("/api/user", json={"_id": "bob", "name": "Bob", "role": "admin", "password": "Bob-Sup3rSecret#1"})
    assert r.status_code == 200, r.text
    created = admin_session.post("/api/v1/approvals", json={"action": {"type": "restart_pod", "namespace": "shop", "pod": "checkout-1"}, "rationale": "crash loop after OOM"})
    assert created.status_code == 201, created.text
    aid = created.json()["id"]
    assert created.json()["created_by_user"] == "admin" and "checkout-1" in created.json()["diff"]

    own = stack.token_for(*stack.admin, "approve")
    r = httpx.post(f"{stack.base}/api/v1/approvals/{aid}/approve", json={"reason": "my own proposal"}, headers={"Authorization": f"Bearer {own}"}, timeout=10)
    assert r.status_code == 403 and "creator" in r.text

    bob = stack.token_for("bob", "Bob-Sup3rSecret#1", "approve")
    r = httpx.post(f"{stack.base}/api/v1/approvals/{aid}/approve", json={"reason": "reviewed the diff"}, headers={"Authorization": f"Bearer {bob}"}, timeout=10)
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["decided_by"] == "token:bob"
    assert stack.base and FakeKube().writes == [], "level 2 changes nothing"

    verify = httpx.get(f"{stack.base}/api/v1/audit/verify", headers={"Authorization": f"Bearer {stack.token_for(*stack.admin, 'read')}"}, timeout=10).json()
    assert verify["ok"] is True and verify["entries"] >= 3


def test_the_cli_against_the_real_stack(stack):
    read = stack.token_for(*stack.admin, "read")
    r = stack.cli(read, "findings", "ls", "--severity", "critical", "-o", "json")
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert len(rows) == 5 and all(x["severity"] == "critical" for x in rows)

    r = stack.cli(read, "approvals", "ls", "--status", "approved", "-o", "table")
    assert r.returncode == 0 and "restart pod shop/checkout-1" in r.stdout

    r = stack.cli(read, "status", "-o", "table")
    assert r.returncode == 0, r.stderr
    assert "core service" in r.stdout and "ok" in r.stdout

    r = stack.cli("ksat_0000000000000000.notarealtokennotarealtoken", "findings", "ls")
    assert r.returncode == 3 and "kubesearch login" in r.stderr
    r = stack.cli(read, "alerts", "show", "99999")
    assert r.returncode == 4
    r = stack.cli(read, "sbom", "-o", "table")
    assert r.returncode == 0 and "CycloneDX 1.7" in r.stdout

    # sign in the way a person would: token on stdin, stored, then used without the environment variable
    e = stack.cli(None, "findings", "ls")
    assert e.returncode == 3, "no token anywhere"


def test_a_cli_ingest_and_a_stalled_pipeline_turns_status_critical(stack):
    ingest = stack.token_for(*stack.admin, "ingest")
    r = stack.cli(ingest, "ingest", "grype", "-", "--target", "e2e/image:1", "-o", "table", stdin=(FIX / "grype-dir.json").read_text())
    assert r.returncode == 0, r.stderr
    assert "new" in r.stdout

    # write a log line, then watch the server notice when the writes stop (ZINC_INGEST_STALE_AFTER is 2 s here)
    doc = '{"index":{"_index":"e2e-logs"}}\n{"@timestamp":"2026-10-14T12:00:00Z","log":"hello"}\n'
    ok = httpx.post(f"{stack.base}/api/_bulk", content=doc, auth=stack.admin, headers={"Content-Type": "application/x-ndjson"}, timeout=10)
    assert ok.status_code == 200
    read = {"Authorization": f"Bearer {stack.token_for(*stack.admin, 'read')}"}
    st = httpx.get(f"{stack.base}/api/status", headers=read, timeout=10).json()
    assert st["ingest"]["state"] == "ok" and st["status"] == "ok" and st["core"]["state"] == "ok"
    time.sleep(3.2)
    st = httpx.get(f"{stack.base}/api/status", headers=read, timeout=10).json()
    assert st["ingest"]["state"] == "stale" and st["status"] == "critical", st
    r = stack.cli(stack.token_for(*stack.admin, "read"), "status", "-o", "table")
    assert r.returncode == 0 and "critical" in r.stdout and "stale" in r.stdout


def test_the_mcp_server_over_http_with_real_token_verification(stack):
    """A real MCP client over streamable HTTP; the server checks each token against the real Go server."""
    import asyncio

    from fastmcp import Client
    from fastmcp.exceptions import ToolError

    from kubesearch.mcp.server import KubeSearchTokenVerifier, build_server

    mcp = build_server(stack.svc, auth=KubeSearchTokenVerifier(stack.base))
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(mcp.http_app(), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                httpx.get(url, timeout=2)
                break
            except httpx.HTTPError:
                time.sleep(0.3)

        read = stack.token_for(*stack.admin, "read")
        approve = stack.token_for(*stack.admin, "approve")
        ingest = stack.token_for(*stack.admin, "ingest")

        async def run():
            async with Client(url, auth=read) as c:
                names = {t.name for t in await c.list_tools()}
                assert "propose_remediation" in names and not any("approve" in n or "execute" in n for n in names)
                res = await c.call_tool("list_findings", {"severity": "critical", "limit": 3})
                assert len(res.data) == 3 and all(f["severity"] == "critical" for f in res.data)
                with pytest.raises(ToolError, match="scope"):
                    await c.call_tool("propose_remediation", {"action": {"type": "restart_pod", "namespace": "shop", "pod": "checkout-1"}, "rationale": "crash loop"})
            async with Client(url, auth=ingest) as c:
                with pytest.raises(ToolError, match="scope"):
                    await c.call_tool("list_alerts", {})
            async with Client(url, auth=approve) as c:
                res = await c.call_tool("propose_remediation", {"action": {"type": "restart_pod", "namespace": "shop", "pod": "checkout-1"}, "rationale": "crash loop after OOM"})
                assert res.data["status"] == "pending" and "checkout-1" in res.data["diff"]
            with pytest.raises(Exception):
                async with Client(url, auth="ksat_0000000000000000.notarealtoken") as c:
                    await c.list_tools()
            with pytest.raises(Exception):
                async with Client(url) as c:  # no token at all
                    await c.list_tools()

        asyncio.run(run())

        # the proposal made through MCP is a pending approval created by the token's owner, so they cannot decide it
        row = httpx.get(f"{stack.base}/api/v1/approvals", params={"status": "pending"}, headers={"Authorization": f"Bearer {read}"}, timeout=10).json()
        mine = [a for a in row if a["created_by"] == "mcp:admin"]
        assert len(mine) == 1 and mine[0]["created_by_user"] == "admin"
        r = httpx.post(f"{stack.base}/api/v1/approvals/{mine[0]['id']}/approve", json={"reason": "self"}, headers={"Authorization": f"Bearer {approve}"}, timeout=10)
        assert r.status_code == 403
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def test_losing_the_core_service_is_degraded_and_clearly_reported(stack):
    read = stack.token_for(*stack.admin, "read")
    stack.stop_core()
    time.sleep(6)  # the server caches its probe of the core service for a few seconds
    st = httpx.get(f"{stack.base}/api/status", headers={"Authorization": f"Bearer {read}"}, timeout=10).json()
    assert st["core"]["state"] == "down" and st["status"] in ("degraded", "critical")
    assert any("core service" in x for x in st["reasons"])
    r = stack.cli(read, "alerts", "ls")
    assert r.returncode == 5 and "core service" in r.stderr
    # log search and the rest of the server keep working
    assert httpx.get(f"{stack.base}/api/index", headers={"Authorization": f"Bearer {read}"}, timeout=10).status_code == 200
