"""
Transport glue between soc.mcp_server.core and the `mcp` SDK (1.x and 2.x).

    stdio  - for Claude Desktop / Claude Code / any local MCP client
    http   - Streamable HTTP at /mcp (plus an unauthenticated /healthz), for
             running next to a Wazuh stack in Docker or on another host.

HTTP auth: a static bearer token (SOC_MCP_TOKEN). Binding to anything other
than loopback without a token is refused - the server can drive a Wazuh
manager, so it must never be open on a network by accident.
"""

from __future__ import annotations

import contextlib
import hmac
import ipaddress
import logging
from typing import Any

import anyio

from soc.mcp_server.core import INSTRUCTIONS, SERVER_NAME, CallOutcome, SocMCPCore, ToolSpec

log = logging.getLogger("soc.mcp")

_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


def is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _version() -> str:
    try:
        from pathlib import Path

        return (Path(__file__).resolve().parents[2] / "VERSION").read_text().strip()
    except OSError:
        return "0"


def _sdk_major() -> int:
    from importlib.metadata import version

    try:
        return int(version("mcp").split(".")[0])
    except Exception:  # noqa: BLE001
        return 1


# --------------------------------------------------------------------------- #
def _tool_obj(spec: ToolSpec) -> Any:
    from mcp import types

    # camelCase keys validate on both SDK lines (1.x fields are camelCase; 2.x
    # models accept their camelCase aliases).
    return types.Tool.model_validate(
        {
            "name": spec.name,
            "title": spec.title or None,
            "description": spec.description,
            "inputSchema": spec.input_schema,
            "annotations": {
                "title": spec.title or None,
                "readOnlyHint": spec.read_only,
                "destructiveHint": spec.destructive,
                "openWorldHint": False,
            },
        }
    )


def _result_obj(out: CallOutcome) -> Any:
    from mcp import types

    return types.CallToolResult.model_validate(
        {"content": [{"type": "text", "text": out.text}], "isError": bool(out.is_error)}
    )


async def _call(core: SocMCPCore, name: str, arguments: dict[str, Any] | None) -> CallOutcome:
    # Tools do blocking HTTP against Wazuh - keep the event loop free.
    return await anyio.to_thread.run_sync(core.call_tool, name, arguments or {})


def build_server(core: SocMCPCore | None = None) -> Any:
    """A low-level `mcp` Server wired to the core, on whichever SDK is installed."""
    from mcp import types
    from mcp.server.lowlevel import Server

    core = core or SocMCPCore()

    if _sdk_major() >= 2:

        async def on_list_tools(_ctx: Any, _params: Any) -> Any:
            return types.ListToolsResult(tools=[_tool_obj(s) for s in core.list_tools()])

        async def on_call_tool(_ctx: Any, params: Any) -> Any:
            return _result_obj(await _call(core, params.name, params.arguments))

        return Server(
            SERVER_NAME,
            version=_version(),
            instructions=INSTRUCTIONS,
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
        )

    # ---- mcp 1.x: decorator API ------------------------------------------ #
    server = Server(SERVER_NAME, version=_version(), instructions=INSTRUCTIONS)

    @server.list_tools()
    async def _list_tools() -> list[Any]:
        return [_tool_obj(s) for s in core.list_tools()]

    try:
        decorator = server.call_tool(validate_input=False)
    except TypeError:  # older 1.x without the kwarg
        decorator = server.call_tool()

    @decorator
    async def _call_tool(name: str, arguments: dict[str, Any] | None) -> Any:
        out = await _call(core, name, arguments)
        if out.is_error:
            # 1.x turns a raised exception into an isError result.
            raise RuntimeError(out.text)
        return [types.TextContent(type="text", text=out.text)]

    return server


# --------------------------------------------------------------------------- #
async def run_stdio(core: SocMCPCore | None = None) -> None:
    from mcp.server.stdio import stdio_server

    server = build_server(core)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


class BearerAuth:
    """Pure-ASGI bearer-token gate. /healthz stays open for container probes."""

    def __init__(self, app: Any, token: str | None):
        self.app = app
        self.token = token or ""

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not self.token or scope.get("path") == "/healthz":
            await self.app(scope, receive, send)
            return
        supplied = ""
        for k, v in scope.get("headers") or []:
            if k == b"authorization":
                val = v.decode("latin-1")
                if val.lower().startswith("bearer "):
                    supplied = val[7:].strip()
                break
        if supplied and hmac.compare_digest(supplied, self.token):
            await self.app(scope, receive, send)
            return
        body = b'{"error":"unauthorized - send Authorization: Bearer <SOC_MCP_TOKEN>"}'
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b"Bearer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def build_http_app(
    core: SocMCPCore | None = None,
    *,
    host: str = "127.0.0.1",
    token: str | None = None,
    allowed_hosts: list[str] | None = None,
) -> Any:
    """Starlette app: POST/GET/DELETE /mcp (Streamable HTTP) + GET /healthz."""
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    if not token and not is_loopback(host):
        raise SystemExit(
            f"Refusing to serve MCP over HTTP on {host} without SOC_MCP_TOKEN: this "
            "server can change your Wazuh manager. Set SOC_MCP_TOKEN (or bind 127.0.0.1)."
        )

    security = None
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        if allowed_hosts:
            security = TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=allowed_hosts,
                allowed_origins=[f"http://{h}" for h in allowed_hosts]
                + [f"https://{h}" for h in allowed_hosts],
            )
        elif is_loopback(host):
            security = TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
                allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
            )
        # Non-loopback without an allow-list: the bearer token is the gate
        # (DNS-rebinding attacks can't supply it).
    except ImportError:  # very old 1.x
        pass

    kwargs: dict[str, Any] = {"app": build_server(core), "json_response": False}
    if security is not None:
        kwargs["security_settings"] = security
    manager = StreamableHTTPSessionManager(**kwargs)

    class _MCPEndpoint:
        # A class instance (not a function) so Starlette's Route treats it as a
        # raw ASGI app - and serves /mcp exactly, without a slash redirect.
        async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
            await manager.handle_request(scope, receive, send)

    async def healthz(_request: Any) -> Any:
        return JSONResponse({"status": "ok", "server": SERVER_NAME, "version": _version()})

    @contextlib.asynccontextmanager
    async def lifespan(_app: Any):
        async with manager.run():
            yield

    app = Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/mcp", endpoint=_MCPEndpoint()),
        ],
        lifespan=lifespan,
    )
    return BearerAuth(app, token)


def run_http(
    core: SocMCPCore | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    token: str | None = None,
    allowed_hosts: list[str] | None = None,
) -> None:
    import uvicorn

    app = build_http_app(core, host=host, token=token, allowed_hosts=allowed_hosts)
    log.info("SOC MCP server (streamable HTTP) on http://%s:%s/mcp", host, port)
    uvicorn.run(app, host=host, port=port, log_level="info")
