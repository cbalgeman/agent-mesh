"""Experimental D043 coordination transport over an already-bound work facade.

This is intentionally not an installed entrypoint. The embedding integration owns
the trusted host, session handshake, grant, and ``MCPWorkTools`` lifetime.
"""

from __future__ import annotations

import json
from typing import Any

from agent_mesh.core.mcp_work_tools import MCPWorkTools
from agent_mesh.mcp_coordination_asset import ASSET


_IMPLEMENTED = {
    "mesh_identity_status": "identity_status",
    "mesh_search": "search",
    "mesh_read": "read",
    "mesh_work_context": "work_context",
    "mesh_changes": "changes",
    "mesh_work_outcomes": "work_outcomes",
    "mesh_review_gate": "review_gate",
    "mesh_review_flag": "review_flag",
    "mesh_preflight": "preflight",
    "mesh_ruling_authority": "ruling_authority",
    "mesh_ruling_record": "ruling_record",
    "mesh_ruling_revise": "ruling_revise",
    "mesh_ruling_withdraw": "ruling_withdraw",
    "mesh_work_create": "work_create",
    "mesh_work_update": "work_update",
    "mesh_work_refer": "work_refer",
    "mesh_operation_status": "operation_status",
    "mesh_request_create": "request_create",
    "mesh_request_update": "request_update",
    "mesh_response_record": "response_record",
    "mesh_decision_propose": "decision_propose",
    "mesh_decision_revise": "decision_revise",
    "mesh_handoff_save": "handoff_save",
    "mesh_handoff_resume": "handoff_resume",
    "mesh_human_action_context": "human_action_context",
    "mesh_human_action_create": "human_action_create",
    "mesh_human_action_revise": "human_action_revise",
    "mesh_human_action_withdraw": "human_action_withdraw",
    "mesh_human_action_reopen": "human_action_reopen",
    "mesh_human_action_curate": "human_action_curate",
}


def create_server(tools: MCPWorkTools) -> Any:
    """Build a closed-schema MCP server; no tool input can select authority."""
    if not isinstance(tools, MCPWorkTools):
        raise TypeError("trusted MCPWorkTools required")

    try:
        from jsonschema import Draft202012Validator
        from mcp import types
        from mcp.server.lowlevel import Server
    except ModuleNotFoundError as exc:
        raise RuntimeError("MCP SDK and jsonschema are required") from exc

    entries = {item["name"]: item for item in ASSET["tools"]}
    definitions = {}
    for name in _IMPLEMENTED:
        if not callable(getattr(tools, _IMPLEMENTED[name], None)):
            raise RuntimeError("implemented tool unavailable")
        entry = entries[name]
        schema = entry["inputSchema"]
        Draft202012Validator.check_schema(schema)
        output_schema = entry["outputSchema"]
        Draft202012Validator.check_schema(output_schema)
        definitions[name] = (entry, Draft202012Validator(schema),
                             Draft202012Validator(output_schema))

    async def list_tools(_context, _params):
        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=definitions[name][0]["description"],
                       inputSchema=definitions[name][0]["inputSchema"],
                       annotations=types.ToolAnnotations(
                           **definitions[name][0]["annotations"]))
            for name in _IMPLEMENTED
        ])

    async def call_tool(_context, params):
        if params.name not in definitions:
            return types.CallToolResult(
                content=[types.TextContent(text="unsupported_tool")], isError=True)
        request = params.arguments
        if type(request) is not dict or not definitions[params.name][1].is_valid(request):
            return types.CallToolResult(
                content=[types.TextContent(text="invalid_input")], isError=True)
        result = getattr(tools, _IMPLEMENTED[params.name])(request)
        if not definitions[params.name][2].is_valid(result):
            return types.CallToolResult(
                content=[types.TextContent(text="invalid_output")], isError=True)
        return types.CallToolResult(
            content=[types.TextContent(text=json.dumps(result, sort_keys=True))],
            structuredContent=result,
            isError=result["status"] not in {"complete", "incomplete"},
        )

    return Server("agent-mesh-coordination-experimental",
                  on_list_tools=list_tools, on_call_tool=call_tool)


async def run_stdio(server: Any) -> None:
    """Run an explicitly constructed server without configuring a public command."""
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream,
                         server.create_initialization_options())
