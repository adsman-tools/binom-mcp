"""Dispatch MCP tools with sanitized errors."""

import json
import logging
import re
from typing import get_args

from mcp import types
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import ValidationError
from pydantic_core import ErrorType

logger = logging.getLogger(__name__)
VALIDATION_TYPES = frozenset(get_args(ErrorType))


class PublicToolError(ToolError):
    def __init__(self, code):
        prefix = code.split(";", 1)[0] if isinstance(code, str) else ""
        self.public_code = prefix if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", prefix) else "internal_error"
        super().__init__(self.public_code)


def failure(code, **details):
    return types.CallToolResult(isError=True, content=[types.TextContent(
        type="text", text=json.dumps({"code": code, **details}, separators=(",", ":")))])


class PrivateFastMCP(FastMCP):
    def keep_tools(self, names):
        for tool in self._tool_manager.list_tools():
            if tool.name not in names:
                self.remove_tool(tool.name)

    def registered_tool_count(self):
        return len(self._tool_manager.list_tools())

    def _setup_handlers(self):
        super()._setup_handlers()
        handler = self._mcp_server.request_handlers[types.CallToolRequest]

        async def known_tool(request):
            if request.params.name not in {tool.name for tool in await self.list_tools()}:
                return types.ServerResult(failure("unknown_tool"))
            return await handler(request)

        self._mcp_server.request_handlers[types.CallToolRequest] = known_tool

    async def call_tool(self, name, arguments):
        try:
            return await super().call_tool(name, arguments)
        except Exception as error:
            seen = set()
            while error is not None and id(error) not in seen and len(seen) < 12:
                seen.add(id(error))
                if isinstance(error, PublicToolError):
                    return failure(error.public_code)
                if isinstance(error, ValidationError):
                    tool = next((tool for tool in await self.list_tools() if tool.name == name), None)
                    declared = set(tool.inputSchema.get("properties", {})) if tool else set()
                    errors = error.errors(include_input=False, include_context=False, include_url=False)
                    fields = {item["loc"][0] for item in errors if item["loc"] and item["loc"][0] in declared}
                    kinds = {item["type"] for item in errors if item["type"] in VALIDATION_TYPES}
                    return failure("invalid_request", fields=sorted(fields)[:8], types=sorted(kinds)[:8])
                error = error.__cause__
            logger.error("MCP tool execution failed")
            return failure("tool_execution_failed")
