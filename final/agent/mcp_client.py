import json
import os
import sys
from pathlib import Path

from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools

SERVER_FILE = Path(__file__).resolve().parent.parent / "mcp_server" / "server.py"


def create_client():
    return MultiServerMCPClient({
        "threat_intel": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(SERVER_FILE)],
            "env": dict(os.environ),
        }
    })


async def load_tools(session):
    return await load_mcp_tools(session)


def get_text(content):
    if isinstance(content, str):
        return content
    parts = []
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(block["text"])
        elif getattr(block, "type", None) == "text":
            parts.append(block.text)
    return "\n".join(parts)


async def call_tool(session, tool_name, arguments):
    result = await session.call_tool(tool_name, arguments)
    return json.loads(get_text(result.content))
