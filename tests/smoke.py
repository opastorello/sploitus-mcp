"""Smoke test: drive the sploitus_mcp server over stdio with the MCP client SDK."""

import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = [sys.executable, "-m", "sploitus_mcp.server"]


async def main() -> None:
    params = StdioServerParameters(command=SERVER[0], args=SERVER[1:])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools = await session.list_tools()
            names = [t.name for t in tools.tools]
            print(f"TOOLS ({len(names)}): {', '.join(names)}")
            expected = {"sploitus_search", "sploitus_get_exploit", "sploitus_cve_exploits", "sploitus_latest"}
            assert not (expected - set(names)), f"missing: {expected - set(names)}"

            def text(result) -> str:
                return "".join(c.text for c in result.content if c.type == "text")

            r = await session.call_tool("sploitus_search", {"params": {"query": "php2shell", "limit": 3}})
            assert not r.isError, text(r)
            print("SEARCH php2shell:", text(r)[:200].replace("\n", " | "))

            r = await session.call_tool(
                "sploitus_get_exploit",
                {"params": {"id": "C3CE8837-EF75-51F8-B5B3-C3A206A73126", "response_format": "json"}},
            )
            assert not r.isError, text(r)
            assert "PHP2SHELL" in text(r)
            print("GET_EXPLOIT: ok,", len(text(r)), "chars (full source included)")

            r = await session.call_tool("sploitus_cve_exploits", {"params": {"cve": "CVE-2026-109618"}})
            assert not r.isError, text(r)
            print("CVE_EXPLOITS CVE-2026-109618:", text(r)[:200].replace("\n", " | "))

            r = await session.call_tool("sploitus_latest", {"params": {"limit": 3}})
            assert not r.isError, text(r)
            print("LATEST:", text(r)[:200].replace("\n", " | "))

    print("SMOKE_OK")


asyncio.run(main())