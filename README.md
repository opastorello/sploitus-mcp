# sploitus-mcp

MCP server for [Sploitus](https://sploitus.com), the exploit and hacktool
search engine. It uses the same JSON endpoint the web UI calls (`POST
/search`), which works anonymously; the partner API at `/api/v1/*` needs a
bearer token that is not publicly issued yet.

## Tools

| Tool | What it does |
|---|---|
| `sploitus_search` | Full-text search of exploits or tools (Lucene syntax, sort, pagination) |
| `sploitus_get_exploit` | One record in full, including its source document / PoC code |
| `sploitus_cve_exploits` | Every exploit Sploitus holds for one CVE |
| `sploitus_latest` | Newest additions across all sources, from the Atom feed |

Data tools accept `response_format: "markdown" | "json"`.

## Install

```bash
git clone https://github.com/opastorello/sploitus-mcp.git
cd sploitus-mcp
uv venv .venv
uv pip install -p .venv -e .
```

## Run (stdio)

```bash
.venv/Scripts/python.exe -m sploitus_mcp.server   # Windows
.venv/bin/python -m sploitus_mcp.server           # Linux/macOS
```

## Claude Code config

Register it at user scope so every session sees it:

```bash
claude mcp add sploitus --scope user -- <path-to>/sploitus-mcp/.venv/Scripts/python.exe -m sploitus_mcp.server
```

or in `~/.claude.json`:

```json
"mcpServers": {
  "sploitus": {
    "command": "<path-to>/sploitus-mcp/.venv/Scripts/python.exe",
    "args": ["-m", "sploitus_mcp.server"]
  }
}
```

## Typical flow

1. `sploitus_search` with a CVE id, product or keyword → candidate records
2. `sploitus_get_exploit` with the record id → full PoC code and write-up
3. `sploitus_cve_exploits` to see every record indexed for one vulnerability

## Notes

- Presence of a record proves code was published, not that a system is
  vulnerable; absence proves nothing.
- Attribution: when quoting a record, name Sploitus and link the page.
- `mcp` is pinned to `<2`: SDK 2.x renamed `FastMCP` to `MCPServer`.
- Tests: `.venv/Scripts/python.exe tests/smoke.py` drives the server over
  stdio and exercises search, full record, per-CVE and latest.