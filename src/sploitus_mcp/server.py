"""MCP server for Sploitus (https://sploitus.com), the exploit & hacktool search engine.

Uses the same JSON endpoint the web UI calls (POST /search), which works
anonymously. The partner API at /api/v1/* needs a bearer token that is not
publicly issued yet, so the frontend endpoint is the supported path here.

Record shapes (from the live API):
  exploits: title, score, href, type, published, id, source (full markdown),
            language, cve_list, cve_string, view_count, description, epss_score
  tools:    title, href, type, id, download, published, view_count, description
"""

from __future__ import annotations

import asyncio
import json
from enum import Enum
from typing import Optional

import httpx
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field

BASE_URL = "https://sploitus.com"
HEADERS = {
    "accept": "application/json",
    "content-type": "application/json",
    "x-requested-with": "sploitus-frontend",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) sploitus-mcp/0.1",
}

mcp = FastMCP("sploitus_mcp")

_http: httpx.Client | None = None


def _client() -> httpx.Client:
    global _http
    if _http is None:
        _http = httpx.Client(base_url=BASE_URL, headers=HEADERS, timeout=30.0, follow_redirects=True)
    return _http


def _search(kind: str, sort: str, query: str, offset: int) -> list[dict]:
    """POST /search and return the raw record list."""
    r = _client().post("/search", json={"type": kind, "sort": sort, "query": query, "offset": offset})
    if r.status_code != 200:
        raise RuntimeError(f"sploitus /search returned HTTP {r.status_code}")
    data = r.json()
    if isinstance(data, dict) and data.get("error"):
        raise RuntimeError(f"sploitus /search error: {data['error']}")
    return data.get("exploits") or []


class ResponseFormat(str, Enum):
    MARKDOWN = "markdown"
    JSON = "json"


_ATOM = "{http://www.w3.org/2005/Atom}"


def _atom_entries() -> list[dict]:
    """Parse the /atom feed into {id, title, link, published} records."""
    import xml.etree.ElementTree as ET

    r = _client().get("/atom")
    if r.status_code != 200:
        raise RuntimeError(f"sploitus /atom returned HTTP {r.status_code}")
    root = ET.fromstring(r.text)
    out = []
    for e in root.iter(f"{_ATOM}entry"):
        link = next((l.get("href") for l in e.iter(f"{_ATOM}link") if l.get("rel") in (None, "alternate")), "")
        published = (e.findtext(f"{_ATOM}published") or e.findtext(f"{_ATOM}updated") or "")[:10]
        out.append({
            "id": (e.findtext(f"{_ATOM}id") or "").strip(),
            "title": (e.findtext(f"{_ATOM}title") or "").strip(),
            "link": link,
            "published": published,
        })
    return out


def _err(e: Exception) -> str:
    if isinstance(e, httpx.HTTPError):
        return f"Error: could not reach sploitus.com ({type(e).__name__}). Retry in a moment."
    return f"Error: {e}"


def _md_exploit(h: dict) -> str:
    cves = ", ".join(h.get("cve_list") or []) or "-"
    score = h.get("score")
    line = f"- **{h.get('title')}** (score {score}, {h.get('published')})"
    if cves != "-":
        line += f" — {cves}"
    line += f"\n  id: {h.get('id')} | {h.get('href')}"
    return line


def _md_tool(h: dict) -> str:
    return f"- **{h.get('title')}** ({h.get('published')})\n  id: {h.get('id')} | {h.get('href') or h.get('download')}"


def _md_hits(hits: list[dict], kind: str) -> str:
    if not hits:
        return "No results."
    fmt = _md_exploit if kind == "exploits" else _md_tool
    return "\n".join(fmt(h) for h in hits)


# ------------------------------------------------------------------ tools

class SearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    query: str = Field(..., description="Search terms. Lucene-style syntax is supported by the site.", min_length=1, max_length=200)
    kind: str = Field(default="exploits", description="'exploits' for PoC/exploit records, 'tools' for hacktools.")
    sort: str = Field(default="default", description="'default' (relevance) or 'newest'.")
    limit: int = Field(default=10, ge=1, le=50, description="Maximum records to return.")
    offset: int = Field(default=0, ge=0, description="Records to skip (pagination).")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format.")


@mcp.tool(
    name="sploitus_search",
    annotations={
        "title": "Search Sploitus",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def sploitus_search(params: SearchInput) -> str:
    """Full-text search of the Sploitus exploit and hacktool index.

    Answers "does working code exist for this vulnerability, and where was it
    published". Presence of a record proves code was published, not that a
    system is vulnerable.

    Args:
        params (SearchInput):
            - query (str): search terms
            - kind (str): 'exploits' or 'tools'
            - sort (str): 'default' or 'newest'
            - limit (int): max records, 1-50 (default 10)
            - offset (int): pagination skip
            - response_format (ResponseFormat): 'markdown' or 'json'

    Returns:
        str: markdown list or JSON of records (id, title, score, cve_list,
        published, href; exploits also carry description and epss_score)
    """
    try:
        hits = await asyncio.to_thread(_search, params.kind, params.sort, params.query, params.offset)
        page = hits[: params.limit]
        has_more = len(hits) > params.limit
        if params.response_format == ResponseFormat.JSON:
            slim = [{k: v for k, v in h.items() if k != "source"} for h in page]
            return json.dumps({"count": len(page), "has_more": has_more, "records": slim}, indent=2)
        out = _md_hits(page, params.kind)
        if has_more:
            out += f"\n(more results; raise limit or increase offset)"
        return out
    except Exception as e:
        return _err(e)


class GetExploitInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    id: str = Field(..., description="Sploitus record id, e.g. 'C3CE8837-EF75-51F8-B5B3-C3A206A73126'.", min_length=1)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format.")


@mcp.tool(
    name="sploitus_get_exploit",
    annotations={
        "title": "Read Sploitus record",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def sploitus_get_exploit(params: GetExploitInput) -> str:
    """Fetch one Sploitus record in full, including its source document.

    The record carries the full markdown source (PoC code, write-up), CVE
    list, CVSS score, EPSS and the link to the original publication.

    Args:
        params (GetExploitInput):
            - id (str): the record id from sploitus_search
            - response_format (ResponseFormat): 'markdown' or 'json'

    Returns:
        str: the full record; json includes the complete source document
    """
    try:
        hits = await asyncio.to_thread(_search, "exploits", "default", params.id, 0)
        rec = next((h for h in hits if h.get("id") == params.id), None)
        if rec is None:
            return f"Error: no Sploitus record with id {params.id}."
        if params.response_format == ResponseFormat.JSON:
            return json.dumps(rec, indent=2)
        lines = [
            f"## {rec.get('title')}",
            f"- **Score**: {rec.get('score')} | **EPSS**: {rec.get('epss_score')}",
            f"- **CVEs**: {', '.join(rec.get('cve_list') or []) or '-'}",
            f"- **Published**: {rec.get('published')} | **Views**: {rec.get('view_count')}",
            f"- **Language**: {rec.get('language')}",
            f"- **Original**: {rec.get('href')}",
            "",
            rec.get("source") or rec.get("description") or "",
        ]
        return "\n".join(lines)
    except Exception as e:
        return _err(e)


class CveExploitsInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    cve: str = Field(..., description="CVE identifier, e.g. 'CVE-2026-109618'.", pattern=r"^CVE-\d{4}-\d{4,7}$")
    limit: int = Field(default=10, ge=1, le=50, description="Maximum records to return.")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format.")


@mcp.tool(
    name="sploitus_cve_exploits",
    annotations={
        "title": "Exploits for a CVE",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def sploitus_cve_exploits(params: CveExploitsInput) -> str:
    """Every exploit Sploitus holds for one vulnerability.

    Searches by the CVE id and keeps only records whose cve_list contains it.

    Args:
        params (CveExploitsInput):
            - cve (str): CVE identifier
            - limit (int): max records, 1-50 (default 10)
            - response_format (ResponseFormat): 'markdown' or 'json'

    Returns:
        str: matching records, or "No exploits indexed for <cve>."
    """
    try:
        hits = await asyncio.to_thread(_search, "exploits", "default", params.cve, 0)
        keep = [h for h in hits if params.cve in (h.get("cve_list") or [])]
        page = keep[: params.limit]
        if params.response_format == ResponseFormat.JSON:
            slim = [{k: v for k, v in h.items() if k != "source"} for h in page]
            return json.dumps({"cve": params.cve, "count": len(page), "records": slim}, indent=2)
        return _md_hits(page, "exploits") if page else f"No exploits indexed for {params.cve}."
    except Exception as e:
        return _err(e)


class LatestInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    limit: int = Field(default=10, ge=1, le=50, description="Maximum records to return.")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format.")


@mcp.tool(
    name="sploitus_latest",
    annotations={
        "title": "Newest Sploitus additions",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def sploitus_latest(params: LatestInput) -> str:
    """Newest exploit additions across all sources Sploitus tracks.

    Read from the site's Atom feed, which lists the newest records with id,
    title, link and publication time.

    Args:
        params (LatestInput):
            - limit (int): max records, 1-50 (default 10)
            - response_format (ResponseFormat): 'markdown' or 'json'

    Returns:
        str: newest records, newest first
    """
    try:
        entries = await asyncio.to_thread(_atom_entries)
        page = entries[: params.limit]
        if params.response_format == ResponseFormat.JSON:
            return json.dumps({"count": len(page), "records": page}, indent=2)
        if not page:
            return "No entries in the Sploitus feed."
        return "\n".join(
            f"- **{e['title']}** ({e['published']})\n  id: {e['id']} | {e['link']}" for e in page
        )
    except Exception as e:
        return _err(e)


def main() -> None:
    mcp.run()  # stdio transport


if __name__ == "__main__":
    main()