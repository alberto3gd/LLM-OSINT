from mcp.server.fastmcp import FastMCP
from tools.nvd import search_nvd
from tools.shodan import search_shodan
from tools.alienvault import search_alienvault
from tools.virustotal import search_virustotal

mcp = FastMCP("osint-cybersecurity")

@mcp.tool()
async def nvd_search(keyword: str) -> str:
    """Search vulnerabilities in the National Vulnerability Database (NVD) by keyword."""
    return await search_nvd(keyword)

@mcp.tool()
async def shodan_search(query: str) -> str:
    """Search exposed devices and services on the internet using Shodan."""
    return await search_shodan(query)

@mcp.tool()
async def alienvault_search(indicator: str) -> str:
    """Search threat intelligence for an IP, domain or hash using AlienVault OTX."""
    return await search_alienvault(indicator)

@mcp.tool()
async def virustotal_search(resource: str) -> str:
    """Analyze an IP, domain, URL or file hash using VirusTotal."""
    return await search_virustotal(resource)

if __name__ == "__main__":
    mcp.run()