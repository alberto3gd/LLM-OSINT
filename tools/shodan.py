async def search_shodan(ip: str) -> str:
    """Look up information about a specific IP address using Shodan."""
    url = f"https://api.shodan.io/shodan/host/{ip}"
    params = {"key": SHODAN_API_KEY}

    async with httpx.AsyncClient(verify=False) as client:
        response = await client.get(url, params=params, timeout=15)
        data = response.json()

    if "error" in data:
        return f"Shodan error: {data['error']}"

    org = data.get("org", "N/A")
    country = data.get("country_name", "N/A")
    ports = data.get("ports", [])
    hostnames = data.get("hostnames", [])
    vulns = list(data.get("vulns", {}).keys())

    return (
        f"IP: {ip}\n"
        f"Org: {org}\n"
        f"Country: {country}\n"
        f"Open ports: {ports}\n"
        f"Hostnames: {hostnames}\n"
        f"Vulnerabilities: {vulns if vulns else 'None detected'}"
    )