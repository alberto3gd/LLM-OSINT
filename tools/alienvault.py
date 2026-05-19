import httpx
import os
from dotenv import load_dotenv

load_dotenv()
ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY")

async def search_alienvault(indicator: str) -> str:
    if "/" in indicator or indicator.startswith("http"):
        indicator_type = "url"
    elif all(c.isdigit() or c == "." for c in indicator):
        indicator_type = "IPv4"
    elif len(indicator) in (32, 40, 64):
        indicator_type = "file"
    else:
        indicator_type = "domain"

    url = f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{indicator}/general"
    headers = {"X-OTX-API-KEY": ALIENVAULT_API_KEY}

    async with httpx.AsyncClient(verify=False) as client:
        response = await client.get(url, headers=headers, timeout=15)
        data = response.json()

    if "error" in data:
        return f"AlienVault error: {data['error']}"

    pulse_count = data.get("pulse_info", {}).get("count", 0)
    reputation = data.get("reputation", "N/A")
    country = data.get("country_name", "N/A")
    indicator_val = data.get("indicator", indicator)

    return (
        f"Indicator: {indicator_val}\n"
        f"Type: {indicator_type}\n"
        f"Country: {country}\n"
        f"Reputation: {reputation}\n"
        f"Related threat pulses: {pulse_count}"
    )