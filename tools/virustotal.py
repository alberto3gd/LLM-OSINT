import httpx
import os
from dotenv import load_dotenv

load_dotenv()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

async def search_virustotal(resource: str) -> str:
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    if resource.startswith("http"):
        import base64
        url_id = base64.urlsafe_b64encode(resource.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif all(c.isdigit() or c == "." for c in resource):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{resource}"
    elif len(resource) in (32, 40, 64):
        url = f"https://www.virustotal.com/api/v3/files/{resource}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{resource}"

    async with httpx.AsyncClient(verify=False) as client:
        response = await client.get(url, headers=headers, timeout=15)
        data = response.json()

    if "error" in data:
        return f"VirusTotal error: {data['error']['message']}"

    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    return (
        f"Resource: {resource}\n"
        f"Malicious detections: {malicious}\n"
        f"Suspicious: {suspicious}\n"
        f"Harmless: {harmless}\n"
        f"Undetected: {undetected}"
    )