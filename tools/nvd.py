import httpx
import os
from dotenv import load_dotenv

load_dotenv()
NVD_API_KEY = os.getenv("NVD_API_KEY")

async def search_nvd(keyword: str) -> str:
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    params = {"keywordSearch": keyword, "resultsPerPage": 5}

    #async with httpx.AsyncClient() as client:
    #    response = await client.get(url, headers=headers, params=params, timeout=15)
    #    data = response.json()
    async with httpx.AsyncClient(verify=False) as client:
        response = await client.get(url, headers=headers, params=params, timeout=15)
        data = response.json()

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        return f"No CVEs found for '{keyword}'."

    results = []
    for item in vulnerabilities:
        cve = item["cve"]
        cve_id = cve["id"]
        description = cve["descriptions"][0]["value"]
        score = None
        try:
            score = cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"]
        except (KeyError, IndexError):
            pass
        results.append(f"- {cve_id} (Score: {score}): {description[:200]}")

    return "\n".join(results)