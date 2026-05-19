import httpx
import os
from dotenv import load_dotenv
import asyncio

load_dotenv()
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")

async def test():
    url = "https://api.shodan.io/shodan/host/search"
    params = {"key": SHODAN_API_KEY, "query": "port:22", "limit": 5}

    async with httpx.AsyncClient(verify=False) as client:
        response = await client.get(url, params=params, timeout=15)
        print("Status:", response.status_code)
        print("Response:", response.text)

asyncio.run(test())