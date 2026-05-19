from dotenv import load_dotenv
import os

load_dotenv()

print("ALIENVAULT:", os.getenv("ALIENVAULT_API_KEY"))
print("VIRUSTOTAL:", os.getenv("VIRUSTOTAL_API_KEY"))
print("SHODAN:", os.getenv("SHODAN_API_KEY"))
print("NVD:", os.getenv("NVD_API_KEY"))