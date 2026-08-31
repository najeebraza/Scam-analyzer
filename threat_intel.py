import os
import requests
import base64
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

def check_url_virustotal(url):
    if not VT_API_KEY:
        return {"error": "No VirusTotal API Key found."}

    # VirusTotal v3 requires URLs to be base64 encoded for the API endpoint
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            
            # stats looks like: {'malicious': 3, 'suspicious': 1, 'harmless': 80, ...}
            return {
                "malicious_votes": stats["malicious"],
                "suspicious_votes": stats["suspicious"],
                "harmless_votes": stats["harmless"]
            }
        elif response.status_code == 404:
             # The URL hasn't been scanned by VT yet
            return {"status": "unscanned"}
        else:
            return {"error": f"API Error {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}