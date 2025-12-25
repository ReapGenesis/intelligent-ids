import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("ABUSEIPDB_API_KEY")
API_URL = "https://api.abuseipdb.com/api/v2/check"


def check_ip_abuseipdb(ip):
    """
    Query AbuseIPDB for IP reputation.
    Returns a dict with score and confidence.
    """
    if not API_KEY:
        raise RuntimeError("AbuseIPDB API key not set")

    headers = {
        "Accept": "application/json",
        "Key": API_KEY
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    response = requests.get(API_URL, headers=headers, params=params, timeout=10)
    response.raise_for_status()

    data = response.json()["data"]

    return {
        "abuseConfidenceScore": data["abuseConfidenceScore"],
        "isPublic": data["isPublic"],
        "countryCode": data["countryCode"],
        "usageType": data["usageType"]
    }
