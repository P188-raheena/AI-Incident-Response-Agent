
import re
import ipaddress
import os
import base64
import requests

from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"


# ==========================================
# VIRUSTOTAL API HEADERS
# ==========================================

def get_headers():

    return {
        "x-apikey": API_KEY
    }


# ==========================================
# CHECK IP REPUTATION
# ==========================================

def check_ip_reputation(ip):

    if not API_KEY:
        return {"error": "VirusTotal API key not configured."}

    try:

        response = requests.get(
            f"{VT_BASE_URL}/ip_addresses/{ip}",
            headers=get_headers(),
            timeout=15
        )

        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"].get(
                "last_analysis_stats", {}
            )

            return {
                "type": "IP Address",
                "value": ip,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }

        return {
            "value": ip,
            "error": f"VirusTotal returned HTTP {response.status_code}"
        }

    except requests.RequestException as e:

        return {
            "value": ip,
            "error": str(e)
        }


# ==========================================
# CHECK URL REPUTATION
# ==========================================

def check_url_reputation(url):

    if not API_KEY:
        return {"error": "VirusTotal API key not configured."}

    try:

        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().strip("=")

        response = requests.get(
            f"{VT_BASE_URL}/urls/{url_id}",
            headers=get_headers(),
            timeout=15
        )

        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"].get(
                "last_analysis_stats", {}
            )

            return {
                "type": "URL",
                "value": url,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0)
            }

        return {
            "value": url,
            "error": f"VirusTotal returned HTTP {response.status_code}"
        }

    except requests.RequestException as e:

        return {
            "value": url,
            "error": str(e)
        }


# ==========================================
# LOCAL THREAT ANALYSIS
# ==========================================

def analyze_threat(text):

    results = {
        "ip_addresses": [],
        "urls": [],
        "threat_indicators": [],
        "threat_level": "Low",
        "recommendations": [],
        "api_results": []
    }

    # Extract IP addresses

    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

    found_ips = re.findall(ip_pattern, text)

    for ip in found_ips:

        try:

            address = ipaddress.ip_address(ip)

            if ip not in results["ip_addresses"]:
                results["ip_addresses"].append(ip)

        except ValueError:
            pass

    # Extract URLs

    url_pattern = r'https?://[^\s<>"\']+'

    found_urls = re.findall(
        url_pattern,
        text,
        re.IGNORECASE
    )

    results["urls"] = list(dict.fromkeys(found_urls))

    # Detect suspicious keywords

    suspicious_keywords = [
        "ransomware",
        "malware",
        "phishing",
        "trojan",
        "keylogger",
        "unauthorized access",
        "data theft",
        "credential theft",
        "brute force",
        "suspicious login",
        "command and control",
        "data exfiltration"
    ]

    text_lower = text.lower()

    for keyword in suspicious_keywords:

        if keyword in text_lower:

            results["threat_indicators"].append(keyword)

    # Local threat level

    if any(
        keyword in text_lower
        for keyword in [
            "ransomware",
            "data breach",
            "data exfiltration",
            "active compromise"
        ]
    ):

        results["threat_level"] = "Critical"

    elif any(
        keyword in text_lower
        for keyword in [
            "malware",
            "trojan",
            "keylogger",
            "credential theft"
        ]
    ):

        results["threat_level"] = "High"

    elif results["threat_indicators"]:

        results["threat_level"] = "Medium"

    # ======================================
    # VIRUSTOTAL LOOKUPS
    # ======================================

    if API_KEY:

        for ip in results["ip_addresses"]:

            address = ipaddress.ip_address(ip)

            if address.is_global:

                api_result = check_ip_reputation(ip)

                results["api_results"].append(api_result)

        for url in results["urls"]:

            api_result = check_url_reputation(url)

            results["api_results"].append(api_result)

    else:

        results["recommendations"].append(
            "VirusTotal API key is not configured. "
            "Only local analysis was performed."
        )

    # ======================================
    # RECOMMENDATIONS
    # ======================================

    if results["ip_addresses"]:

        results["recommendations"].append(
            "Investigate extracted IP addresses."
        )

    if results["urls"]:

        results["recommendations"].append(
            "Avoid opening suspicious URLs."
        )

    if results["threat_indicators"]:

        results["recommendations"].append(
            "Investigate detected suspicious activity."
        )

        results["recommendations"].append(
            "Review security logs and endpoint monitoring records."
        )

    if not results["threat_indicators"] and not results["ip_addresses"] and not results["urls"]:

        results["recommendations"].append(
            "No matching threat indicators were found."
        )

    return results
