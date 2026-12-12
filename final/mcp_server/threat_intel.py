import ipaddress
import os

import httpx

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/{section}/{ip}/general"
TIMEOUT_SECONDS = 15


def get_api_key(name):
    value = os.getenv(name, "").strip()
    if not value or value.startswith("your_"):
        return None
    return value


def validate_ip(text):
    cleaned = text.strip().replace("[.]", ".")
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return {"valid": False, "ip": text, "message": f"'{text}' is not a valid IP address."}

    if ip.is_global:
        message = "Valid public IP address."
    else:
        message = "Private or reserved IP address. Public threat feeds do not track it, check internal logs instead."
    return {"valid": True, "ip": str(ip), "version": ip.version, "public": ip.is_global, "message": message}


def unavailable(source, status, error):
    return {"source": source, "status": status, "error": error}


def get_json(source, url, headers, params=None):
    try:
        response = httpx.get(url, headers=headers, params=params, timeout=TIMEOUT_SECONDS)
    except httpx.TimeoutException:
        return None, unavailable(source, "error", f"{source} did not respond in time.")
    except httpx.RequestError:
        return None, unavailable(source, "error", f"Could not connect to {source}.")

    if response.status_code in (401, 403):
        return None, unavailable(source, "not_configured", f"{source} rejected the API key.")
    if response.status_code == 429:
        return None, unavailable(source, "error", f"{source} rate limit reached, try again later.")
    if response.status_code != 200:
        return None, unavailable(source, "error", f"{source} returned HTTP {response.status_code}.")

    try:
        return response.json(), None
    except ValueError:
        return None, unavailable(source, "error", f"{source} returned an invalid response.")


def check_abuseipdb(ip):
    api_key = get_api_key("ABUSEIPDB_API_KEY")
    if not api_key:
        return unavailable("AbuseIPDB", "not_configured", "ABUSEIPDB_API_KEY is not set in .env.")

    headers = {"Key": api_key, "Accept": "application/json"}
    body, error = get_json("AbuseIPDB", ABUSEIPDB_URL, headers, {"ipAddress": ip, "maxAgeInDays": 90})
    if error:
        return error

    data = body.get("data", {})
    return {
        "source": "AbuseIPDB",
        "status": "success",
        "abuse_score": data.get("abuseConfidenceScore", 0),
        "total_reports": data.get("totalReports", 0),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "is_tor": data.get("isTor"),
        "is_whitelisted": data.get("isWhitelisted"),
        "last_reported": data.get("lastReportedAt"),
    }


def check_otx(ip):
    api_key = get_api_key("OTX_API_KEY")
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    section = "IPv6" if ":" in ip else "IPv4"

    body, error = get_json("AlienVault OTX", OTX_URL.format(section=section, ip=ip), headers)
    if error:
        return error

    pulse_info = body.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    tags = []
    for pulse in pulses:
        for tag in pulse.get("tags", []):
            if tag not in tags:
                tags.append(tag)
    flags = [entry.get("source") for entry in body.get("validation", [])]

    return {
        "source": "AlienVault OTX",
        "status": "success",
        "pulse_count": pulse_info.get("count", 0),
        "recent_pulses": [pulse.get("name") for pulse in pulses[:5]],
        "tags": tags[:10],
        "country": body.get("country_name"),
        "asn": body.get("asn"),
        "whitelisted": "whitelist" in flags or "false_positive" in flags,
        "tor_exit_node": "tor_exits" in flags,
    }
