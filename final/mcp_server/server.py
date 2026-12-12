import logging
from pathlib import Path

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

import threat_intel

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

logging.getLogger("httpx").setLevel(logging.WARNING)

mcp = FastMCP("threat-intel", log_level="WARNING")


def skip_if_not_public(ip_address, source):
    ip = threat_intel.validate_ip(ip_address)
    if not ip["valid"] or not ip["public"]:
        return ip["ip"], {"source": source, "status": "skipped", "error": ip["message"]}
    return ip["ip"], None


@mcp.tool(description="Check if an IP address is valid and whether it is public or private. Accepts defanged IPs like 1.2.3[.]4.")
def validate_ip_address(ip_address: str) -> dict:
    return threat_intel.validate_ip(ip_address)


@mcp.tool(description="Look up an IP on AbuseIPDB: abuse confidence score (0-100), number of reports, country, ISP, Tor and allowlist flags. A status other than 'success' means no data was returned.")
def check_abuseipdb(ip_address: str) -> dict:
    ip, skipped = skip_if_not_public(ip_address, "AbuseIPDB")
    if skipped:
        return skipped
    return threat_intel.check_abuseipdb(ip)


@mcp.tool(description="Look up an IP on AlienVault OTX: number of threat pulses, recent pulse names, tags, country, ASN, allowlist and Tor flags. A status other than 'success' means no data was returned.")
def check_alienvault_otx(ip_address: str) -> dict:
    ip, skipped = skip_if_not_public(ip_address, "AlienVault OTX")
    if skipped:
        return skipped
    return threat_intel.check_otx(ip)


if __name__ == "__main__":
    mcp.run(transport="stdio")
