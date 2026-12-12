import asyncio

from agent.mcp_client import call_tool, create_client
from agent.workflow import classify
from mcp_server.threat_intel import check_abuseipdb, validate_ip


def test_validate_ip():
    assert validate_ip("8.8.8.8")["public"] is True
    assert validate_ip("8.8.8[.]8")["ip"] == "8.8.8.8"
    assert validate_ip("192.168.1.50")["public"] is False
    assert validate_ip("999.1.1.1")["valid"] is False


def test_unavailable_is_not_clean():
    ip = validate_ip("8.8.8.8")
    clean = [
        {"source": "AbuseIPDB", "status": "success", "abuse_score": 0, "total_reports": 0, "is_whitelisted": False},
        {"source": "AlienVault OTX", "status": "success", "pulse_count": 0, "whitelisted": False},
    ]
    unavailable = [
        {"source": "AbuseIPDB", "status": "not_configured", "error": "no key"},
        {"source": "AlienVault OTX", "status": "error", "error": "timeout"},
    ]
    assert classify(ip, clean)[0] == "NO KNOWN THREATS"
    assert classify(ip, unavailable)[0] == "INCONCLUSIVE"


def test_high_abuse_score_is_malicious():
    ip = validate_ip("8.8.8.8")
    results = [{"source": "AbuseIPDB", "status": "success", "abuse_score": 100, "total_reports": 500, "is_whitelisted": False}]
    assert classify(ip, results)[0] == "MALICIOUS"


def test_missing_api_key(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
    assert check_abuseipdb("185.220.101.1")["status"] == "not_configured"


def test_mcp_client_talks_to_server():
    async def run():
        async with create_client().session("threat_intel") as session:
            tools = await session.list_tools()
            result = await call_tool(session, "validate_ip_address", {"ip_address": "1.1.1[.]1"})
            return [tool.name for tool in tools.tools], result

    tool_names, result = asyncio.run(run())
    assert tool_names == ["validate_ip_address", "check_abuseipdb", "check_alienvault_otx"]
    assert result["ip"] == "1.1.1.1"
