BACKUP_ADVICE = {
    "MALICIOUS": [
        "Block the IP on the firewall: sudo iptables -I INPUT -s {ip} -j DROP",
        "Search your logs for successful logins or requests from this IP: grep {ip} /var/log/auth.log",
        "If anything succeeded, reset the affected passwords and check the server.",
    ],
    "SUSPICIOUS": [
        "Review every log entry from this IP and make sure nothing succeeded.",
        "Temporarily ban the IP with fail2ban: sudo fail2ban-client set sshd banip {ip}",
    ],
    "LOW RISK": ["Do not block yet. Check what this IP did in your own logs and keep monitoring it."],
    "NO KNOWN THREATS": ["No threat data found. Judge this IP by its behavior in your logs."],
    "INCONCLUSIVE": ["Add the missing API keys or try again later, then re-run the investigation."],
    "NOT APPLICABLE": ["This is an internal address. Find the device that uses it and check it directly."],
}


def describe_result(result):
    if result["status"] == "success" and result["source"] == "AbuseIPDB":
        return (f"abuse score {result['abuse_score']}/100, {result['total_reports']} reports, "
                f"country {result['country']}, ISP {result['isp']}, Tor: {result['is_tor']}")
    if result["status"] == "success":
        return (f"{result['pulse_count']} threat pulses, country {result['country']}, "
                f"tags: {', '.join(result['tags']) or 'none'}")
    return f"UNAVAILABLE - {result.get('error')} (this does NOT mean the IP is clean)"


def print_report(state):
    ip = state["ip"]
    print("=" * 70)
    if not ip["valid"]:
        print(f"REJECTED: {ip['message']}")
        print("=" * 70)
        return

    print(f"IP ADDRESS : {ip['ip']} (IPv{ip['version']})")
    print(f"VERDICT    : {state['verdict']} (confidence: {state['confidence']})")
    print("\nWhy:")
    for reason in state["reasons"]:
        print(f"  - {reason}")

    if state.get("results"):
        print("\nEvidence returned by the tools:")
        for result in state["results"]:
            print(f"  - {result['source']}: {describe_result(result)}")

    if state.get("analysis"):
        print("\nAI agent analysis:")
        print(state["analysis"])
    else:
        print("\nRecommended actions:")
        for advice in BACKUP_ADVICE[state["verdict"]]:
            print(f"  - {advice.format(ip=ip['ip'])}")

    if state.get("tools_used"):
        print(f"\nTools the agent chose: {', '.join(state['tools_used'])}")
    if state.get("error"):
        print(f"Note: the AI agent had an error ({state['error'][:120]})")
    print("=" * 70)
