# Defensive actions to recommend for each type of threat

Only recommend actions that match the evidence.

| Evidence | Recommended action |
|---|---|
| High abuse score / many OTX pulses | Block the IP: `sudo iptables -I INPUT -s <IP> -j DROP` |
| Some reports, low score | Rate-limit or ban temporarily: `sudo fail2ban-client set sshd banip <IP>` |
| SSH / brute-force reports or tags | Disable SSH password login (`PasswordAuthentication no`), use keys and MFA |
| Port scan reports or tags | Check that only the intended ports are open |
| Web attack / SQL injection tags | Check web server and WAF logs, patch the application |
| Tor exit node | Blocking affects every Tor user; decide based on company policy |
| Allowlisted service (e.g. public DNS) | Do not block; investigate why your system talked to it |
| No data available | Configure the missing API keys and judge the IP by your own logs |

Always recommend checking your own logs for successful connections from the IP
(`grep <IP> /var/log/auth.log`). Replace `<IP>` with the real address.
