# Step-by-step procedure for investigating a suspicious IP address

1. Call `validate_ip_address`. If the IP is invalid or private, stop and explain
   that public threat feeds do not track it.
2. Call `check_abuseipdb` and `check_alienvault_otx`. Call both, even if you
   expect one to fail, so the error is recorded. Never call the same tool twice.
3. Read the `status` of each result:
   - `success` with 0 reports / 0 pulses = clean in that source.
   - anything else = unavailable. Say "unavailable", never "clean".
4. Load the `defensive_actions` skill to choose recommendations.
5. Write your final answer with these sections:
   - **Summary**: 2-3 sentences.
   - **Findings**: what each source returned, naming the source each time.
   - **Recommendations**: 2-4 actions, most urgent first.
   - **Limitations**: every source that was unavailable and anything you could not verify.

Things to look for: high abuse score, many reports, many OTX pulses, tags like
"bruteforce" or "scanner", Tor exit nodes, and allowlisted services such as
public DNS servers (do not recommend blocking those blindly).
