# Playbook: malicious process execution (T1059, T1105, T1003, T1566)

1. **Process tree** – parent and child. Office -> PowerShell/cmd is almost always malicious (phishing).
2. **Command line** – decode `-enc` Base64 (PowerShell is UTF-16LE). Look for URLs, IPs, file paths
   in `C:\Users\Public` or `%TEMP%`.
3. **Check IOCs** – hash, domain and IP against threat intelligence (VirusTotal, AbuseIPDB, MISP).
4. **LSASS access or shadow copy deletion** – critical, P1: credentials may be stolen or ransomware
   is starting. **Escalate to L2 immediately**, recommend host isolation via EDR.
5. **Spread** – search the user and host in logon events (4624 type 3) for lateral movement.
6. **Document** – process tree, decoded command, IOCs, actions, customer contact.
