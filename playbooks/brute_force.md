# Playbook: brute force / password spraying (T1110)

1. **Scope** – source IP internal or external? One account (brute force) or many (spray)?
2. **Known source?** – vulnerability scanner, monitoring system, misconfigured service account
   with an old password. If yes: document as false positive and add allowlist entry with change number.
3. **Success?** – look for EventID 4624 / `Accepted password` from the same IP after the failures.
   - No success, external IP: P3. Check that the source is blocked at the firewall, monitor.
   - Success: true positive, **escalate to L2 (P1/P2)**. Note logon type (3 network, 10 RDP).
4. **After success** – check the next 60 min on that host: new accounts (4720), group changes (4732),
   log cleared (1102), new processes. Add them to the same incident.
5. **Inform customer** – host, account, IP, time, recommendation: reset password, disable
   account, block IP, restrict RDP/SSH to VPN.
6. **Document** – timeline and decision in the ticket.
