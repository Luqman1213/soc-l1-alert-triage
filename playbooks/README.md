# L1 playbooks

Short runbooks for the first analyst on shift. Goal: decide within the SLA whether an alert is a
true positive, document it in the ticket and close or escalate.

| Priority | SLA (first response) | Who acts |
|---|---|---|
| P1 | 15 min | L1 escalates to L2 immediately and calls the customer contact |
| P2 | 60 min | L1 escalates to L2, informs customer by ticket/e-mail |
| P3 | 4 h | L1 investigates, closes or monitors |
| P4 | 24 h | L1 reviews, tunes rule or allowlist if false positive |

Playbooks: [Brute force / password spray](brute_force.md) · [Malicious process](malicious_process.md) ·
[Privileged account change / log cleared](privileged_change.md)

Every ticket contains: timeline, affected host and user, source IP and scope (internal/external),
MITRE technique, decision (true/false positive) and the reason, actions taken, who was informed.
