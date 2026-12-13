# Playbook: privileged account change / audit log cleared (T1098, T1136, T1070.001)

1. **Change ticket?** – ask the customer IT team or check the change calendar. Planned changes
   by known admins during office hours: document and close.
2. **No change ticket** – who made the change (SubjectUserName), from where, at what time?
3. **Audit log cleared (1102)** – never normal on servers. Treat as true positive, escalate to L2.
4. **New admin account** – recommend disabling the account and resetting the credentials of the
   account that created it.
5. **Document** – include the related logons and process events in the incident timeline.
