# SSH Brute Force Detection via Network Traffic Analysis

A home-lab project demonstrating network-level detection of a credential brute force attack using Wireshark packet capture analysis.

## Summary

Using an isolated VirtualBox lab (Kali Linux attacker, Metasploitable2 target), I captured baseline SSH traffic from a single legitimate login, then launched a Hydra-based password brute force attack against the same service while capturing traffic on the network link between the two hosts. Comparing the two captures reveals a clear, repeatable network signature for brute force activity — even though the SSH session content itself is fully encrypted.

**Key finding:** 11 separate TCP connections were established between the same source and destination, on the same port, within a 3.16-second window — versus a single sustained connection during normal use. This connection-count and timing pattern is detectable purely from metadata, without ever seeing inside the encrypted traffic.

## What this project demonstrates

- Building and networking an isolated attack/target lab in VirtualBox (Internal Network configuration)
- Capturing and interpreting packet data with Wireshark (Conversations, I/O Graphs, display filters)
- Distinguishing normal vs. malicious traffic patterns at the protocol/metadata level
- Documenting findings in a structured, MITRE ATT&CK-mapped incident report format
- Troubleshooting real-world legacy compatibility issues (SSH host key/MAC algorithm negotiation between modern and 18-year-old systems)

## Tools used

| Tool | Purpose |
|---|---|
| VirtualBox | Lab virtualization |
| Kali Linux | Attacker host, traffic capture |
| Metasploitable2 | Vulnerable target |
| Wireshark 4.6.4 | Packet capture and analysis |
| Hydra v9.6 | Credential brute force tool |

## Lab topology

![Lab topology](topology.png)

Kali (`192.168.50.20`) and Metasploitable2 (`192.168.50.10`) communicate over an isolated Internal Network (`labnet`), with no internet access on that link — all capture and attack traffic stays fully contained.

## Results at a glance

| Metric | Baseline (normal login) | Attack (brute force) |
|---|---|---|
| TCP connections | 1 | 11 |
| Time window | full interactive session | 3.16 seconds |
| Pattern | one handshake, sustained session | repeated handshake/teardown cycles, same port |

![Attack I/O Graph](screenshots/attack_io_graph.png)

## Full report

The complete incident report — including detection methodology, packet-level analysis, IOCs, timeline, MITRE ATT&CK mapping, and recommendations — is here:

📄 [`incident_report.md`](incident_report.md)

## Repository structure

```
ssh-bruteforce-detection/
├── README.md
├── incident_report.md
├── topology.png
├── captures/
│   ├── baseline_ssh_login.pcapng
│   └── ssh_bruteforce_attack.pcapng
└── screenshots/
    ├── baseline_filtered.png
    ├── attack_filtered.png
    ├── attack_conversations.png
    └── attack_io_graph.png
```

## Possible extensions

- Forward Metasploitable2's `auth.log` via syslog to a Wazuh manager for host + network correlated detection
- Repeat the exercise against an Active Directory environment (Kerberos/SMB brute force) instead of SSH
- Add automated detection via a Suricata or Zeek signature for this connection pattern

---

*Part of an ongoing SOC Analyst home lab portfolio. See related projects for AD/Windows Server and SIEM-based detection work.*
