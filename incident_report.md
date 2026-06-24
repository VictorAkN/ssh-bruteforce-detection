# Incident Report: SSH Brute Force Attack Detection via Network Traffic Analysis

**Analyst:** Victor Akande
**Date of Analysis:** 2026-06-22
**Lab Environment:** Home SOC Lab (VirtualBox — Internal Network)
**Classification:** Simulated Attack — Controlled Lab Exercise

---

## 1. Executive Summary

On 2026-06-22, a simulated brute force attack was launched from a Kali Linux attack host against an SSH service running on a Metasploitable2 target within an isolated VirtualBox home lab network. The attack was carried out using Hydra and captured at the network level using Wireshark. Analysis of the resulting packet capture revealed a distinct behavioral signature — 11 short-lived TCP connections to the same destination port within a 3.16-second window — that clearly distinguishes brute force activity from a single legitimate login. This exercise demonstrates the ability to identify, isolate, and document credential-guessing attacks using network traffic analysis alone.

---

## 2. Environment and Scope

| Component | Details |
|---|---|
| Attacker host | Kali Linux — `192.168.50.20` |
| Target host | Metasploitable2 — `192.168.50.10` |
| Capture point | Kali `eth1` (Internal Network interface, named `labnet`) |
| Tools used | Wireshark 4.6.4, Hydra v9.6 |
| Targeted service | SSH (TCP/22) |
| Capture files | `baseline_ssh_login.pcapng`, `ssh_bruteforce_attack.pcapng` |

**Lab topology:**

![alt text](topology.png)

```
[Kali Linux]  192.168.50.20  <-- Internal Network "labnet" -->  192.168.50.10  [Metasploitable2]
   attacker                     (isolated, no internet)              target
```

Both VMs additionally have a NAT-attached adapter (10.0.2.x range) used only for software updates — all attack/capture traffic traverses the isolated `labnet` Internal Network adapter exclusively.

---

## 3. Detection

This was a controlled exercise: the attack was initiated by the analyst rather than discovered "in the wild," so detection here refers to the network-level indicators that would trigger investigation in a live environment, identified through direct packet capture analysis.

- Detection method: real-time packet capture on the `labnet` interface during the attack window
- Primary indicator: a sudden burst of new TCP connections (SYN packets) to port 22 from a single source IP, immediately following a period of no SSH traffic
- This pattern — many short-lived sessions to one port from one source, occurring in a narrow time window — is the same signal a SIEM correlation rule (e.g., Wazuh's SSH brute force ruleset) or an IDS like Suricata would alert on in production. A planned follow-up to this project integrates Wazuh log correlation to demonstrate that detection pathway directly (see Section 9, Recommendations).

---

## 4. Network Traffic Analysis (Wireshark)

### 4.1 Baseline Traffic (Normal Behavior)

![Baseline Filtered](/screenshots/baseline_filtered.png)

> *Screenshot: `baseline_filtered.png` — single legitimate SSH session, one TCP handshake, one sustained connection*

Filter used:
```
tcp.port==22
```

Observations:
- Single, continuous TCP stream from Kali (192.168.50.20) to Metasploitable2 (192.168.50.10)
- One three-way handshake (SYN → SYN/ACK → ACK), visible as standalone `TCP` packets
- Followed immediately by `SSHv2` protocol packets covering key exchange, authentication, and the encrypted interactive session
- Total: 124 packets across the single session (login + `ls`, `pwd`, `whoami` + clean exit)
- No repeated connection attempts — exactly one handshake for the entire session

### 4.2 Attack Traffic (Brute Force Pattern)

![Attack Filtered](/screenshots/attack_filtered.png)

> *Screenshot: `attack_filtered.png` — dozens of short-lived TCP sessions in rapid succession*

Filter used:
```
tcp.port==22
```

Observations:
- 11 separate TCP conversations observed between Kali (192.168.50.20) and Metasploitable2 (192.168.50.10:22), all within a 3.16-second window
- Each conversation follows its own SYN → SYN/ACK → ACK → ... → FIN/RST cycle — a distinct handshake and teardown per Hydra login attempt
- Connections overlapped heavily (individual durations of ~2–2.7 seconds each, despite the whole attack only taking ~3.16 seconds), confirming Hydra ran multiple login attempts **in parallel** rather than sequentially (consistent with Hydra's default task concurrency)
- No visibility into the actual usernames/passwords attempted — **SSH encrypts session data after the handshake**, so detection here is based on connection metadata (count, timing, port) rather than payload content
- One of the 11 connections corresponds to the final successful authentication (`msfadmin:msfadmin`), confirmed via the Hydra terminal output

### 4.3 Statistical View

![Attack Conversations](/screenshots/attack_conversations.png)

> *Screenshot: `attack_conversations.png` — Statistics → Conversations (TCP tab), showing 11 streams between Kali and Metasploitable2*

![Attack IO Graph](/screenshots/attack_io_graph.png)

> *Screenshot: `attack_io_graph.png` — Statistics → I/O Graph, "All Packets" vs. "SYN Only" (`tcp.flags.syn==1 && tcp.flags.ack==0`), 100ms intervals*

The I/O graph shows a sharp packet burst concentrated in the first ~1.6 seconds of the capture (peaking around 55 packets/100ms), followed by a near-total drop to zero, then a brief tail around 2.4–3.1s corresponding to connection teardown. The SYN-only line confirms that all 11 new-connection attempts were initiated within a narrow ~0.3 second window at the very start of the attack — a pattern that does not occur during normal, human-driven login behavior.

| Metric | Baseline | Attack Window |
|---|---|---|
| TCP connections (streams) to port 22 | 1 | 11 |
| Total packets | 124 | ~330 (30/stream avg) |
| Time window | full manual session (~minutes) | 3.16 seconds |
| Avg. connection duration | full interactive session length | ~2–2.7 sec each (overlapping) |
| New connections (SYN) per second | 1 (one-off) | 11 within ~0.3 sec |

---

## 5. Log Correlation (Planned Follow-up)

This phase of the project focused on network-layer detection only. A planned follow-up will forward Metasploitable2's `/var/log/auth.log` to a Wazuh manager and correlate the resulting authentication-failure alerts against this same packet capture timeline, to demonstrate combined network + host-layer detection — the standard SOC triage workflow. This is tracked as an open action item (see Section 9).

---

## 6. Indicators of Compromise (IOCs)

| Type | Value | Notes |
|---|---|---|
| Source IP | `192.168.50.20` | Kali attacking host |
| Destination IP | `192.168.50.10` | Metasploitable2 target |
| Destination Port | 22/TCP | SSH |
| Username attempted | `msfadmin` | Single username, password-list attack (`hydra -l`) |
| Successful credential pair | `msfadmin:msfadmin` | Confirmed via Hydra output |
| Pattern | 11 TCP connections to one port from one source within 3.16 seconds | Primary behavioral indicator |

---

## 7. Timeline of Events

| Time (HH:MM:SS.mmm)   | Event                                                                                                       |
| --------------------- | ----------------------------------------------------------------------------------------------------------- |
| 11:37:00.000          | Baseline capture started on Kali `eth1`                                                                     |
| 11:37:00.574          | Legitimate SSH login performed (`ssh msfadmin@192.168.50.10`), 124 packets captured, session closed cleanly |
| 11:37:30.154          | Baseline capture stopped and saved (`baseline_ssh_login.pcapng`)                                            |
| 11:55:46.840          | Attack capture started on Kali `eth1`                                                                       |
| 11:55:47.000          | Hydra brute force launched: `hydra -l msfadmin -P passwords.txt ssh://192.168.50.10`                        |
| 11:55:47.000 – 47.300 | All 11 TCP connection attempts (SYNs) initiated within this window                                          |
| 11:55:47.300 – 48.600 | Peak packet activity — concurrent SSH handshakes/key exchanges across all 11 connections                    |
| ~11:55:50.000         | Hydra reports successful credential: `msfadmin:msfadmin`                                                    |
| 11:55:50.160          | Last connection closes; attack capture stopped and saved (`ssh_bruteforce_attack.pcapng`)                   |

---

## 8. MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Brute Force | T1110 | Credential guessing against SSH service |
| Brute Force: Password Guessing | T1110.001 | Hydra wordlist-based attack |
| Valid Accounts | T1078 | Goal of the technique if successful |

---

## 9. Recommendations

- Implement account lockout / rate limiting on SSH after N failed attempts (e.g., `fail2ban`)
- Disable password-based SSH authentication in favor of key-based auth
- Restrict SSH access to a VPN or bastion host rather than exposing it directly
- Tune Wazuh alert thresholds/active response to automatically block source IPs after repeated failures
- Monitor for this connection pattern (many short TCP sessions, single destination port, single source) as a general brute force heuristic, applicable beyond SSH

---

## 10. Lessons Learned / Analyst Notes

The most unexpected challenge in this project wasn't the attack itself — it was getting a modern attacker machine to talk to a 2008-era target at all. Kali's default SSH client has dropped support for legacy host key types (`ssh-rsa`) and MAC algorithms that Metasploitable2 still relies on, so both the manual SSH login and the Hydra brute force initially failed with cryptographic negotiation errors rather than authentication errors. This was a good reminder that "the attack doesn't work" can mean several very different things, and that reading the actual error message carefully (host key vs. MAC algorithm vs. authentication failure) is the difference between debugging the right problem and the wrong one — a skill that transfers directly to real SOC troubleshooting.

The second challenge was interpreting Wireshark's statistical views correctly rather than just glancing at them. The Conversations table's Duration and Rel Start columns aren't a simple sequential timeline — durations overlapped because Hydra ran its attempts in parallel, which initially made the numbers look inconsistent until I worked out that an 11-connection attack taking only 3.16 seconds total, despite each connection individually lasting ~2-2.7 seconds, was evidence of concurrency rather than a contradiction. Similarly, the first I/O Graph attempt at 1-second intervals showed what looked like "no data" — the entire attack was compressed into a single time bucket at that resolution, and only became visible as a readable spike once I dropped the interval to 100ms. The takeaway: default settings in a tool can hide the exact signal you're looking for, and adjusting resolution/granularity is often necessary before concluding something isn't there.

If I were to repeat this project, I'd capture the auth.log/Wazuh side in the same session rather than as a separate follow-up, so the host and network evidence could be correlated by the same timestamp reference from the start.

---

## Appendix

- Baseline capture: `baseline_ssh_login.pcapng`
- Attack capture: `ssh_bruteforce_attack.pcapng`
- Conversations screenshot: `attack_conversations.png`
- I/O Graph screenshot: `attack_io_graph.png`
- Wordlist used: `passwords.txt` (123456, password, admin, root, toor, letmein, qwerty, msfadmin, test123)
- Hydra command: `hydra -l msfadmin -P passwords.txt ssh://192.168.50.10`
