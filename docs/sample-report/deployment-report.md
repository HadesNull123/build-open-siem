# SIEM cluster deployment report `lab`

- State: **COMPLETE** (Complete: every node and every integration flow passes)
- Completed at: 2026-12-21 09:10:51 UTC
- Report generated at: 2026-12-21 09:11:22 UTC
- Internal CA fingerprint (SHA-256): `15:91:62:E3:6B:F0:69:EA:34:C1:A0:9E:26:87:79:D6:93:5C:BE:8E:79:DC:22:11:7A:28:FC:8C:9D:58:96:A4`
- **Warning:** node-prowler installed the latest stable releases found at install time instead of the pinned, tested versions. The exact versions are listed per node below.
- This report contains no passwords, keys or tokens.

## Connections and log flows

```mermaid
flowchart LR
  node_selftest["node-selftest<br/>172.17.0.5<br/>selftest-1"]
  node_prowler["node-prowler<br/>172.17.0.4<br/>prowler-1, selftest-2"]
  node_kafka["node-kafka<br/>172.17.0.3<br/>harden-1, harden-post-1, kafka-1"]
  node_prowler -->|mTLS 9092| node_kafka
  node_selftest -->|mTLS 9092| node_kafka
```

## Roles in the plan

| Phase | Role | Planned | Registered | Healthy |
|---|---|---|---|---|
| 0 | common | auto | 3 | 3 |
| 0 | hardening | auto | 1 | 1 |
| 0 | selftest | 2 | 2 | 2 |
| 1 | kafka | 1 | 1 | 1 |
| 4 | prowler | 1 | 1 | 1 |
| 6 | hardening-post | auto | 1 | 1 |

## Nodes

### node-selftest (172.17.0.5)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: pinned, tested (versions.env)
- Hardening: not applied
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-21 09:07:11 UTC; finished: 2026-12-21 09:10:52 UTC
- Open ports: none

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-1 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| selftest-1 | selftest | healthy | ✔ integration: node-selftest -> Kafka (mTLS, discovered through the bootstrap server)<br>✔ node certificate issued by the cluster CA<br>✔ shared secret identical on every node<br>✔ service siem-selftest-1 is running<br>✔ selftest web answers on port 18081 |

Access details and versions:

- **versions**: pinned (tested): Kafka 4.4.0, Wazuh 4.14, OpenBao 2.7.1, Keycloak 26.8.2, Velociraptor 0.77.2

### node-prowler (172.17.0.4)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: latest stable releases at install time (UNTESTED)
- Hardening: not applied
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-21 09:07:11 UTC; finished: 2026-12-21 09:10:51 UTC
- Open ports: none

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-2 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| prowler-1 | prowler | healthy | ✔ Prowler runs (prowler -v)<br>✔ daily scan installed (cron)<br>✔ scan script and configuration file present |
| selftest-2 | selftest | healthy | ✔ integration: node-prowler -> Kafka (mTLS, discovered through the bootstrap server)<br>✔ node certificate issued by the cluster CA<br>✔ shared secret identical on every node<br>✔ service siem-selftest-2 is running<br>✔ selftest web answers on port 18082 |

Access details and versions:

- **versions**: latest stable (untested): Kafka 4.4.0 (pinned 4.4.0); OpenBao kept at 2.7.1 (latest release not found); Keycloak kept at 26.8.2 (latest release not found); Velociraptor kept at 0.77.2 (latest release not found); Warpgate kept at 0.17.0 (latest release not found); Helm kept at 4.2.0 (latest release not found); Harbor kept at 2.15.0 (latest release not found); Velero AWS plugin kept at v1.13.0 (latest release not found); Prowler 5.55.0 (pinned 5.*); OpenCanary 0.9.10 (pinned 0.9.*); MISP docker kept at auto (latest release not found); Shuffle kept at auto (latest release not found); DFIR-IRIS kept at auto (latest release not found); NetBox docker kept at auto (latest release not found); CISO Assistant kept at auto (latest release not found); DefectDojo kept at auto (latest release not found); Caldera kept at auto (latest release not found); Wazuh kept on the 4.14 branch (5.x changes the installation layout and is not supported yet); 

### node-kafka (172.17.0.3)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: pinned, tested (versions.env)
- Hardening: CIS Level 1
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-21 09:07:13 UTC; finished: 2026-12-21 09:11:13 UTC
- Open ports: 9092, 9093

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-3 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| harden-1 | hardening | healthy | ✔ sshd configuration valid (sshd -t)<br>✔ CIS SSH configuration in place<br>✔ CIS kernel parameters written<br>✔ CIS audit rules written<br>✔ automatic security updates enabled<br>✔ undo script present<br>✔ kernel/iptables part (test_mode: skipped inside a container) |
| harden-post-1 | hardening-post | healthy | ✔ installer configuration directory readable by root only<br>✔ no world-writable files left in /etc, /opt<br>✔ Lynis measured after hardening |
| kafka-1 | kafka | healthy | ✔ service kafka is running<br>✔ port 9092 is listening<br>✔ broker answers over mutual TLS<br>✔ KRaft quorum has a leader and 1 voters<br>✔ produce and consume on topic siem-healthcheck over mTLS (RF=1) |

Port checks from the bootstrap server: 9092 ok

Access details and versions:

- **hardening**: CIS L1, Lynis 58 -> 65, details in /var/lib/siem-installer/hardening/controls.tsv
- **kafka_bootstrap**: 172.17.0.3:9092
- **versions**: pinned (tested): Kafka 4.4.0, Wazuh 4.14, OpenBao 2.7.1, Keycloak 26.8.2, Velociraptor 0.77.2

## Integration flows

| Flow | From | To | Result | Detail |
|---|---|---|---|---|
| node-prowler -> Kafka (mTLS, discovered through the bootstrap server) | selftest | kafka | verified | node-prowler -> 172.17.0.3:9092: produced and read back SIEME2E60c3f45ffcc1 over mTLS |
| node-selftest -> Kafka (mTLS, discovered through the bootstrap server) | selftest | kafka | verified | node-selftest -> 172.17.0.3:9092: produced and read back SIEME2Eedb8c215722c over mTLS |

## Lynis scores

| Machine | Before | After |
|---|---|---|
| node-kafka | 58 | 65 |

Per-control CIS details (applied, or skipped with the reason) are in `/var/lib/siem-installer/hardening/controls.tsv` on each machine and in the install log.
