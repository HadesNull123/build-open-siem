# SIEM cluster deployment report `lab`

- State: **COMPLETE** (Complete: every node and every integration flow passes)
- Completed at: 2026-12-22 03:51:06 UTC
- Report generated at: 2026-12-22 03:53:38 UTC
- Internal CA fingerprint (SHA-256): `B2:0C:5C:C5:0F:02:56:53:80:15:50:44:22:7B:0C:DC:E2:CA:6C:20:8B:A8:3E:AA:24:31:63:67:A6:32:FD:37`
- **Warning:** node-prowler installed the latest stable releases found at install time instead of the pinned, tested versions. The exact versions are listed per node below.
- This report contains no passwords, keys or tokens.

## Connections and log flows

```mermaid
flowchart LR
  node_prowler["node-prowler<br/>172.17.0.4<br/>prowler-1, selftest-1"]
  node_selftest["node-selftest<br/>172.17.0.5<br/>selftest-2"]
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

### node-prowler (172.17.0.4)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: latest stable releases at install time (UNTESTED)
- Hardening: not applied
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-22 03:46:18 UTC; finished: 2026-12-22 03:51:20 UTC
- Open ports: none

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-1 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| prowler-1 | prowler | healthy | ✔ Prowler runs (prowler -v)<br>✔ daily scan installed (cron)<br>✔ scan script and configuration file present |
| selftest-1 | selftest | healthy | ✔ integration: node-prowler -> Kafka (mTLS, discovered through the bootstrap server)<br>✔ node certificate issued by the cluster CA<br>✔ shared secret identical on every node<br>✔ service siem-selftest-1 is running<br>✔ selftest web answers on port 18081 |

Access details and versions:

- **versions**: latest stable (untested): Kafka 4.4.0 (pinned 4.4.0); OpenBao kept at 2.7.4 (latest release not found); Keycloak kept at 26.8.2 (latest release not found); Velociraptor kept at 0.77.5 (latest release not found); Warpgate kept at 0.32.0 (latest release not found); Helm kept at 4.3.3 (latest release not found); Harbor kept at 2.15.5 (latest release not found); Velero AWS plugin kept at v1.15.0 (latest release not found); Prowler 5.55.0 (pinned 5.*); OpenCanary 0.9.10 (pinned 0.9.*); MISP docker kept at auto (latest release not found); Shuffle kept at auto (latest release not found); DFIR-IRIS kept at auto (latest release not found); NetBox docker kept at auto (latest release not found); CISO Assistant kept at auto (latest release not found); DefectDojo kept at auto (latest release not found); Caldera kept at auto (latest release not found); Wazuh kept on the 4.14 branch (5.x changes the installation layout and is not supported yet); 

### node-selftest (172.17.0.5)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: pinned, tested (versions.env)
- Hardening: not applied
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-22 03:46:18 UTC; finished: 2026-12-22 03:51:06 UTC
- Open ports: none

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-2 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| selftest-2 | selftest | healthy | ✔ integration: node-selftest -> Kafka (mTLS, discovered through the bootstrap server)<br>✔ node certificate issued by the cluster CA<br>✔ shared secret identical on every node<br>✔ service siem-selftest-2 is running<br>✔ selftest web answers on port 18082 |

Access details and versions:

- **versions**: pinned (tested): Kafka 4.4.0, Wazuh 4.14, OpenBao 2.7.4, Keycloak 26.8.2, Velociraptor 0.77.5

### node-kafka (172.17.0.3)

- Operating system: Ubuntu 24.04.5 LTS
- Deploy mode: native
- Versions: pinned, tested (versions.env)
- Hardening: CIS Level 1
- Logs to SIEM: direct to Wazuh
- Registered: 2026-12-22 03:46:18 UTC; finished: 2026-12-22 03:51:15 UTC
- Open ports: 9092, 9093

| Node | Role | Status | Health checks |
|---|---|---|---|
| base-3 | common | healthy | ✔ service chrony is running<br>✔ service prometheus-node-exporter is running<br>✔ time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs) |
| harden-1 | hardening | healthy | ✔ sshd configuration valid (sshd -t)<br>✔ CIS SSH configuration in place<br>✔ CIS kernel parameters written<br>✔ CIS audit rules written<br>✔ automatic security updates enabled<br>✔ undo script present<br>✔ kernel/iptables part (test_mode: skipped inside a container) |
| harden-post-1 | hardening-post | healthy | ✔ installer configuration directory readable by root only<br>✔ no world-writable files left in /etc, /opt<br>✔ Lynis measured after hardening |
| kafka-1 | kafka | healthy | ✔ service kafka is running<br>✔ port 9092 is listening<br>✔ broker answers over mutual TLS<br>✔ KRaft quorum has a leader and 1 voters<br>✔ topic siem-logs exists<br>✔ produce and consume on topic siem-healthcheck over mTLS (RF=1) |

Port checks from the bootstrap server: 9092 ok

Access details and versions:

- **hardening**: CIS L1, Lynis 58 -> 65, details in /var/lib/siem-installer/hardening/controls.tsv
- **kafka_bootstrap**: 172.17.0.3:9092
- **versions**: pinned (tested): Kafka 4.4.0, Wazuh 4.14, OpenBao 2.7.4, Keycloak 26.8.2, Velociraptor 0.77.5

## Integration flows

| Flow | From | To | Result | Detail |
|---|---|---|---|---|
| node-prowler -> Kafka (mTLS, discovered through the bootstrap server) | selftest | kafka | verified | node-prowler -> 172.17.0.3:9092: produced and read back SIEME2E969126d8d42a over mTLS |
| node-selftest -> Kafka (mTLS, discovered through the bootstrap server) | selftest | kafka | verified | node-selftest -> 172.17.0.3:9092: produced and read back SIEME2Ea1801b67a949 over mTLS |

## Lynis scores

| Machine | Before | After |
|---|---|---|
| node-kafka | 58 | 65 |

Per-control CIS details (applied, or skipped with the reason) are in `/var/lib/siem-installer/hardening/controls.tsv` on each machine and in the install log.
