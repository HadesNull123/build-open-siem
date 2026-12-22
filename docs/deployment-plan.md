# Deployment plan: an open-source SIEM and defense-in-depth stack

This is the design that Build Open SIEM automates. It describes the target architecture, the components and their licenses, how the stack maps to common security standards, a phased rollout with acceptance criteria, integrations, backup and disaster recovery, forensics, incident response, and server sizing with cost estimates.

The installer in this repository covers the build part of the plan (installing, wiring and verifying the tools). The process parts (policies, on-call rotation, drills, tuning) remain with the team that runs the stack.

## Contents

- [Summary](#summary)
- [Architecture](#architecture)
- [Log queue design](#log-queue-design)
- [Measured capacity and failure tests](#measured-capacity-and-failure-tests)
- [Components and license notes](#components-and-license-notes)
- [Mapping to security standards](#mapping-to-security-standards)
- [Additional tools that close the gaps](#additional-tools-that-close-the-gaps)
- [Phased rollout](#phased-rollout)
- [Key integrations](#key-integrations)
- [Backup and disaster recovery](#backup-and-disaster-recovery)
- [Traceability, log retention and forensics](#traceability-log-retention-and-forensics)
- [Incident response](#incident-response)
- [Sizing and cost](#sizing-and-cost)
- [Information to collect before you size](#information-to-collect-before-you-size)

## Summary

Wazuh is the SIEM/XDR core. Logs from VMs, Kubernetes, the network and the cloud travel through one shared log pipeline, and alerts flow on to SOAR (Shuffle) and case management (DFIR-IRIS). The rollout runs in about six phases of two to six weeks each. It starts with central log collection and time synchronization and ends with automated response and recovery drills.

Estimated infrastructure cost (servers for the security stack only, staff not included) on AWS Singapore is about **USD 2,300 to 2,900 per month** for a small deployment and **USD 7,400 to 9,400 per month** for a medium one. Self-hosting on your own servers comes to roughly USD 1,300 to 2,200 and USD 3,000 to 5,500 per month. Details and price sources are in [Sizing and cost](#sizing-and-cost).

The toolset has been checked against NIST CSF 2.0, CIS Controls v8.1, ISO/IEC 27001:2022, MITRE ATT&CK, MITRE D3FEND and current Vietnamese law (Cybersecurity Law 2025, Decree 331/2026, Personal Data Protection Law 2025). After adding 20 more tools, the remaining weak spots are data loss prevention, active blocking on Windows endpoints, and work that is process rather than tooling.

**Assumptions used in this document** (replace them with your own numbers, see the last section):

| Parameter | Small | Medium |
|---|---|---|
| VMs with an agent | about 100 | about 500 |
| Kubernetes clusters | 1 cluster, about 20 nodes | 2 to 3 clusters, about 100 nodes |
| Log volume into the SIEM | about 25 GB/day (about 500 to 1,000 EPS) | about 100 GB/day (about 3,000 to 5,000 EPS) |
| Hot, searchable retention | 90 days | 90 days |
| Cold, immutable archive | 1 year | 1 year or more |
| Security team | 2 to 3 people | 4 to 6 people |

**Design principles:** prefer open source with a clear license; each log source takes exactly one path into the SIEM; the security stack lives in its own network zone with its own backups and admin accounts, so an attacker who takes over production still cannot erase the evidence.

## Architecture

```mermaid
flowchart LR
  subgraph SRC["Log sources"]
    VM["VMs and servers<br/>(Wazuh agent, Sysmon, auditd)"]
    K8S["Kubernetes<br/>(Falco, audit log, Fluent Bit)"]
    NET["Network sensor<br/>(Suricata, Zeek)"]
    CLOUD["Cloud accounts<br/>(Prowler, CloudTrail, activity logs)"]
    EDGE["WAF, firewall, VPN,<br/>OpenCanary"]
  end

  subgraph PIPE["Log pipeline (every tier)"]
    SHIP["rsyslog / Vector forwarders"]
    KAFKA[("Kafka siem-logs<br/>RF 3, 7 days")]
    CONS["Queue consumer<br/>on each manager"]
  end

  subgraph CORE["SIEM core (security zone)"]
    MGR["Wazuh manager<br/>(decoders, rules, Sigma)"]
    IDX[("Wazuh indexer<br/>3+ nodes")]
    DASH["Wazuh dashboard"]
  end

  subgraph RESP["Detection follow-up"]
    SHUF["Shuffle (SOAR)"]
    IRIS["DFIR-IRIS (cases)"]
    VELO["Velociraptor (DFIR)"]
    CHAT["Team chat"]
  end

  subgraph TI["Threat intel"]
    MISP["MISP"]
  end

  subgraph ACC["Admin access"]
    ADMIN(["Administrator"])
    KC["Keycloak (SSO + MFA)"]
    PAM["Warpgate / Teleport<br/>(session recording)"]
    BAO["OpenBao (secrets)"]
  end

  WORM[("Object storage<br/>with Object Lock")]
  MON["Prometheus + Grafana<br/>(SIEM health)"]

  VM -->|FIM, SCA, inventory| MGR
  VM -->|log lines| SHIP
  K8S --> SHIP
  NET --> SHIP
  CLOUD -->|pulled by modules| MGR
  EDGE -->|syslog TLS| SHIP
  SHIP --> KAFKA --> CONS -->|capped rate| MGR
  SHIP -->|raw archive| WORM
  MGR --> IDX --> DASH
  IDX -->|daily snapshots| WORM
  MGR -->|alerts level 10+| SHUF
  SHUF --> IRIS
  SHUF --> CHAT
  SHUF -->|active response| MGR
  SHUF -->|IOC lookup| MISP
  MISP -->|CDB lists, hourly| MGR
  MISP -->|rules, IP reputation| NET
  MISP -->|hunt IOCs| VELO
  VELO -->|evidence| IRIS
  ADMIN --> KC --> PAM
  PAM -->|SSH, kubectl, DB| VM
  PAM -->|session logs| MGR
  KC -->|audit log| MGR
  BAO -.dynamic credentials.-> K8S
  MON -.scrapes.-> CORE
```

Wazuh is the only place where events are correlated; every other tool either feeds it or handles the alerts it raises. The whole security stack sits in a separate network zone and only accepts inbound connections.

**Data flows:**

- **Logs:** source → rsyslog or a device → Vector forwarder → Kafka → queue consumer on each Wazuh manager → spool file → Wazuh (rate capped) → indexer, in every tier. In parallel, the forwarders write every raw event to object storage with Object Lock. Only the agent's own state traffic (file integrity, configuration assessment, inventory, active response) and the cloud modules bypass the queue; see [Log queue design](#log-queue-design).
- **Alerts:** Wazuh → Shuffle → a case in IRIS and a message in the team chat. Shuffle calls the Wazuh API for active response to block an IP or isolate a host.
- **IOCs:** MISP → Wazuh CDB lists and Suricata rules, refreshed hourly. Velociraptor hunts on hosts with the same IOCs.
- **Admin access:** administrator → Keycloak (MFA) → Teleport or Warpgate → hosts, Kubernetes clusters, databases. Every session is recorded and logged to Wazuh.
- **Application delivery:** CI scans with Trivy and Gitleaks → Cosign signs the image → Kyverno only admits signed images.

## Log queue design

This is the design the installer implements (version 0.2.0).

**Every log line goes through Kafka, in every tier.** A queue in front of Wazuh is needed because Wazuh's inputs accept data faster than its analysis engine can process it and drop the excess without telling the sender. Measured on the official 4.14.12 image: a 4 vCPU manager analyses about 6,500 alert-raising events/s; fed 12,000 events/s it dropped about half, and fed without limit it dropped 97 %.

| Hop | Component | Protection |
|---|---|---|
| Host -> forwarder | rsyslog over TLS, a primary and a backup forwarder, 1 GB disk queue | Failover chain, nothing lost while every forwarder is down |
| Device -> forwarder | syslog TLS 6514 (client certificate required), syslog 5514, HTTP 8088 (TLS + basic auth) | Two forwarder addresses per device; no virtual IP |
| Forwarder -> Kafka | Vector with a 20 GB disk buffer (`vector_buffer_gb`), mutual TLS | Blocks when full, never drops |
| Kafka | Topic `siem-logs`: 12 partitions, RF 3, min ISR 2, 7 days, ACLs per client | One broker can be lost without losing writes |
| Kafka -> manager | Vector consumer on each manager (group `siem-managers`), acknowledgements only after the line is written | The offset is committed only once the line is on the manager's disk |
| Consumer -> spool | `siem-spool-pacer`, the only writer of one spool file, appends at most `manager_max_eps` lines/s (default 4,500: 70 % of the measured ceiling); Vector keeps a 1 GB disk buffer in front of it | When the pacer is full it stops reading, the buffer fills, Vector stops consuming: the backlog stays in Kafka. logcollector has no rate limit of its own (`max_lines` only takes turns between files) |
| Spool -> analysis | Wazuh logcollector reads the file in order, queue 220,000, `only-future-events no`; the file exists before logcollector starts | The pacer empties the file once logcollector has read all of it; drop counters are health checks |

With three or more managers, the master (`wazuh-1`) does not consume, so the API, agent enrollment and the cloud modules are not slowed down by log analysis.

**Flows that cannot be queued:** the Wazuh agent's own protocol (file integrity, configuration assessment, inventory, active response, enrollment; protected by the agent's 50,000-event queue and its list of every manager), and the cloud modules (the manager pulls from the cloud, which already stores the logs).

**Alerts on the pipeline:** consumer lag above `queue_lag_alert_events` (1,000,000 by default) or growing for 30 minutes, a log source silent for too long, a forwarder or consumer down, analysis drops on a manager, disks above 75 %.

**Runs anywhere:** no virtual IP and no load balancer (agents and devices list several managers and forwarders), SeaweedFS as the default S3 store with Object Lock (any S3 you already run works too; an NFS path is possible for snapshots but is not delete-proof), and no Kubernetes needed for the SOC tools. Supported node systems: Ubuntu 22.04, Ubuntu 24.04 and Debian 12 on x86_64.

## Measured capacity and failure tests

Sandbox: 4 vCPU shared by 3 Kafka brokers, 2 forwarders, 2 managers and their consumers; every event raises an alert.

| Test | Result |
|---|---|
| 30 s at 1,000 / 3,000 / 6,000 events/s | 100 % delivered, drained 10 to 11 s after the send, 0 drops |
| 30 s at 9,000 events/s with the cap at what the managers sustain | 270,000 / 270,000 delivered, 12 s drain, 0 drops |
| Same load with the cap set too high | About 20 % dropped inside Wazuh while Kafka showed no lag: the reason the cap is 70 % of the ceiling |
| Manager killed for 60 s during a drain | 60,000 / 60,000 delivered, the rest 4 s after the restart |
| Kafka broker killed while sending | 60,000 / 60,000 delivered with the broker down; it rejoined the in-sync replicas |
| Forwarder killed while receiving | Every accepted event delivered |
| Client without a certificate or with another CA (6514, Kafka) | Refused, nothing reached a manager |
| Bootstrap server wiped, then a new agent enrolls | Enrolled with the handover package's password and CA; wrong password and another CA refused |

Not measured yet (need real VMs): a dedicated 8 vCPU manager, an indexer node loss under load, and a snapshot restore from SeaweedFS.

**Large tier decision:** about 300 GB/day averages 11,600 events/s, with peaks about three times higher. Four managers at 4,500/s (18,000/s) fit the average but let peaks queue for a long time, so the `large` preset uses **six managers** (27,000/s). The wizard keeps the count editable.

## Components and license notes

Beyond the usual list, five things are often forgotten and are included here: a log pipeline (Fluent Bit, Vector, Kafka), write-once (WORM) object storage for logs and backups, time synchronization (chrony), monitoring of the SIEM itself (Prometheus, Grafana), and a shared detection rule format (Sigma).

| Layer | Component | Role | License |
|---|---|---|---|
| Collection | Wazuh agent | OS logs, FIM, SCA, vulnerability detection, active response on VMs and Kubernetes nodes | GPLv2 |
| Collection | Fluent Bit (DaemonSet), Vector | Collect container logs, Kubernetes audit and application logs; filter, label and forward | Apache 2.0, MPL 2.0 |
| Collection | Kafka (medium scale only) | Buffer queue when the SIEM is overloaded or under maintenance | Apache 2.0 |
| SIEM core | Wazuh manager, Wazuh indexer, Wazuh dashboard | Decoding, correlation rules, storage and search, UI | GPLv2, Apache 2.0 (the indexer is an OpenSearch fork) |
| Kubernetes detection | Falco, Falcosidekick | Syscall-based detection of abnormal behavior in containers | Apache 2.0 |
| Kubernetes policy | Kyverno, Trivy Operator, kube-bench | Block non-compliant deployments, scan images and configuration, CIS checks | Apache 2.0 |
| Network | Suricata, Zeek | Signature-based IDS, protocol logs (DNS, HTTP, TLS, conn) | GPLv2, BSD |
| Network (optional) | Cilium + Hubble | Network policy and pod-to-pod flow logs | Apache 2.0 |
| Cloud | Prowler | AWS, Azure, GCP and Kubernetes configuration checks against CIS | Apache 2.0 |
| VM vulnerabilities | Greenbone Community Edition (OpenVAS) | Network vulnerability scanning | AGPLv3 / GPLv2 |
| CI/CD | Trivy, Gitleaks, Cosign, Kyverno verifyImages | Scan images and code, find leaked secrets, sign images and verify signatures | Apache 2.0, MIT |
| Identity | Keycloak | SSO and MFA for every admin interface | Apache 2.0 |
| Privileged access | Teleport or Warpgate | Record SSH, kubectl and database sessions | See the notes below |
| Secrets | OpenBao | Store secrets and issue dynamic credentials | MPL 2.0 |
| Threat intel | MISP (light) or OpenCTI (richer, heavier) | IOC store, feeds Wazuh and Suricata | AGPLv3, Apache 2.0 (Community edition) |
| WAF | Coraza or ModSecurity v3 + OWASP CRS | Block web attacks in front of the ingress | Apache 2.0 |
| Deception | OpenCanary | Internal honeypot that alerts on scanning | BSD |
| SOAR | Shuffle | Enrich alerts, open cases, block IPs automatically | AGPLv3 |
| Case management | DFIR-IRIS | Cases, timelines, evidence, IOCs | LGPLv3 |
| Forensics | Velociraptor | Collect evidence and hunt threats on hosts | AGPLv3 |
| Rules | Sigma (converted to Wazuh rules) | Shared detection rule library | DRL 1.1 for the rule set |
| Storage | Ceph RGW (on-prem) or cloud object storage with Object Lock | Immutable log archive, backup target | LGPL |
| Backup | Velero, restic, Wazuh indexer snapshots | Back up Kubernetes, configuration and index data | Apache 2.0, BSD |
| Operations | chrony, Prometheus, Grafana, Alertmanager | Time sync, monitoring of the SIEM itself | GPLv2, Apache 2.0, AGPLv3 |

**License notes to read before choosing:**

- **Teleport:** from version 16 the official binaries use a commercial license; a company may use them for free only with fewer than 100 employees **and** less than USD 10 million annual revenue. The source code stays AGPLv3 if you build it yourself. Above those limits, use Warpgate (Apache 2.0) or JumpServer (GPLv3). [Source: Teleport](https://goteleport.com/blog/teleport-community-license)
- **HashiCorp Vault:** moved to the BSL in 2023, so this plan uses OpenBao, the fork that keeps MPL 2.0.
- **MinIO:** the community edition went into maintenance mode at the end of 2025 and receives no new features, so it is not chosen for new storage. Use Ceph RGW, SeaweedFS or Garage instead. [Source: InfoQ](https://www.infoq.com/news/2025/12/minio-s3-api-alternatives)
- **ModSecurity:** Trustwave ended support and handed the project to OWASP; new projects should pick Coraza.
- **OpenCTI:** the Community edition is Apache 2.0; some features are in the Enterprise edition under a separate license.
- **Greenbone:** the Community edition uses the community feed, which has fewer checks than the commercial feed.
- **Bitnami Helm charts and images:** many free images were withdrawn in 2025, so prefer each project's official chart.
- **AGPL group (Shuffle, MISP, Velociraptor, Greenbone):** internal use is fine; you only have to publish source code if you modify it and offer it as a service to outside parties.

## Mapping to security standards

With the tools in the next section added, the stack covers the technical side of 5 of the 6 NIST CSF 2.0 functions and 12 of the 18 CIS Controls v8.1; the other 6 controls are partly covered. What is missing is mostly process, training and data loss prevention (DLP), where open source is still weak. The coverage below is by design; real coverage has to be measured with the drills in phase 6.

### NIST CSF 2.0

| Function | Tools | Coverage | Still to do |
|---|---|---|---|
| Govern | CISO Assistant: policies, risk register, roles, compliance assessments | Partial | Management approval of the security policy, risk appetite, supplier management |
| Identify | GLPI, NetBox, Wazuh syscollector, Greenbone, Prowler, Dependency-Track, DefectDojo | Full | Classify data by sensitivity |
| Protect | Keycloak MFA, Teleport/Warpgate, OpenBao, Kyverno, Harbor + Cosign, Coraza WAF, Wazuh SCA, Rspamd | Full | DLP is only basic |
| Detect | Wazuh, Falco, Suricata, Zeek, OpenCanary, Canarytokens, MISP, OpenSearch Anomaly Detection | Full | Weekly rule tuning |
| Respond | Shuffle, DFIR-IRIS, Velociraptor, 4 playbooks | Full | Regular drills, a reporting channel to the authorities |
| Recover | Velero, indexer snapshots, Object Lock, regular restore tests | Full | Business continuity plans for business applications |

### CIS Controls v8.1

| Control | Tools | Coverage |
|---|---|---|
| 1. Inventory of enterprise assets | GLPI + agent, NetBox, Wazuh syscollector | Full |
| 2. Inventory of software assets | Wazuh syscollector, Syft, Dependency-Track | Full |
| 3. Data protection | OpenBao, disk and backup encryption; no full DLP yet | Partial |
| 4. Secure configuration | Wazuh SCA, kube-bench, Kubescape, Kyverno, Prowler | Full |
| 5. Account management | Keycloak, quarterly access reviews | Full |
| 6. Access control management | Keycloak MFA, Teleport/Warpgate, OpenBao, Vaultwarden | Full |
| 7. Continuous vulnerability management | Greenbone, Trivy, Wazuh, Nuclei, ZAP, DefectDojo | Full |
| 8. Audit log management | Wazuh, Object Lock archive, chrony | Full |
| 9. Email and web browser protections | Rspamd, ClamAV, parsedmarc, DNS filtering; browser settings by policy | Partial |
| 10. Malware defenses | Wazuh + ClamAV + YARA, Sysmon, Falco; no active blocking at commercial EDR level | Partial |
| 11. Data recovery | Velero, snapshots, Object Lock | Full |
| 12. Network infrastructure management | NetBox, Oxidized, Cilium network policy | Full |
| 13. Network monitoring and defense | Suricata, Zeek, Hubble, Coraza | Full |
| 14. Security awareness training | GoPhish + an internal training program | Partial |
| 15. Service provider management | CISO Assistant (third-party section); needs a process | Partial |
| 16. Application software security | Gitleaks, Semgrep CE/Opengrep, Trivy, Syft, ZAP, Cosign | Full |
| 17. Incident response management | DFIR-IRIS, Shuffle, Velociraptor, playbooks | Full |
| 18. Penetration testing | Caldera, Atomic Red Team, Nuclei; an external pentest every year | Partial |

### ISO/IEC 27001:2022, Annex A

| Theme | How it is met | Coverage |
|---|---|---|
| A.5 Organizational (37 controls) | CISO Assistant manages policies, risks and evidence; MISP for 5.7 threat intelligence; Prowler for 5.23 cloud services | Partial |
| A.6 People (8) | Training, GoPhish, hiring and leaving procedures | Partial |
| A.7 Physical (14) | Outside the scope of software: access control, cameras, server rooms | Missing |
| A.8 Technological (34) | The whole toolset; 8.9 configuration (SCA, Kyverno), 8.16 monitoring (Wazuh), 8.23 web filtering (DNS filtering), 8.28 secure coding (Semgrep CE/Opengrep); 8.11 data masking and 8.12 DLP are still weak | Full |

### MITRE ATT&CK (Enterprise and Containers)

The table follows the 14 tactics. When running for real, use ATT&CK Navigator to color each technique that has a rule and has been tested with Atomic Red Team.

| Tactic | Main detection sources | Coverage |
|---|---|---|
| Reconnaissance | Suricata, Zeek, WAF, OpenCanary (only what touches your network) | Partial |
| Resource Development | Only indirectly through MISP IOCs; happens outside your systems | Missing |
| Initial Access | Coraza WAF, Rspamd, Suricata, Keycloak logs, Teleport/Warpgate | Full |
| Execution | Wazuh (auditd, Sysmon), Falco | Full |
| Persistence | Wazuh FIM, Kubernetes audit, Velociraptor | Full |
| Privilege Escalation | Falco, Wazuh auditd, Kyverno blocking privileged pods | Full |
| Defense Evasion | Wazuh FIM and rootcheck, Falco, immutable logs; an attacker who disables the agent is still hard to see | Partial |
| Credential Access | Sysmon (LSASS access), Falco (reading secrets and tokens), Canarytokens | Partial |
| Discovery | OpenCanary, Zeek, Kubernetes audit | Full |
| Lateral Movement | Zeek, Suricata, Hubble, Teleport/Warpgate session logs | Full |
| Collection | Wazuh FIM, Zeek | Partial |
| Command and Control | Suricata, Zeek DNS and TLS, MISP IOCs | Full |
| Exfiltration | Zeek (outbound volume), Suricata; no DLP yet | Partial |
| Impact | Wazuh FIM detects mass encryption, Object Lock backups | Full |

### MITRE D3FEND

The stack has a representative in each of the 7 D3FEND defensive tactics:

- **Model:** GLPI, NetBox and Dependency-Track map assets and software.
- **Harden:** Wazuh SCA, Kyverno, Cosign, Keycloak MFA, OpenBao.
- **Detect:** Wazuh, Falco, Suricata, Zeek, Anomaly Detection.
- **Isolate:** a separate network zone, Cilium network policy, Teleport/Warpgate.
- **Deceive:** OpenCanary, Canarytokens.
- **Evict:** Wazuh active response, credential revocation through OpenBao.
- **Restore:** Velero, snapshots, Object Lock.

### Vietnamese law (for deployments in Vietnam)

The legal framework changed a lot in 2025 and 2026; older texts you may know (Network Information Security Law 2015, Cybersecurity Law 2018, Decree 13/2023) have been replaced. This is not legal advice; ask your legal team to confirm the system's classification level and your specific obligations.

| Regulation | Relevant requirements | How the stack helps |
|---|---|---|
| [Cybersecurity Law 2025](https://thuvienphapluat.vn/van-ban/cong-nghe-thong-tin/Luat-An-ninh-mang-2025-so-116-2025-QH15-666020.aspx) (116/2025/QH15), in force from 1 July 2026, replacing the 2018 Cybersecurity Law and the 2015 Network Information Security Law | Information systems are classified into 5 levels; security monitoring is required; incidents must be reported immediately; yearly self-assessment for important systems; staff who run level 3 to 5 systems need certification. Systems classified under the old law have 12 months, until 1 July 2027, to meet the new requirements | Wazuh and the sensors provide monitoring; IRIS keeps incident records and timelines; CISO Assistant keeps the classification file and self-assessment results |
| [Decree 331/2026/ND-CP](https://bocongan.gov.vn/chinh-sach-phap-luat/bai-viet/quy-dinh-moi-ve-bao-ve-an-ninh-mang-doi-voi-he-thong-thong-tin-1788941596) of 19 August 2026 on protecting information systems, replacing the classification framework of Decree 85/2016 | Classification tied to personal data: 100,000 or more basic data subjects, or 10,000 or more sensitive data subjects, means level 3; reassess risk when scale changes; perimeter protection; dedicated staff; shared SOCs are allowed | This stack is a self-run SOC; Suricata, Coraza and the firewall cover the perimeter; GLPI and CISO Assistant keep the asset register and risk assessments |
| [Personal Data Protection Law 2025](https://luatvietnam.vn/dan-su/nghi-dinh-huong-dan-luat-bao-ve-du-lieu-ca-nhan-2025-la-nghi-dinh-nao-568-103658-article.html) (91/2025/QH15) and [Decree 356/2025](https://luatvietan.vn/diem-moi-cua-nghi-dinh-356-2025-so-voi-nghi-dinh-13-2023-ve-huong-dan-bao-ve-du-lieu-ca-nhan.html), in force from 1 January 2026, replacing Decree 13/2023 | Report personal data breaches within 72 hours of discovery; data processing impact assessments; a data protection officer | The data breach playbook counts the hours in IRIS from discovery; database access logs through Teleport/Warpgate; CISO Assistant keeps impact assessments |
| TCVN 11930:2017 | Technical requirements per level (log management, malware protection, access control, backup) | The tools are in place; check whether the standard is still referenced by the new guidance |

## Additional tools that close the gaps

These 20 tools are all actively maintained and are placed in the rollout phases below. They close 8 gaps: asset inventory, governance and compliance (GRC), EDR depth, software supply chain (SBOM), vulnerability lifecycle, email, behavior-based anomaly detection (UEBA), and testing of detection coverage.

| Tool | Gap it closes | Phase | License |
|---|---|---|---|
| GLPI + GLPI Agent | Asset inventory, CMDB, patch request tracking | 0 | GPLv3 |
| NetBox | IP, VLAN and network device register; source of truth for infrastructure | 0 | Apache 2.0 |
| CISO Assistant (Community) | GRC: policies, risk register, assessments against ISO 27001:2022, NIST CSF 2.0, CIS v8 (the CIS file must be downloaded from CIS); keeps classification files and personal data impact assessments | 0 | AGPLv3 (the enterprise folder is commercial) |
| Unbound with RPZ | DNS filtering by block lists and MISP IOCs | 1 | BSD |
| Sysmon for Windows (and Sysmon for Linux) | Process, network and LSASS access logs for Wazuh; more EDR depth | 1 | Windows: free from Microsoft, not open source; Linux: MIT |
| YARA + ClamAV (through Wazuh) | Malware scan when FIM sees a new file | 1 | BSD-3, GPLv2 |
| Kubescape | Kubernetes checks against NSA/CISA and the ATT&CK matrix for Kubernetes | 2 | Apache 2.0 |
| Tetragon (optional) | eBPF runtime enforcement, complementing Falco's alert-only model | 2 | Apache 2.0 |
| Rspamd + ClamAV + parsedmarc | Spam and malware filtering for mail (if you run your own mail), DMARC reports | 3 | Apache 2.0 |
| Canarytokens (self-hosted) | Decoys: fake cloud keys, files and DNS names planted in repos and servers | 3 | Thinkst open source under its own license; read it first |
| Harbor | Internal registry, Trivy scanning, blocks unsigned images | 4 | Apache 2.0 |
| Syft + Dependency-Track | SBOM generation in CI, continuous tracking of library vulnerabilities | 4 | Apache 2.0 |
| Semgrep CE or Opengrep | Source code scanning (SAST) | 4 | LGPL-2.1 |
| OWASP ZAP + Nuclei | Scanning running web applications (DAST) and common vulnerabilities | 4 | Apache 2.0, MIT |
| DefectDojo | Aggregates Greenbone, Trivy, Prowler, ZAP and Nuclei results; assigns work, tracks patch deadlines | 4 | BSD-3 |
| Vaultwarden | Team password vault, shared break-glass accounts | 4 | AGPLv3 |
| OpenSearch Anomaly Detection | Basic UEBA: unusual logins, spikes in outbound data; test compatibility with the Wazuh indexer first | 5 | Apache 2.0 |
| Atomic Red Team + Caldera + ATT&CK Navigator | Test detection rules, purple-team exercises, coverage maps | 6 | MIT, Apache 2.0 |
| GoPhish | Phishing exercises for staff; the project has had few recent updates | 6 | MIT |
| Oxidized | Back up switch and firewall configuration, detect changes | 6 | Apache 2.0 |

**Two gaps open source does not close well:**

- **DLP:** there is no well-maintained open-source DLP project. As a stopgap, combine data classification, blocking uploads through a proxy, Zeek file logging for outbound transfers, and Anomaly Detection on outbound volume. If you use Google Workspace or Microsoft 365, turn on their built-in DLP.
- **Active blocking EDR on Windows:** Wazuh + Sysmon + YARA detect well but block less than commercial EDR. If you have many Windows user machines, consider a paid EDR, or at least turn on the built-in Microsoft Defender and send its logs to Wazuh.

**Extra cost:** these tools run on the security Kubernetes cluster and need about one more 4 vCPU / 16 GB node (small, about USD 175 per month on AWS) or one 8 vCPU / 32 GB node (medium, about USD 350 per month). Harbor needs extra storage depending on the number of images.

**What no tool replaces:** a security policy signed by management, an incident on-call rotation, staff training, a yearly external pentest, and quarterly access reviews.

## Phased rollout

The whole rollout takes about 6 to 8 months with a team of 2 to 3 people. Move to the next phase only after the acceptance criteria are met, because good detection depends on complete, correctly timed logs. Every blocking control (Kyverno, WAF, active response) runs in alert-only mode for at least 2 weeks before blocking is turned on.

```mermaid
gantt
  title Rollout (weeks from start)
  dateFormat X
  axisFormat %s
  section Foundation
  Phase 0 Preparation                     :p0, 0, 2
  Phase 1 Central logging and SIEM core   :p1, 2, 8
  section Detection
  Phase 2 Kubernetes runtime and policy   :p2, 8, 12
  Phase 3 Network, web and deception      :p3, 12, 16
  section Hardening and response
  Phase 4 Vulnerabilities, cloud, supply chain, access :p4, 16, 21
  Phase 5 Threat intel and incident response :p5, 21, 27
  Phase 6 Backup, DR, drills and operations :p6, 27, 32
```

### Phase 0: Preparation (weeks 1 to 2)

**Goal:** a separate infrastructure zone for security, and a clear picture of what needs protecting.

- Build the asset inventory: VMs, Kubernetes clusters, cloud accounts, public applications, owners, criticality.
- Create a separate network zone for the security stack; open only ports 1514 and 1515 (Wazuh agent), the syslog port and HTTPS through a reverse proxy.
- Heavy components (Wazuh indexer, OpenCTI) run on their own VMs; light tools (Shuffle, IRIS, MISP) run on a small Kubernetes cluster dedicated to security, not shared with production.
- Time sync: every machine uses chrony pointed at 2 internal NTP servers, and logs use UTC.
- Set up Keycloak with mandatory MFA as the login gate for every admin interface from day one.
- Set up object storage with Object Lock (Ceph RGW or a cloud service) as the archive and backup target.
- Write the conventions: agent naming, environment labels (prod, staging), the process for adding a new log source.

**Acceptance:** asset inventory complete; clock drift under 1 second on every machine; admin login requires MFA; a test file written to the locked bucket cannot be deleted.

### Phase 1: Central logging and SIEM core (weeks 3 to 8)

**Goal:** every VM, Kubernetes node and cloud account sends logs to Wazuh, searchable for 90 days.

- Deploy Wazuh: small scale 1 manager + 3 indexer nodes; medium scale 2 managers (master, worker) behind a load balancer + 3 to 5 indexer nodes.
- Install the Wazuh agent on VMs group by group (Ansible or this installer), with FIM on system directories, SCA and vulnerability detection.
- On Kubernetes: the Wazuh agent as a DaemonSet reads node logs; a Fluent Bit DaemonSet collects container logs and sends them to Wazuh (syslog or file) or straight into the indexer.
- Enable the Kubernetes audit log with a policy at Metadata level for everything and Request level for secrets, RBAC, exec and port-forward; send it to Wazuh and use the Wazuh Kubernetes audit rules. For EKS, AKS and GKE, collect it through the cloud provider's logs.
- Collect cloud logs: CloudTrail, Azure Activity, GCP Audit through the Wazuh cloud modules.
- Set an index lifecycle policy (ISM): 90 days hot, then delete from the indexer; enable the Wazuh archive (archives.json) and ship it to the locked bucket for 1 year.
- Add Prometheus and Grafana to watch the SIEM itself: disk usage, manager queues, disconnected agents.
- Send alerts of level 10 and above to the team chat (Slack, Teams or Telegram) with a Wazuh integration.

**Acceptance:** 100% of VMs in the inventory have a working agent; Kubernetes audit logs appear within 1 minute; test events (10 failed SSH logins, a new user, kubectl exec into a pod) all raise alerts; an alert fires when an agent has been disconnected for more than 15 minutes.

### Phase 2: Runtime detection and policy for Kubernetes (weeks 9 to 12)

**Goal:** see malicious behavior inside containers and block dangerous configuration.

- Install Falco (modern eBPF driver) + Falcosidekick; Falcosidekick forwards events to Wazuh by webhook or syslog, with cluster and namespace labels.
- Tune Falco rules for 2 weeks: add exceptions for legitimate jobs, keep the rules for shells in containers, sensitive file reads and unusual outbound connections.
- Install Kyverno with the Pod Security Standards at baseline, then restricted for application namespaces; run in Audit first, Enforce later.
- Install Trivy Operator to scan running images, configuration and RBAC; export reports to Wazuh or Grafana.
- Run kube-bench weekly as a CronJob and send the results to the SIEM.
- (Optional) Cilium with default-deny network policies, and Hubble for pod-to-pod flow logs.

**Acceptance:** opening a shell in a pod raises a Falco alert on the Wazuh dashboard within 1 minute; a privileged pod is rejected by Kyverno; Critical CVEs in running images have an owner.

### Phase 3: Network, web and deception (weeks 13 to 16)

**Goal:** see network traffic and stop web attacks before they reach applications.

- Place a Suricata + Zeek sensor where it receives a copy of the traffic (SPAN or TAP on the core switch, Traffic Mirroring in the cloud) for Internet traffic and traffic between important zones.
- Suricata uses the ET Open rules and writes eve.json; the Wazuh agent on the sensor reads eve.json with the built-in JSON decoder. Zeek writes JSON logs (conn, dns, http, ssl, files) through the same path.
- Put the Coraza WAF (a plugin for Caddy, Envoy or the ingress) with OWASP CRS at paranoia level 1 in front of applications, in detection mode for 2 weeks before blocking; send WAF logs to Wazuh.
- Spread 3 to 5 OpenCanary instances across the network zones (posing as file servers, SSH, databases); any connection to a decoy is a high-level alert.
- Send internal DNS logs and firewall/VPN logs to Wazuh by syslog.

**Acceptance:** a test nmap scan from an internal machine raises Suricata and OpenCanary alerts; a sample set of SQLi payloads against a test application is logged by the WAF; the sensor drops less than 1% of packets.

### Phase 4: Vulnerabilities, cloud configuration, supply chain and access (weeks 17 to 21)

**Goal:** shrink the attack surface and lock down privileged access.

- Greenbone scans the whole network weekly, with authenticated scans for important VMs; compare with the Wazuh vulnerability detector.
- Prowler runs daily for each cloud account and Kubernetes cluster and outputs OCSF JSON; send findings of High and above to Wazuh (the agent reads the file, or through Security Hub on AWS).
- CI pipeline: Gitleaks blocks commits with secrets, Trivy blocks images with Critical CVEs that have no exception, Cosign signs images after the build; Kyverno verifyImages only admits signed images.
- OpenBao holds application secrets and issues short-lived dynamic database credentials; it integrates with Kubernetes through the External Secrets Operator.
- Teleport or Warpgate is the only way into SSH, kubectl and databases, with login through Keycloak and every session recorded; direct SSH is closed.
- Set the patch policy: Critical within 7 days, High within 30 days.

**Acceptance:** 100% of admin access goes through the recording gateway; unsigned images cannot run in production namespaces; a weekly vulnerability report with owners exists.

### Phase 5: Threat intel and incident response (weeks 22 to 27)

**Goal:** alerts are enriched automatically, investigations have cases, and evidence collection tools are ready.

- Deploy MISP (enough for a small team) with free feeds (CIRCL OSINT, abuse.ch, the default MISP feeds); export IOCs as CDB lists for Wazuh and as rule or IP reputation files for Suricata, refreshed hourly.
- Deploy DFIR-IRIS for case management; deploy the Velociraptor server and install the client on important VMs (or deploy on demand during an incident).
- Deploy Shuffle: Wazuh sends alerts of level 10 and above by webhook; the workflow looks up IOCs in MISP, creates a case in IRIS, posts to the team chat and, for some scenarios, calls active response to block an IP.
- Write the 4 priority playbooks (see [Incident response](#incident-response)) and run a tabletop exercise for each.

**Acceptance:** a test alert travels Wazuh → Shuffle → IRIS within 2 minutes with an IOC lookup result; a standard evidence package is collected from a VM with Velociraptor within 15 minutes.

### Phase 6: Backup, DR, drills and continuous operations (week 28 onward)

**Goal:** the stack survives the loss of a server or a ransomware attack, and keeps improving.

- Complete the backups described in [Backup and disaster recovery](#backup-and-disaster-recovery) and run the first restore test.
- Run a small red/blue exercise every quarter: use Atomic Red Team or Caldera to run MITRE ATT&CK techniques and note which ones raised no alert.
- Hold a weekly rule tuning meeting: silence noisy alerts, add Sigma rules for uncovered techniques.
- Track metrics: mean time to detect (MTTD), mean time to respond (MTTR), false positive rate, agent coverage.

**Acceptance:** Wazuh and one Kubernetes namespace are restored from backup within the target time; the first quarterly drill report lists the gaps and a plan to close them.

## Key integrations

Every source goes to Wazuh so there is a single place for correlation; each source needs its own decoder and rule group so alerts get the right level. The installer wires and verifies the integrations it can (see the integrations table in the [README](../README.md#integrations-and-end-to-end-verification)).

| Source → destination | How | Notes |
|---|---|---|
| Falco → Wazuh | Falcosidekick sends JSON by syslog or writes a file that the Wazuh agent reads | Add a JSON decoder; map Falco priority to Wazuh level (Critical → 12, Warning → 7) |
| Kubernetes audit → Wazuh | Audit webhook backend, or the audit file on the control plane read by the agent | Wazuh ships Kubernetes audit rules; watch the volume at RequestResponse level |
| Suricata → Wazuh | The agent reads eve.json (localfile, json format) | Enable only the event types you need (alert, dns, tls) to avoid overload |
| Zeek → Wazuh | The agent reads Zeek JSON logs | Mostly for investigation rather than alerting; conn, dns and ssl may be enough |
| Prowler → Wazuh | OCSF JSON on a schedule, read by the agent | Keep only FAIL results of High and Critical |
| Trivy Operator, kube-bench → Wazuh | JSON reports (CronJob) read by the agent, or Prometheus metrics for Grafana | Do not turn every CVE into an alert, only new Critical ones |
| Greenbone → Wazuh, IRIS | Reports through the API (python-gvm), pushed into a separate index | For patch reporting rather than real-time alerts |
| Coraza, OpenCanary, firewall, VPN → Wazuh | Syslog to the Wazuh manager | OpenCanary is always high level |
| MISP → Wazuh, Suricata | A script exports IOCs as CDB lists (IP, domain, hash) and Suricata rules, hourly | Give IOCs an expiry to avoid false alarms from old IPs |
| Wazuh → Shuffle | Webhook integration (integratord) for alerts from level 10 | Shuffle looks up IOCs, opens a case, posts to chat |
| Shuffle → IRIS, Wazuh | The IRIS API creates cases; the Wazuh API triggers active response | Automatic blocking only for pre-approved scenarios |
| Velociraptor → IRIS | Upload collection results to the case as evidence | Record a hash for every evidence package |
| Teleport/Warpgate, Keycloak → Wazuh | JSON audit logs by syslog or file | Alert on admin logins outside working hours |
| Wazuh archive → object storage | Daily compressed archives.json, shipped with rclone or Vector | The bucket has Object Lock enabled |

## Backup and disaster recovery

Target: if the whole SIEM cluster is lost, it can be rebuilt within 8 hours with at most 1 hour of alerts lost, and the backups sit in storage that nobody can delete, administrators included. Backups follow the 3-2-1-1 rule: 3 copies, 2 storage types, 1 off-site, 1 immutable.

| What to back up | How | Frequency | Retention |
|---|---|---|---|
| Wazuh indexer data | S3-type snapshot repository in the locked bucket | Daily (the previous day's indices) | 90 days |
| Raw log archive (archives.json) | Daily compressed files to a bucket with Object Lock in Compliance mode | Hourly | 1 year (or as the law requires) |
| Wazuh manager configuration (ossec.conf, rules, decoders, CDB lists, client.keys) | Kept in Git; restic backup of /var/ossec/etc and client.keys | On every change + daily | 90 days |
| Wazuh certificates and keys, OpenBao unseal keys | Split keys (Shamir) among 3 people; printed copy in a safe | At creation and rotation | Forever |
| OpenBao | Raft snapshot (`bao operator raft snapshot save`), encrypted before shipping | Every 6 hours | 30 days |
| Kubernetes resources and PVs (production and security clusters) | Velero, PV backup with CSI snapshots or Kopia | Daily, weekly | 14 days, 3 months |
| etcd | `etcdctl snapshot save` (self-managed clusters) | Every 6 hours | 7 days |
| Keycloak, IRIS, MISP, Shuffle, OpenCTI databases | pg_dump / mysqldump or pgBackRest, plus the IRIS evidence volume | Daily | 30 days |
| Velociraptor datastore | Back up the datastore directory and the server configuration | Daily | 30 days; case evidence kept per case |
| Shuffle playbooks, Sigma rules, Kyverno policies, Helm values | Git with review before merge | On every change | Forever |

**Protect the backups themselves:** the backup writer account can write but not delete; the bucket has Object Lock and versioning; one copy is in another region or with another provider; the backup encryption key is not stored on the system being backed up.

**Restore tests:**

- Monthly: restore a random index snapshot into a test cluster and find an old alert; restore a namespace with Velero into a test cluster.
- Quarterly: rebuild the Wazuh manager from Git and backups and check that agents reconnect; restore OpenBao from a snapshot.
- Yearly: rehearse the loss of a whole data center or cloud region and compare the real time against the 8-hour target.
- Record the date, the person, the restore time and any errors for every test.

**Fault tolerance:** 3 indexer nodes with 1 replica per shard survive the loss of 1 node; Wazuh agents buffer events while disconnected; at medium scale Kafka keeps 3 to 7 days of logs for replay after an incident.

## Traceability, log retention and forensics

Investigation only works when logs are long enough, correctly timed, unaltered, and when there is a record of who touched the evidence. This section sets 5 rules for that.

**1. Log retention policy** (a proposal; check it against your legal requirements, for example the Vietnamese Cybersecurity Law 2025 and its decrees, or PCI DSS where it applies):

| Log type | Hot (searchable now) | Cold (immutable archive) |
|---|---|---|
| Wazuh, Falco, Suricata alerts | 90 days | 1 year |
| Authentication, Kubernetes audit, cloud audit, privileged session logs | 90 days | 1 year or more |
| OS, application and container logs | 30 to 90 days | 1 year |
| Zeek and DNS network logs | 30 days | 6 months to 1 year |
| Case evidence | Per case | At least 1 year after the case is closed, longer if there is a legal dispute |

**2. Time synchronization:** every machine, Kubernetes node and network device uses chrony pointed at 2 internal NTP servers, which take their time from a trusted source. Logs are written in UTC with the time zone. Wazuh alerts when clock drift exceeds 1 second. Without a shared clock you cannot build an attack timeline.

**3. Immutable logs (WORM):**

- The log archive and snapshots live in a bucket with Object Lock in Compliance mode, with the lock period equal to the retention period. In this mode even the most privileged account cannot delete data early.
- Every daily archive file comes with a SHA-256 file; the hash is also written somewhere else (a separate index or an append-only Git repository) to prove the log has not been altered.
- The SIEM sits in its own network zone with its own Keycloak and does not share the production Active Directory; an attacker who takes over AD still cannot get into the SIEM.

**4. Investigation with Velociraptor:**

- Pre-install the client on important VMs (idle, with little overhead), so you do not have to install anything on a compromised machine during an incident.
- Prepare collection sets: Linux (processes, network connections, crontab, users, bash history, files changed in the last 7 days), Windows (KAPE targets, event logs, prefetch, autoruns).
- Hunt across all machines with IOCs from MISP (hashes, domains, process names).
- Capture memory before shutting down a suspected machine; for VMs, take a disk and memory snapshot from the hypervisor.
- For Kubernetes pods: do not delete the pod right away; isolate it with a network policy, remove its labels from the service, use `kubectl debug` or container checkpointing (if the runtime supports it) to collect evidence, and keep the related Falco and audit logs.

**5. Chain of custody, at minimum:**

- Each piece of evidence has an ID, source, collection time (UTC), collector, collection tool and a SHA-256 hash taken at collection.
- It is stored in the Evidence section of the case in DFIR-IRIS; every hand-over or access is logged with who, when and why.
- Analysis is always done on a copy, never on the original; the original is kept in the locked bucket.
- If the evidence may go to the authorities or a court, ask your legal team before touching the machine.

## Incident response

The process follows NIST SP 800-61 in 4 steps: preparation; detection and analysis; containment, eradication and recovery; lessons learned. Shuffle handles the repetitive work during detection, people decide on containment, and DFIR-IRIS keeps the whole record.

```mermaid
flowchart LR
  A["Wazuh alert"] --> B["Shuffle enrichment<br/>(MISP lookup, host owner,<br/>related alerts in 24 h)"]
  B --> C["Case in DFIR-IRIS"]
  C --> D{"On-call analyst:<br/>true or false positive?"}
  D -- false positive --> T["Tune the rule"]
  D -- true positive --> E["Collect evidence<br/>(Velociraptor)"]
  E --> F["Contain<br/>(isolate, block, revoke)"]
  F --> G["Eradicate and recover<br/>(clean backups)"]
  G --> H["Blameless review<br/>within 5 working days"]
  H --> T
```

- **Preparation:** emergency contact list (including after hours), a backup communication channel outside company systems, rehearsed playbooks, a break-glass account stored separately, Velociraptor pre-installed.
- **Detection and analysis:** Wazuh alert → Shuffle enrichment (MISP IOC lookup, host name, owner, related alerts in the last 24 hours) → a case in IRIS → the on-call analyst decides whether it is real and assigns a severity.
- **Containment, eradication, recovery:** collect evidence first, isolate second; remove the root cause; restore from clean backups; watch closely for 2 weeks.
- **Lessons learned:** a blameless review within 5 working days, update rules and playbooks, record the MITRE ATT&CK techniques seen.

### Severity levels

| Level | Examples | Response | Notify |
|---|---|---|---|
| SEV1 critical | Spreading ransomware, customer data leak, cluster or cloud admin takeover | 15 minutes, 24/7 | Executives, legal; the authorities within 72 hours if personal data leaked |
| SEV2 high | One host or pod compromised, privileged credential leaked, OpenCanary touched | 1 hour | Head of IT and the system owner |
| SEV3 medium | Malware blocked, external scanning, unexploited Critical vulnerability | 1 working day | System owner |
| SEV4 low | Minor policy violation, alert needing tuning | Within the week | Record it |

### Playbooks for the 4 priority scenarios

**Ransomware (SEV1):**

- Signs: FIM reports mass file extension changes, shadow copies deleted, unknown encryption processes, Suricata alerts about C2.
- Isolate the machine from the network (Wazuh active response or a block on the switch) and keep it running to capture memory.
- Lock the accounts used and change domain admin passwords from a clean machine.
- Check that the backups (locked bucket) are intact before restoring; find the initial entry point with Velociraptor and the logs of the previous 30 days.
- Restore in order of business priority, and close the entry point before reconnecting the network.

**Compromised Kubernetes pod (SEV2):**

- Signs: Falco reports a shell in a container, a service account token being read, connections to unknown IPs; the audit log shows a service account calling the API unusually.
- Apply a network policy to isolate the pod, scale the deployment to 0 after collecting evidence, cordon the node if a container escape is suspected.
- Revoke the service account token and rotate the secrets the pod could reach (OpenBao makes this fast).
- Find the root cause: a vulnerable image (Trivy), an application vulnerability (WAF logs), or the supply chain (Cosign signatures).
- Redeploy from a clean signed image, and add a Kyverno or Falco rule against the technique used.

**Leaked credential (SEV2):**

- Signs: Gitleaks finds a secret in a repo, logins from unusual countries, Prowler or CloudTrail shows unusual access key use, an IOC match in MISP.
- Revoke at once (disable the key, sign out every session) and issue new credentials through OpenBao.
- Trace every action taken with that credential between the leak and the revocation (Wazuh, cloud audit, Teleport).
- If it leaked in Git: remove it from history, but treat it as stolen and revoke it anyway.

**Web attack (SEV3, raised to SEV2 if exploitation succeeded):**

- Signs: the WAF blocks in bulk, Suricata reports exploitation, a spike in 500 errors, Falco sees the web server spawning unusual processes.
- Shuffle automatically blocks the source IP for 24 hours when the CRS anomaly score passes a pre-approved threshold.
- Check whether any request got past the WAF and succeeded (application logs, database logs).
- If exploited: switch to the compromised pod or data leak playbook; fix the vulnerability and add a temporary WAF rule (virtual patch).

### Automation in Shuffle

- **Fully automatic:** alert enrichment, opening cases, chat messages, temporary blocking of Internet IPs.
- **Needs a person to approve:** isolating a host, locking an account, scaling a pod to 0, revoking a cloud key.
- **Never automatic:** deleting data, shutting down machines, notifying outside parties.

## Sizing and cost

On AWS Singapore the security infrastructure costs about **USD 2,300 to 2,900 per month** at small scale and **USD 7,400 to 9,400 per month** at medium scale. The biggest item is the Wazuh indexer SSD storage, so deciding what to index and for how long affects cost more than the choice of instance type.

**Indexer storage formula:** GB/day × hot retention days × 2 (1 replica) × 1.2 (headroom). Small: 25 × 90 × 2 × 1.2 ≈ 5.4 TB over 3 nodes. Medium: 100 × 90 × 2 × 1.2 ≈ 21.6 TB over 5 nodes. This assumes every log is indexed; indexing only alerts and keeping raw logs in the archive cuts the size several times.

The tables below are the original cloud cost estimates. The installer's presets now add the log queue to every tier and use 6 managers in `large`; its own estimate per package (VMs, vCPU, RAM, disk) is shown in the setup wizard and in the README section [Packages](../README.md#packages-minimal-full-custom). For example, `small` with the Minimal package is 8 VMs, 36 vCPU, 108 GB RAM; `small` with every tool is 20 VMs, 90 vCPU, 212 GB.

### Small (about 100 VMs, 1 Kubernetes cluster, 25 GB/day)

| Component | Count | Per machine | AWS equivalent | USD/month, on-demand |
|---|---|---|---|---|
| Wazuh indexer | 3 | 4 vCPU, 32 GB RAM, 2 TB SSD | r6i.xlarge | 666 |
| Wazuh manager | 1 | 4 vCPU, 16 GB, 200 GB | m6i.xlarge | 175 |
| Wazuh dashboard, Keycloak, reverse proxy | 1 | 2 vCPU, 8 GB | m6i.large | 88 |
| Security Kubernetes cluster (Shuffle, IRIS, MISP, Velociraptor, OpenBao, Warpgate, Prometheus, Grafana) | 3 | 4 vCPU, 16 GB, 200 GB | m6i.xlarge | 526 |
| Suricata + Zeek sensor (up to about 1 Gbps) | 1 | 8 vCPU, 32 GB, 1 TB | m6i.2xlarge | 350 |
| Greenbone | 1 | 4 vCPU, 16 GB, 100 GB | m6i.xlarge | 175 |
| OpenCanary | 3 | 1 vCPU, 1 GB | small VM | about 30 |
| SSD storage, about 7.5 TB in total |  |  | EBS gp3 | about 720 |
| Locked object storage, about 4 TB |  |  | S3 Standard + Object Lock | about 100 |
| Network, load balancer, data transfer |  |  |  | about 100 |
| **Total** |  |  |  | **about 2,930** |

### Medium (about 500 VMs, 2 to 3 Kubernetes clusters, 100 GB/day)

| Component | Count | Per machine | AWS equivalent | USD/month, on-demand |
|---|---|---|---|---|
| Wazuh indexer | 5 | 8 vCPU, 64 GB RAM, 5 TB SSD | r6i.2xlarge | 2,219 |
| Wazuh manager (master + worker) | 2 | 8 vCPU, 32 GB, 300 GB | m6i.2xlarge | 701 |
| Dashboard, Keycloak, reverse proxy | 2 | 2 vCPU, 8 GB | m6i.large | 175 |
| Kafka | 3 | 4 vCPU, 16 GB, 1 TB | m6i.xlarge | 526 |
| Security Kubernetes cluster (plus OpenCTI) | 4 | 8 vCPU, 32 GB, 300 GB | m6i.2xlarge | 1,402 |
| Suricata + Zeek sensors | 2 | 8 vCPU, 32 GB, 1 TB | m6i.2xlarge | 701 |
| Greenbone | 1 | 4 vCPU, 16 GB, 200 GB | m6i.xlarge | 175 |
| OpenCanary | 5 | 1 vCPU, 1 GB | small VM | about 50 |
| SSD storage, about 29 TB in total |  |  | EBS gp3 | about 2,780 |
| Locked object storage, about 15 TB |  |  | S3 Standard + Object Lock | about 375 |
| Network, load balancer, data transfer |  |  |  | about 300 |
| **Total** |  |  |  | **about 9,400** |

### Deployment options compared

| Option | Small, USD/month | Medium, USD/month |
|---|---|---|
| AWS Singapore, on-demand | about 2,900 | about 9,400 |
| AWS Singapore, 1-year commitment (about 30 to 35% off compute) | about 2,300 | about 7,400 |
| Self-hosted servers, 36-month depreciation + colocation | about 1,300 to 2,200 (3 servers) | about 3,000 to 5,500 (6 to 7 servers) |
| Existing virtualization cluster (Proxmox, VMware) | only extra SSD and RAM | only extra SSD and RAM |

The self-hosted row is an estimate, not a quote: each server with 16 cores, 128 GB RAM and about 8 TB NVMe costs about USD 10,000 to 18,000 (RAM and SSD prices rose sharply from late 2025), plus about USD 150 to 300 per server per month for colocation and power. Get real quotes from vendors or local data centers.

**Ways to cut cost without cutting security:**

- Index only alerts and authentication logs, keep raw logs as compressed archives in object storage, and reload the slice you need during an investigation.
- Keep 30 days hot and 60 days warm on cheaper disks (indexer nodes on HDD or EBS st1).
- Drop noisy logs at Fluent Bit and Vector (health checks, debug logs).
- Security machines run 24/7, so a 1-year cloud commitment almost always pays off.

**Extra load on production clusters** (an estimate, measure it): each Kubernetes node uses about 0.3 to 0.8 vCPU and 0.5 to 1 GB RAM for Falco, Fluent Bit and the Wazuh agent; Trivy Operator adds short bursts when scanning new images.

**Price sources and confidence:** on-demand prices in ap-southeast-1 come from [r6i.xlarge](https://www.doit.com/compute/spot/ap-southeast-1/r6i.xlarge) (USD 0.304/hour), [r6i.2xlarge](https://www.doit.com/compute/spot/ap-southeast-1/r6i.2xlarge) (0.608), [m6i.large](https://www.doit.com/compute/spot/ap-southeast-1/m6i.large) (0.12) and [m6i.2xlarge](https://www.doit.com/compute/spot/ap-southeast-1/m6i.2xlarge) (0.48), at 730 hours per month; the m6i.xlarge price (0.24) is derived from the same family. The gp3 price in Singapore is estimated at about USD 0.096/GB/month because the [EBS pricing page](https://aws.amazon.com/ebs/pricing) only shows 0.08 for an unnamed region; the S3 Standard price of about USD 0.025/GB/month is an estimate. Taxes, support and staff are not included.

## Information to collect before you size

With the information below, sizing and cost can be brought to within about 20% and the phase order adjusted to your situation.

- **Scale:** number of VMs (Linux, Windows), Kubernetes clusters and nodes, public Internet-facing applications.
- **Current log volume:** GB/day or events per second, if you already have a log system.
- **Infrastructure:** on-prem virtualization (VMware, Proxmox, OpenStack) or which cloud; self-built Kubernetes or EKS, AKS, GKE; whether you have your own server space.
- **Network bandwidth** to monitor (Internet links, traffic between zones) and whether the switches support SPAN.
- **Compliance requirements:** ISO 27001, PCI DSS, the classification level under the Vietnamese Cybersecurity Law 2025 and Decree 331/2026, the Personal Data Protection Law 2025, banking regulations; each one sets different log retention periods.
- **Team:** number of security staff, after-hours on-call, Kubernetes and Wazuh experience.
- **Company size** (employees, revenue), to choose between Teleport and Warpgate.
- **Existing identity system:** Active Directory, Google Workspace or Microsoft Entra, to connect Keycloak.
- **Budget and deadlines**, if any, to decide what to cut or postpone.
